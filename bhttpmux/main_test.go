package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func frame(mode byte, body []byte) []byte {
	h := make([]byte, 29)
	h[0] = mode
	for i := 1; i < 17; i++ {
		h[i] = byte(i)
	}
	binary.BigEndian.PutUint32(h[25:], uint32(len(body)))
	return append(h, mask(body, h)...)
}
func TestClassifyPreservesWireAndVersion(t *testing.T) {
	for _, x := range []struct {
		data []byte
		v2   bool
	}{{[]byte("GET / HTTP/1.1\r\n"), false}, {frame(0, []byte("BHP2\x02\x00\x00\x00\x00\x00")), true}, {frame(0, []byte("BHP1\x01\x00\x00\x00\x00\x00")), false}, {frame(5, []byte("BLN2\x02\x01\x00\x00\x00\x00\x00\x01")), true}, {frame(1, []byte("opaqueSSH")), false}} {
		r := bytes.NewReader(x.data)
		got, prefix, e := classify(r)
		if e != nil || got != x.v2 {
			t.Fatalf("classification: %v %v", got, e)
		}
		tail, _ := io.ReadAll(r)
		if !bytes.Equal(append(prefix, tail...), x.data) {
			t.Fatal("wire bytes changed")
		}
	}
}
func TestShortAndOversizedPrefix(t *testing.T) {
	if _, _, e := classify(bytes.NewReader([]byte{0, 1})); e == nil {
		t.Fatal("short header accepted")
	}
	h := frame(0, []byte("anything"))
	binary.BigEndian.PutUint32(h[25:29], 0xffffffff)
	v, p, e := classify(bytes.NewReader(h))
	if e != nil || v || len(p) != 29 {
		t.Fatal("large request should pass directly to v1 without allocation")
	}
}
func backend(t *testing.T, tag byte) string {
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); data, _ := io.ReadAll(c); c.Write(append([]byte{tag}, data...)) }()
		}
	}()
	return l.Addr().String()
}
func TestSharedPortsHalfCloseAndBothBackends(t *testing.T) {
	reserve, _ := net.Listen("tcp4", "127.0.0.1:0")
	address := reserve.Addr().String()
	reserve.Close()
	f, e := start(Config{[]string{address}, backend(t, 1), backend(t, 2)})
	if e != nil {
		t.Fatal(e)
	}
	defer f.close()
	for _, x := range []struct {
		p   []byte
		tag byte
	}{{frame(0, []byte("BHP2\x02\x00\x00\x00\x00\x00")), 2}, {frame(5, []byte("BLN2\x02\x01\x00\x00\x00\x00\x00\x01")), 2}, {frame(1, []byte("SSHbytes")), 1}, {[]byte("CONNECT / HTTP/1.1\r\n\r\n"), 1}} {
		c, e := net.Dial("tcp4", address)
		if e != nil {
			t.Fatal(e)
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		for _, value := range x.p {
			c.Write([]byte{value})
		}
		c.(*net.TCPConn).CloseWrite()
		out, e := io.ReadAll(c)
		c.Close()
		if e != nil || !bytes.Equal(out, append([]byte{x.tag}, x.p...)) {
			t.Fatalf("routing/halfclose failed %v", e)
		}
	}
}
func TestPublicBackendsAndDuplicateListenersRejected(t *testing.T) {
	for _, c := range []Config{{[]string{"0.0.0.0:90"}, "8.8.8.8:22", "127.0.0.1:19092"}, {[]string{"0.0.0.0:90", "0.0.0.0:90"}, "127.0.0.1:19091", "127.0.0.1:19092"}} {
		if validate(c) == nil {
			t.Fatal("unsafe config accepted")
		}
	}
}
