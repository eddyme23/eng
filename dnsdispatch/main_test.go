package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"
)

func query(name string, id uint16) []byte {
	p := make([]byte, 12)
	binary.BigEndian.PutUint16(p[:2], id)
	p[2] = 1
	p[5] = 1
	for _, s := range strings.Split(name, ".") {
		p = append(p, byte(len(s)))
		p = append(p, []byte(s)...)
	}
	return append(p, 0, 0, 16, 0, 1)
}
func freePort(t *testing.T) string {
	t.Helper()
	c, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	a := c.LocalAddr().String()
	c.Close()
	return a
}
func fixture(t *testing.T, code byte) string {
	t.Helper()
	c, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		b := make([]byte, 4096)
		for {
			n, a, e := c.ReadFromUDP(b)
			if e != nil {
				return
			}
			p := append([]byte(nil), b[:n]...)
			p[2] |= 0x80
			p[3] = code
			c.WriteToUDP(p, a)
		}
	}()
	return c.LocalAddr().String()
}
func lab(t *testing.T) *dispatcher {
	t.Helper()
	d, e := newDispatcher(Config{freePort(t), []Route{{"ns.example.com", fixture(t, 0)}, {"slip.example.com", fixture(t, 3)}}})
	if e != nil {
		t.Fatal(e)
	}
	go d.serve()
	t.Cleanup(d.Close)
	return d
}
func TestThreeRoutesPreserveTransactionAndSuffix(t *testing.T) {
	c := Config{freePort(t), []Route{{"ns.example.com", fixture(t, 0)}, {"slip.example.com", fixture(t, 3)}, {"md.example.com", fixture(t, 2)}}}
	d, err := newDispatcher(c)
	if err != nil {
		t.Fatal(err)
	}
	go d.serve()
	t.Cleanup(d.Close)
	for _, sample := range []struct {
		name string
		code byte
	}{{"x.ns.example.com", 0}, {"x.slip.example.com", 3}, {"x.md.example.com", 2}} {
		p := query(sample.name, 0xbeef)
		r := exchange(t, d, p)
		if binary.BigEndian.Uint16(r[:2]) != 0xbeef || r[3] != sample.code {
			t.Fatalf("wrong route/transaction: %s", sample.name)
		}
	}
	c.Routes = append(c.Routes, Route{"four.example.com", fixture(t, 0)})
	if validate(&c) == nil {
		t.Fatal("unbounded routes accepted")
	}
}
func exchange(t *testing.T, d *dispatcher, p []byte) []byte {
	t.Helper()
	c, e := net.DialUDP("udp4", nil, d.public.LocalAddr().(*net.UDPAddr))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	c.Write(p)
	b := make([]byte, 4096)
	n, e := c.Read(b)
	if e != nil {
		t.Fatal(e)
	}
	return b[:n]
}
func TestSuffixCaseBoundaryAndNoFallback(t *testing.T) {
	d := lab(t)
	for _, test := range []struct {
		name string
		code byte
	}{{"PAYLOAD.NS.Example.COM", 0}, {"x.slip.example.com", 3}, {"xns.example.com", 5}, {"outside.example.com", 5}} {
		p := exchange(t, d, query(test.name, 991))
		if binary.BigEndian.Uint16(p[:2]) != 991 || p[3]&15 != test.code {
			t.Fatalf("wrong route/ID: %s", test.name)
		}
	}
}
func TestEDNSWirePreserved(t *testing.T) {
	d := lab(t)
	p := query("encoded.ns.example.com", 12)
	p[11] = 1
	p = append(p, 0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0)
	out := exchange(t, d, p)
	out[2] &= 0x7f
	if !bytes.Equal(out, p) {
		t.Fatal("query flags, EDNS, question or payload changed")
	}
}
func TestSameTransactionIDDifferentClients(t *testing.T) {
	d := lab(t)
	done := make(chan bool, 40)
	for i := 0; i < 40; i++ {
		go func(i int) {
			name := "a.ns.example.com"
			code := byte(0)
			if i%2 == 1 {
				name = "b.slip.example.com"
				code = 3
			}
			p := exchange(t, d, query(name, 42))
			done <- p[3] == code
		}(i)
	}
	for i := 0; i < 40; i++ {
		if !<-done {
			t.Fatal("reply crossed clients/backends")
		}
	}
}
func TestMalformedNamesAndCompression(t *testing.T) {
	for _, p := range [][]byte{nil, make([]byte, 12), append(query("x.example.com", 1)[:12], 0xc0, 12, 0, 16, 0, 1), append(query("x.example.com", 1)[:12], 63, 1)} {
		if _, e := parseQuestion(p); e == nil {
			t.Fatal("malformed accepted")
		}
	}
	p := query("a.example.com", 1)
	p[12] = 0xc0
	p[13] = 18
	if _, e := parseQuestion(p); e == nil {
		t.Fatal("invalid forward pointer target accepted")
	}
}
func TestRejectBadConfig(t *testing.T) {
	for _, c := range []Config{{"0.0.0.0:53", []Route{{"ns.example.com", "127.0.0.1:15353"}, {"s.example.com", "127.0.0.1:5300"}}}, {"127.0.0.1:5301", []Route{{"ns.example.com", "8.8.8.8:53"}, {"s.example.com", "127.0.0.1:5300"}}}, {"127.0.0.1:5301", []Route{{"ns.example.com", "127.0.0.1:5300"}, {"ns.example.com", "127.0.0.1:5300"}}}} {
		if validate(&c) == nil {
			t.Fatal("unsafe config accepted")
		}
	}
}
func TestLongestSuffix(t *testing.T) {
	r := []Route{{"example.com", ""}, {"slip.example.com", ""}}
	if routeFor("x.slip.example.com", r) != 1 {
		t.Fatal("longest suffix not selected")
	}
}

func TestWrongBackendQuestionIgnoredWithoutConsumingPendingReply(t *testing.T) {
	b, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	go func() {
		buf := make([]byte, 4096)
		n, a, e := b.ReadFromUDP(buf)
		if e != nil {
			return
		}
		good := append([]byte(nil), buf[:n]...)
		good[2] |= 0x80
		bad := append([]byte(nil), good...)
		bad[13] = 'z'
		b.WriteToUDP(bad, a)
		b.WriteToUDP(good, a)
	}()
	d, e := newDispatcher(Config{freePort(t), []Route{{"ns.example.com", b.LocalAddr().String()}, {"slip.example.com", fixture(t, 0)}}})
	if e != nil {
		t.Fatal(e)
	}
	defer d.Close()
	go d.serve()
	p := exchange(t, d, query("a.ns.example.com", 77))
	q, e := parseQuestion(p)
	if e != nil || q.name != "a.ns.example.com" {
		t.Fatal("wrong backend question accepted")
	}
}
