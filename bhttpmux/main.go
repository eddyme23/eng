// ENG BHP1/BHP2 frontend. Relays bytes to private backends; never authenticates SSH.
package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

type Config struct {
	Listen []string `json:"listen"`
	V1     string   `json:"v1"`
	V2     string   `json:"v2"`
}

func mask(data, header []byte) []byte {
	seed := append(append(append([]byte(nil), header[1:17]...), header[0]), header[17:25]...)
	seed = append(seed, 0)
	out := make([]byte, len(data))
	for offset := 0; offset < len(data); offset += 32 {
		block := append([]byte(nil), seed...)
		block = binary.BigEndian.AppendUint32(block, uint32(offset/32))
		sum := sha256.Sum256(block)
		for i := 0; i < 32 && offset+i < len(data); i++ {
			out[offset+i] = data[offset+i] ^ sum[i]
		}
	}
	return out
}

// Only inspect the bounded capability/hello prefix. Everything else goes to
// the unchanged v1 backend, including optional HTTP preambles and calibration.
func classify(reader io.Reader) (bool, []byte, error) {
	first := make([]byte, 1)
	if _, e := io.ReadFull(reader, first); e != nil {
		return false, first, e
	}
	if first[0] != 0 && first[0] != 5 {
		return false, first, nil
	}
	header := make([]byte, 29)
	header[0] = first[0]
	if _, e := io.ReadFull(reader, header[1:]); e != nil {
		return false, nil, e
	}
	length := binary.BigEndian.Uint32(header[25:29])
	if !(header[0] == 0 && length == 10 || header[0] == 5 && length == 12) {
		return false, header, nil
	}
	body := make([]byte, int(length))
	if _, e := io.ReadFull(reader, body); e != nil {
		return false, nil, e
	}
	clear := mask(body, header)
	v2 := header[0] == 0 && string(clear[:5]) == "BHP2\x02" || header[0] == 5 && string(clear[:5]) == "BLN2\x02"
	return v2, append(header, body...), nil
}

func validate(c Config) error {
	if len(c.Listen) < 1 || len(c.Listen) > 3 {
		return errors.New("one to three existing public listeners required")
	}
	seen := map[string]bool{}
	for _, value := range c.Listen {
		a, e := net.ResolveTCPAddr("tcp4", value)
		if e != nil || a.IP == nil || a.IP.To4() == nil || a.Port < 1 || seen[value] {
			return errors.New("invalid or duplicate IPv4 listener")
		}
		seen[value] = true
	}
	for _, value := range []string{c.V1, c.V2} {
		a, e := net.ResolveTCPAddr("tcp4", value)
		if e != nil || a.IP == nil || a.IP.To4() == nil || !a.IP.IsLoopback() || a.Port < 1024 {
			return errors.New("backends must use unprivileged IPv4 loopback ports")
		}
	}
	if c.V1 == c.V2 {
		return errors.New("separate private backends required")
	}
	return nil
}

type frontend struct {
	cfg       Config
	listeners []net.Listener
	slots     chan struct{}
	done      chan struct{}
	once      sync.Once
	mu        sync.Mutex
	active    map[net.Conn]bool
}

func start(c Config) (*frontend, error) {
	if e := validate(c); e != nil {
		return nil, e
	}
	f := &frontend{cfg: c, slots: make(chan struct{}, 192), done: make(chan struct{}), active: map[net.Conn]bool{}}
	for _, address := range c.Listen {
		l, e := net.Listen("tcp4", address)
		if e != nil {
			f.close()
			return nil, e
		}
		f.listeners = append(f.listeners, l)
	}
	for _, l := range f.listeners {
		go f.accept(l)
	}
	return f, nil
}
func (f *frontend) close() {
	f.once.Do(func() {
		close(f.done)
		for _, l := range f.listeners {
			l.Close()
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		for c := range f.active {
			c.Close()
		}
	})
}
func (f *frontend) accept(l net.Listener) {
	for {
		c, e := l.Accept()
		if e != nil {
			return
		}
		select {
		case f.slots <- struct{}{}:
			go f.serve(c)
		default:
			c.Close()
		}
	}
}
func (f *frontend) track(c net.Conn) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	select {
	case <-f.done:
		c.Close()
		return false
	default:
		f.active[c] = true
		return true
	}
}
func (f *frontend) untrack(c net.Conn) { f.mu.Lock(); delete(f.active, c); f.mu.Unlock(); c.Close() }
func (f *frontend) serve(c net.Conn) {
	defer func() { <-f.slots }()
	if !f.track(c) {
		return
	}
	defer f.untrack(c)
	if tcp, ok := c.(*net.TCPConn); ok {
		tcp.SetKeepAlive(true)
		tcp.SetKeepAlivePeriod(30 * time.Second)
	}
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	v2, prefix, e := classify(c)
	if e != nil {
		return
	}
	c.SetReadDeadline(time.Time{})
	target := f.cfg.V1
	if v2 {
		target = f.cfg.V2
	}
	b, e := net.DialTimeout("tcp4", target, 3*time.Second)
	if e != nil {
		return
	}
	if !f.track(b) {
		return
	}
	defer f.untrack(b)
	b.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, e = b.Write(prefix); e != nil {
		return
	}
	b.SetWriteDeadline(time.Time{})
	done := make(chan struct{})
	go func() {
		_, err := io.Copy(b, c)
		if err != nil {
			b.Close()
			c.Close()
		} else if tcp, ok := b.(*net.TCPConn); ok {
			tcp.CloseWrite()
		}
		close(done)
	}()
	io.Copy(c, b)
	// Backend EOF ends this BHTTP lane; release clients that never close after
	// receiving a response, while preserving client half-close before response.
	b.Close()
	c.Close()
	<-done
}
func main() {
	path := flag.String("config", "/etc/frimps-v6/bhttp-mux.json", "configuration")
	check := flag.Bool("check", false, "validate without binding")
	flag.Parse()
	data, e := os.ReadFile(*path)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	var c Config
	if e = json.Unmarshal(data, &c); e == nil {
		e = validate(c)
	}
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	if *check {
		fmt.Println("BHTTP mux configuration valid")
		return
	}
	f, e := start(c)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, os.Interrupt)
	fmt.Println("ENG BHTTP v1/v2 frontend active; payload logging disabled")
	<-sig
	f.close()
}
