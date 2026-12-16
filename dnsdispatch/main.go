// ENG DNS suffix dispatcher. No recursive resolution, payload logs or DNS cache.
package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

type Route struct {
	Domain string `json:"domain"`
	Target string `json:"target"`
}
type Config struct {
	Listen string  `json:"listen"`
	Routes []Route `json:"routes"`
}
type question struct {
	name       string
	typ, class uint16
	end        int
}

// Accept compressed questions without following cycles or reading outside packet.
func parseQuestion(p []byte) (question, error) {
	var q question
	if len(p) < 12 || binary.BigEndian.Uint16(p[4:6]) != 1 {
		return q, errors.New("one question required")
	}
	pos, end, wire := 12, 0, 1
	seen := map[int]bool{}
	labels := []string{}
	for hops := 0; hops < 128; hops++ {
		if pos >= len(p) || seen[pos] {
			return q, errors.New("invalid DNS name")
		}
		seen[pos] = true
		n := int(p[pos])
		pos++
		if n&0xc0 == 0xc0 {
			if pos >= len(p) {
				return q, errors.New("short pointer")
			}
			if end == 0 {
				end = pos + 1
			}
			pos = ((n & 63) << 8) | int(p[pos])
			continue
		}
		if n&0xc0 != 0 {
			return q, errors.New("invalid label")
		}
		if n == 0 {
			if end == 0 {
				end = pos
			}
			if end+4 > len(p) {
				return q, errors.New("short question")
			}
			q = question{strings.ToLower(strings.Join(labels, ".")), binary.BigEndian.Uint16(p[end : end+2]), binary.BigEndian.Uint16(p[end+2 : end+4]), end + 4}
			return q, nil
		}
		wire += n + 1
		if wire > 255 || pos+n > len(p) {
			return q, errors.New("oversized name")
		}
		labels = append(labels, string(p[pos:pos+n]))
		pos += n
	}
	return q, errors.New("too many DNS pointers")
}

func routeFor(name string, routes []Route) int {
	best := -1
	for i, r := range routes {
		if (name == r.Domain || strings.HasSuffix(name, "."+r.Domain)) && (best < 0 || len(r.Domain) > len(routes[best].Domain)) {
			best = i
		}
	}
	return best
}

func validate(c *Config) error {
	a, e := net.ResolveUDPAddr("udp4", c.Listen)
	if e != nil || a.IP == nil || a.IP.To4() == nil || a.IP.IsUnspecified() || a.Port < 1 {
		return errors.New("specific IPv4 listener required")
	}
	if len(c.Routes) < 2 || len(c.Routes) > 3 {
		return errors.New("two or three managed domains required")
	}
	for i := range c.Routes {
		r := &c.Routes[i]
		r.Domain = strings.ToLower(strings.TrimSuffix(r.Domain, "."))
		if len(r.Domain) > 200 || !strings.Contains(r.Domain, ".") {
			return errors.New("invalid domain")
		}
		for _, label := range strings.Split(r.Domain, ".") {
			if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return errors.New("invalid domain label")
			}
			for _, ch := range label {
				if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
					return errors.New("invalid domain character")
				}
			}
		}
		b, e := net.ResolveUDPAddr("udp4", r.Target)
		if e != nil || b.IP == nil || b.IP.To4() == nil || !b.IP.IsLoopback() || b.Port < 1024 {
			return errors.New("backend must be IPv4 loopback on unprivileged port")
		}
		for j := 0; j < i; j++ {
			if r.Domain == c.Routes[j].Domain || r.Target == c.Routes[j].Target {
				return errors.New("duplicate domain/backend")
			}
		}
	}
	return nil
}

type pending struct {
	client  *net.UDPAddr
	id      uint16
	q       question
	expires time.Time
}
type backend struct {
	conn     *net.UDPConn
	next     uint16
	inflight map[uint16]pending
}
type dispatcher struct {
	public   *net.UDPConn
	routes   []Route
	backends []*backend
	mu       sync.Mutex
	clients  map[string]int
	total    int
	closed   chan struct{}
	once     sync.Once
}

func newDispatcher(c Config) (*dispatcher, error) {
	if e := validate(&c); e != nil {
		return nil, e
	}
	a, _ := net.ResolveUDPAddr("udp4", c.Listen)
	conn, e := net.ListenUDP("udp4", a)
	if e != nil {
		return nil, e
	}
	d := &dispatcher{public: conn, routes: c.Routes, clients: map[string]int{}, closed: make(chan struct{})}
	for _, r := range c.Routes {
		a, _ := net.ResolveUDPAddr("udp4", r.Target)
		b, e := net.DialUDP("udp4", nil, a)
		if e != nil {
			d.Close()
			return nil, e
		}
		state := &backend{conn: b, inflight: map[uint16]pending{}}
		d.backends = append(d.backends, state)
		go d.replies(state)
	}
	go d.expire()
	return d, nil
}

func (d *dispatcher) Close() {
	d.once.Do(func() {
		close(d.closed)
		d.public.Close()
		for _, b := range d.backends {
			b.conn.Close()
		}
	})
}
func (d *dispatcher) remove(b *backend, id uint16) {
	p := b.inflight[id]
	delete(b.inflight, id)
	d.total--
	key := p.client.IP.String()
	d.clients[key]--
	if d.clients[key] == 0 {
		delete(d.clients, key)
	}
}
func (d *dispatcher) expire() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-d.closed:
			return
		case now := <-t.C:
			d.mu.Lock()
			for _, b := range d.backends {
				for id, p := range b.inflight {
					if !now.Before(p.expires) {
						d.remove(b, id)
					}
				}
			}
			d.mu.Unlock()
		}
	}
}
func (d *dispatcher) serve() error {
	buf := make([]byte, 4097)
	for {
		n, client, e := d.public.ReadFromUDP(buf)
		if e != nil {
			return e
		}
		if n > 4096 || n < 12 || buf[2]&0xf8 != 0 {
			continue
		} // only standard DNS queries
		q, e := parseQuestion(buf[:n])
		if e != nil {
			continue
		}
		i := routeFor(q.name, d.routes)
		if i < 0 { // REFUSED, without copying compressed-question pointers.
			out := append([]byte(nil), buf[:12]...)
			out[2] = 0x80 | (buf[2] & 1)
			out[3] = 0x05
			for j := 4; j < 12; j++ {
				out[j] = 0
			}
			d.public.WriteToUDP(out, client)
			continue
		}
		b := d.backends[i]
		key := client.IP.String()
		d.mu.Lock()
		if d.total >= 8192 || d.clients[key] >= 256 {
			d.mu.Unlock()
			continue
		}
		id := b.next
		for {
			if _, ok := b.inflight[id]; !ok {
				break
			}
			id++
		}
		b.next = id + 1
		b.inflight[id] = pending{client, binary.BigEndian.Uint16(buf[:2]), q, time.Now().Add(10 * time.Second)}
		d.total++
		d.clients[key]++
		d.mu.Unlock()
		out := append([]byte(nil), buf[:n]...)
		binary.BigEndian.PutUint16(out[:2], id)
		if _, e := b.conn.Write(out); e != nil {
			d.mu.Lock()
			if _, ok := b.inflight[id]; ok {
				d.remove(b, id)
			}
			d.mu.Unlock()
		}
	}
}
func (d *dispatcher) replies(b *backend) {
	buf := make([]byte, 4097)
	for {
		n, e := b.conn.Read(buf)
		if e != nil {
			select {
			case <-d.closed:
				return
			default:
				time.Sleep(10 * time.Millisecond)
				continue
			}
		}
		if n < 12 || n > 4096 || buf[2]&0x80 == 0 {
			continue
		}
		id := binary.BigEndian.Uint16(buf[:2])
		q, e := parseQuestion(buf[:n])
		if e != nil {
			continue
		}
		d.mu.Lock()
		p, ok := b.inflight[id]
		if !ok || q.name != p.q.name || q.typ != p.q.typ || q.class != p.q.class || time.Now().After(p.expires) {
			d.mu.Unlock()
			continue
		}
		d.remove(b, id)
		d.mu.Unlock()
		out := append([]byte(nil), buf[:n]...)
		binary.BigEndian.PutUint16(out[:2], p.id)
		d.public.WriteToUDP(out, p.client)
	}
}

func main() {
	path := flag.String("config", "/etc/frimps-v6/dns-dispatch.json", "managed configuration")
	check := flag.Bool("check", false, "validate without binding")
	flag.Parse()
	data, e := os.ReadFile(*path)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	var c Config
	if e = json.Unmarshal(data, &c); e == nil {
		e = validate(&c)
	}
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	if *check {
		fmt.Println("DNS dispatcher configuration valid")
		return
	}
	d, e := newDispatcher(c)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, os.Interrupt)
	go func() { <-sig; d.Close() }()
	fmt.Println("ENG DNS dispatcher listening; query/payload logging disabled")
	if e = d.serve(); e != nil {
		select {
		case <-d.closed:
			return
		default:
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
	}
}
