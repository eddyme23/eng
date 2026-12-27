package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const maxHeader = 32 * 1024
const maxPreface = 64 * 1024

var xrayRoutes = map[string]string{}

// Only operator-generated, loopback routes are accepted. Unknown paths retain
// the existing SSH/OpenVPN behavior; query strings never change the route.
func xrayTarget(request []string) string {
	if len(request) < 2 {
		return ""
	}
	u, err := url.ParseRequestURI(request[1])
	if err != nil {
		return ""
	}
	if target := xrayRoutes[u.Path]; target != "" {
		return target
	}
	if strings.HasPrefix(u.Path, "/vless-xhttp/") {
		return xrayRoutes["/vless-xhttp"]
	}
	return ""
}

// Read bytewise from the buffered reader so even a line without a newline
// cannot allocate an unbounded header before the size check.
func readHeader(reader *bufio.Reader) ([]byte, error) {
	header := make([]byte, 0, 4096)
	for len(header) < maxHeader {
		b, err := reader.ReadByte()
		if err != nil {
			return nil, err
		}
		header = append(header, b)
		if bytes.HasSuffix(header, []byte("\r\n\r\n")) || bytes.HasSuffix(header, []byte("\n\n")) {
			return header, nil
		}
	}
	return nil, io.ErrShortBuffer
}

// GF payloads may include multiple HTTP-looking headers before SSH starts.
// Legacy payloads must identify SSH before a backend connection is opened.
func waitForSSH(reader *bufio.Reader) ([]byte, error) {
	buf := make([]byte, 0, 4096)
	for len(buf) < maxPreface {
		remaining := maxPreface - len(buf)
		if remaining > 2048 {
			remaining = 2048
		}
		chunk := make([]byte, remaining)
		n, err := reader.Read(chunk)
		if n > 0 {
			buf = append(buf, chunk[:n]...)
			if index := bytes.Index(buf, []byte("SSH-")); index >= 0 {
				return buf[index:], nil
			}
		}
		if err != nil {
			return nil, err
		}
	}
	return nil, io.ErrShortBuffer
}

func hasWebSocketKey(header []byte) bool {
	for _, line := range strings.Split(string(header), "\n")[1:] {
		fields := strings.SplitN(line, ":", 2)
		if len(fields) == 2 && strings.EqualFold(strings.TrimSpace(fields[0]), "Sec-WebSocket-Key") {
			return true
		}
	}
	return false
}

func hasWebSocketUpgrade(header []byte) bool {
	for _, line := range strings.Split(string(header), "\n")[1:] {
		fields := strings.SplitN(line, ":", 2)
		if len(fields) == 2 && strings.EqualFold(strings.TrimSpace(fields[0]), "Upgrade") {
			for _, token := range strings.Split(fields[1], ",") {
				if strings.EqualFold(strings.TrimSpace(token), "websocket") {
					return true
				}
			}
		}
	}
	return false
}

func copyTunnel(client, backend net.Conn, inbound func() error) {
	var copies sync.WaitGroup
	copies.Add(2)
	closeBoth := func() { _ = client.Close(); _ = backend.Close() }
	go func() { defer copies.Done(); defer closeBoth(); _ = inbound() }()
	go func() { defer copies.Done(); defer closeBoth(); _, _ = io.Copy(client, backend) }()
	copies.Wait()
}

func handle(client net.Conn, sshTarget, wsTarget, openvpnTarget string) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(30 * time.Second))
	reader := bufio.NewReader(client)
	header, err := readHeader(reader)
	if err != nil {
		log.Printf("read header: %v", err)
		return
	}
	target := sshTarget
	websocket := hasWebSocketKey(header)
	request := strings.Fields(strings.SplitN(string(header), "\n", 2)[0])
	openvpn := len(request) >= 2 && request[0] == "GET" && request[1] == "/openvpn"
	// Explicit SSL payload route; generic SSH upgrade requests stay unchanged.
	peer, tlsIngress := client.RemoteAddr().(*net.TCPAddr)
	tlsIngress = tlsIngress && peer.IP.Equal(net.IPv4(127, 0, 0, 2))
	if len(request) >= 2 && (request[1] == "/openvpn-ssl" || (tlsIngress && openvpn && !hasWebSocketUpgrade(header) && !websocket)) {
		if !tlsIngress || websocket {
			return
		}
		backend, err := net.DialTimeout("tcp", "127.0.0.1:11940", 15*time.Second)
		if err != nil {
			return
		}
		defer backend.Close()
		_ = client.SetDeadline(time.Time{})
		copyTunnel(client, backend, func() error { _, err := io.Copy(backend, reader); return err })
		return
	}
	xray := xrayTarget(request)
	if xray != "" {
		peer, ok := client.RemoteAddr().(*net.TCPAddr)
		if !ok || !peer.IP.Equal(net.IPv4(127, 0, 0, 2)) {
			_, _ = io.WriteString(client, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
			return
		}
	}
	if xray != "" {
		target = xray
	} else if openvpn {
		target = openvpnTarget
	} else if websocket {
		target = wsTarget
	}
	var firstSSH []byte
	if !websocket && !openvpn && xray == "" {
		response := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(string(header))), "CONNECT ") {
			response = "HTTP/1.1 200 Connection established\r\nConnection: keep-alive\r\n\r\n"
		}
		if _, err := io.WriteString(client, response); err != nil {
			return
		}
		_ = client.SetWriteDeadline(time.Time{})
		_ = client.SetReadDeadline(time.Now().Add(30 * time.Second))
		// Legacy clients identify SSH after the HTTP response. Do not consume a
		// Dropbear authentication slot for HTTP-only or idle clients.
		firstSSH, err = waitForSSH(reader)
		if err != nil {
			log.Printf("legacy SSH identification from %s: %v", client.RemoteAddr(), err)
			return
		}
		_ = client.SetReadDeadline(time.Time{})
	}
	backend, err := net.DialTimeout("tcp", target, 15*time.Second)
	if err != nil {
		log.Printf("connect %s: %v", target, err)
		return
	}
	defer backend.Close()
	if websocket || openvpn || xray != "" {
		// sshws validates the upgrade and handles RFC 6455 framing.
		_ = backend.SetWriteDeadline(time.Now().Add(15 * time.Second))
		if _, err := backend.Write(header); err != nil {
			return
		}
		_ = backend.SetWriteDeadline(time.Time{})
		_ = client.SetDeadline(time.Time{})
		copyTunnel(client, backend, func() error { _, err := io.Copy(backend, reader); return err })
		return
	}
	copyTunnel(client, backend, func() error {
		_, err := io.Copy(backend, io.MultiReader(bytes.NewReader(firstSSH), reader))
		return err
	})
}

func main() {
	listen := flag.String("listen", "127.0.0.1:3102", "payload gateway listener")
	sshTarget := flag.String("ssh-target", "127.0.0.1:143", "raw SSH target")
	wsTarget := flag.String("ws-target", "127.0.0.1:3103", "SSH WebSocket target")
	openvpnTarget := flag.String("openvpn-target", "127.0.0.1:10081", "OpenVPN HTTP upgrade target")
	routeFile := flag.String("xray-routes", "/etc/frimps-v6/xray-routes.json", "optional local Xray routes")
	flag.Parse()
	if data, err := os.ReadFile(*routeFile); err == nil {
		if err := json.Unmarshal(data, &xrayRoutes); err != nil {
			log.Fatal(err)
		}
		for path, target := range xrayRoutes {
			host, _, err := net.SplitHostPort(target)
			if err != nil || host != "127.0.0.1" || !strings.HasPrefix(path, "/") {
				log.Fatal("invalid Xray route")
			}
		}
	} else if !os.IsNotExist(err) {
		log.Fatal(err)
	}
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("payload gateway listening on %s", *listen)
	for {
		client, err := listener.Accept()
		if err != nil {
			log.Printf("accept: %v", err)
			continue
		}
		go handle(client, *sshTarget, *wsTarget, *openvpnTarget)
	}
}
