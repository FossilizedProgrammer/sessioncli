package session

import (
	"bufio"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const testBody = "{}"

func TestSetProxyValidation(t *testing.T) {
	t.Cleanup(func() { SetProxy("env") })

	bad := []string{
		"localhost:9050",   // no scheme
		"ftp://proxy:2121", // unsupported scheme
		"http://",          // no host
		"socks5://",        // no host
		"http://exa mple",  // unparseable
	}
	for _, raw := range bad {
		if err := SetProxy(raw); err == nil {
			t.Errorf("SetProxy(%q) = nil error, want a failure", raw)
		}
	}

	good := []string{
		"", "direct", "env",
		"http://127.0.0.1:8080",
		"https://user:pass@proxy.example:3128",
		"socks5://127.0.0.1:9050",
		"socks5h://127.0.0.1:9050",
	}
	for _, raw := range good {
		if err := SetProxy(raw); err != nil {
			t.Errorf("SetProxy(%q) = %v, want nil", raw, err)
		}
	}
}

func TestHTTPProxyCarriesRequests(t *testing.T) {
	target := newTLSTarget(t)
	proxy := startTestProxy(t, "http")
	t.Cleanup(func() {
		SetProxy("env")
		httpClient.CloseIdleConnections()
	})

	if err := SetProxy("direct"); err != nil {
		t.Fatal(err)
	}
	if _, err := httpPost(target+"/json_rpc", []byte(testBody), "application/json"); err != nil {
		t.Fatalf("direct post: %v", err)
	}
	if n := proxy.tunnelCount(); n != 0 {
		t.Errorf("direct: the proxy handled %d requests, want 0", n)
	}

	if err := SetProxy("http://" + proxy.addr()); err != nil {
		t.Fatal(err)
	}
	if _, err := httpPost(target+"/json_rpc", []byte(testBody), "application/json"); err != nil {
		t.Fatalf("proxied post: %v", err)
	}
	if n := proxy.tunnelCount(); n != 1 {
		t.Errorf("proxied: the proxy handled %d requests, want 1", n)
	}

	if err := SetProxy("http://alice:s3cret@" + proxy.addr()); err != nil {
		t.Fatal(err)
	}
	if _, err := httpPost(target+"/json_rpc", []byte(testBody), "application/json"); err != nil {
		t.Fatalf("authenticated post: %v", err)
	}
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:s3cret"))
	if got := proxy.lastAuth(); got != want {
		t.Errorf("Proxy-Authorization = %q, want %q", got, want)
	}
	if n := proxy.tunnelCount(); n != 2 {
		t.Errorf("authenticated: the proxy handled %d requests, want 2", n)
	}
}

func TestSOCKS5ProxyCarriesRequests(t *testing.T) {
	target := newTLSTarget(t)
	proxy := startTestProxy(t, "socks5")
	t.Cleanup(func() {
		SetProxy("env")
		httpClient.CloseIdleConnections()
	})

	if err := SetProxy("socks5://" + proxy.addr()); err != nil {
		t.Fatal(err)
	}
	if _, err := httpPost(target+"/json_rpc", []byte(testBody), "application/json"); err != nil {
		t.Fatalf("socks5 post: %v", err)
	}
	if n := proxy.tunnelCount(); n != 1 {
		t.Errorf("socks5: the proxy handled %d requests, want 1", n)
	}
}

// newTLSTarget stands in for a service node: https with a certificate the
// client does not verify, like the real ones.
func newTLSTarget(t *testing.T) string {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok")
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// testProxy is a minimal upstream proxy: enough of HTTP CONNECT and SOCKS5 to
// tunnel bytes and count what came through it.
type testProxy struct {
	ln   net.Listener
	mode string
	logf func(format string, args ...any)

	mu      sync.Mutex
	conns   []net.Conn
	tunnels int
	auths   []string
	wg      sync.WaitGroup
}

func startTestProxy(t *testing.T, mode string) *testProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	p := &testProxy{ln: ln, mode: mode, logf: t.Logf}
	p.wg.Add(1)
	go p.serve()
	t.Cleanup(func() {
		ln.Close()
		p.mu.Lock()
		for _, c := range p.conns {
			c.Close()
		}
		p.mu.Unlock()
		p.wg.Wait()
	})
	return p
}

func (p *testProxy) addr() string { return p.ln.Addr().String() }

func (p *testProxy) tunnelCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.tunnels
}

func (p *testProxy) lastAuth() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.auths) == 0 {
		return ""
	}
	return p.auths[len(p.auths)-1]
}

func (p *testProxy) serve() {
	defer p.wg.Done()
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		p.mu.Lock()
		p.conns = append(p.conns, c)
		p.mu.Unlock()
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			defer c.Close()
			if p.mode == "socks5" {
				p.handleSOCKS5(c)
			} else {
				p.handleHTTP(c)
			}
		}()
	}
}

func (p *testProxy) handleHTTP(c net.Conn) {
	br := bufio.NewReader(c)
	requestLine, err := br.ReadString('\n')
	if err != nil {
		return
	}
	var auth string
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		if line == "\r\n" || line == "\n" {
			break
		}
		if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "Proxy-Authorization") {
			auth = strings.TrimSpace(v)
		}
	}
	p.mu.Lock()
	p.auths = append(p.auths, auth)
	p.mu.Unlock()

	p.logf("proxy got: %q", requestLine)
	fields := strings.Fields(requestLine)
	if len(fields) < 2 || !strings.EqualFold(fields[0], "CONNECT") {
		io.WriteString(c, "HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\n\r\n")
		return
	}
	p.tunnel(c, br, fields[1],
		func(c net.Conn) error {
			_, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
			return err
		},
		func(c net.Conn) {
			io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		})
}

func (p *testProxy) handleSOCKS5(c net.Conn) {
	br := bufio.NewReader(c)
	greeting := make([]byte, 2)
	if _, err := io.ReadFull(br, greeting); err != nil || greeting[0] != 5 {
		return
	}
	if _, err := io.ReadFull(br, make([]byte, int(greeting[1]))); err != nil {
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil { // no authentication
		return
	}

	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil || req[0] != 5 || req[1] != 1 {
		c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch req[3] {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 3:
		b := make([]byte, 1)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		name := make([]byte, int(b[0]))
		if _, err := io.ReadFull(br, name); err != nil {
			return
		}
		host = string(name)
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	default:
		return
	}
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(br, portBytes); err != nil {
		return
	}
	port := int(portBytes[0])<<8 | int(portBytes[1])

	p.tunnel(c, br, net.JoinHostPort(host, strconv.Itoa(port)),
		func(c net.Conn) error {
			_, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
			return err
		},
		func(c net.Conn) {
			c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		})
}

// tunnel dials target and splices it to c. reply runs once the upstream
// connection exists and reports success to the client; failReply reports that
// the upstream connection could not be made.
func (p *testProxy) tunnel(c net.Conn, br *bufio.Reader, target string, reply func(net.Conn) error, failReply func(net.Conn)) {
	upstream, err := net.Dial("tcp", target)
	if err != nil {
		failReply(c)
		return
	}
	defer upstream.Close()
	if err := reply(c); err != nil {
		return
	}
	p.mu.Lock()
	p.tunnels++
	p.mu.Unlock()

	go func() {
		io.Copy(upstream, br)
		if tc, ok := upstream.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
	}()
	io.Copy(c, upstream)
}
