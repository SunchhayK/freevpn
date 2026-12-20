package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const testKey = "test-relay-key-0123456789abcdef"

// writeCert writes a self-signed certificate for 127.0.0.1 and returns it.
func writeCert(t *testing.T, certFile, keyFile string, serial int64) *x509.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: "freevpn-relay-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// echoServer accepts TCP connections on 127.0.0.1 and echoes every byte.
func echoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String()
}

type testRelay struct {
	addr  string
	roots *x509.CertPool
	rl    *relay
}

func startRelay(t *testing.T, allowPrivate bool, n *notifier) testRelay {
	t.Helper()
	return startRelayWith(t, allowPrivate, n, nil)
}

// startRelayWith lets a test adjust the relay (e.g. its resolver) before it
// starts serving.
func startRelayWith(t *testing.T, allowPrivate bool, n *notifier, adjust func(*relay)) testRelay {
	t.Helper()
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "relay.crt"), filepath.Join(dir, "relay.key")
	cert := writeCert(t, certFile, keyFile, 1)
	certs, err := newCertLoader(certFile, keyFile, 0)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config{Fwmark: 0, AllowPrivate: allowPrivate, MaxTunnels: testMaxTunnels}
	rl := newRelay(cfg, testKey, n)
	if adjust != nil {
		adjust(rl)
	}
	srv := newServer(rl, certs)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { srv.Close() })
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return testRelay{addr: ln.Addr().String(), roots: roots, rl: rl}
}

func (tr testRelay) h2Client(t *testing.T) *http.Client {
	t.Helper()
	var p http.Protocols
	p.SetHTTP2(true)
	return &http.Client{Transport: &http.Transport{
		Protocols:       &p,
		TLSClientConfig: &tls.Config{RootCAs: tr.roots, ServerName: "127.0.0.1"},
	}}
}

// h2Connect opens an HTTP/2 CONNECT stream to target through the relay.
func (tr testRelay) h2Connect(t *testing.T, target string, hdr http.Header) (*http.Response, *io.PipeWriter) {
	t.Helper()
	pr, pw := io.Pipe()
	req, err := http.NewRequest(http.MethodConnect, "https://"+tr.addr, pr)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = target
	for k, v := range hdr {
		req.Header[k] = v
	}
	resp, err := tr.h2Client(t).Do(req)
	if err != nil {
		t.Fatalf("h2 CONNECT: %v", err)
	}
	t.Cleanup(func() { resp.Body.Close(); pw.Close() })
	return resp, pw
}

func keyHeaders() http.Header { return http.Header{keyHeader: {testKey}} }

// testMaxTunnels keeps the concurrency cap small enough to hit in a test
// while leaving room for TestHTTP2ConcurrentStreams' five streams.
const testMaxTunnels = 8

func TestTunnelCapAnswers503(t *testing.T) {
	echo := echoServer(t)
	tr := startRelay(t, true, nil)
	var writers []*io.PipeWriter
	for i := 0; i < testMaxTunnels; i++ {
		resp, pw := tr.h2Connect(t, echo, keyHeaders())
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("tunnel %d: status %d, want 200", i, resp.StatusCode)
		}
		writers = append(writers, pw)
	}
	resp, _ := tr.h2Connect(t, echo, keyHeaders())
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("over-cap tunnel: status %d, want 503", resp.StatusCode)
	}
	if got := resp.Header.Get("Proxy-Status"); got != "freevpn-relay; error=connection_limit_reached" {
		t.Fatalf("over-cap Proxy-Status %q", got)
	}
	for _, pw := range writers {
		pw.Close()
	}
}

func TestIdleConnDeadlineRolls(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	idle := &idleConn{Conn: a, idle: 50 * time.Millisecond}
	go func() { _, _ = b.Write([]byte("x")); time.Sleep(20 * time.Millisecond); _, _ = b.Write([]byte("y")) }()
	buf := make([]byte, 1)
	for _, want := range []string{"x", "y"} {
		if _, err := idle.Read(buf); err != nil || string(buf) != want {
			t.Fatalf("read %q: %v", want, err)
		}
	}
	// Nothing more arrives: the rolling deadline must fire rather than hang.
	if _, err := idle.Read(buf); err == nil {
		t.Fatal("expected an idle timeout error")
	} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("expected a timeout, got %v", err)
	}
}

func basicHeaders(user, pass string) http.Header {
	v := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	return http.Header{"Proxy-Authorization": {"Basic " + v}}
}

func roundTrip(t *testing.T, w io.Writer, r io.Reader, msg string) {
	t.Helper()
	if _, err := io.WriteString(w, msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(r, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != msg {
		t.Fatalf("echo mismatch: got %q want %q", got, msg)
	}
}

func TestHTTP2ConnectTunnel(t *testing.T) {
	echo := echoServer(t)
	tr := startRelay(t, true, nil)
	resp, pw := tr.h2Connect(t, echo, keyHeaders())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if resp.ProtoMajor != 2 {
		t.Fatalf("negotiated %s, want HTTP/2", resp.Proto)
	}
	roundTrip(t, pw, resp.Body, "hello over h2\n")
	roundTrip(t, pw, resp.Body, strings.Repeat("x", 100_000))
	// Half-close: the echo server sees EOF, closes, and the stream ends.
	pw.Close()
	if rest, err := io.ReadAll(resp.Body); err != nil || len(rest) != 0 {
		t.Fatalf("after half-close: %q, %v", rest, err)
	}
}

func TestHTTP2ConcurrentStreams(t *testing.T) {
	echo := echoServer(t)
	tr := startRelay(t, true, nil)
	client := tr.h2Client(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			pr, pw := io.Pipe()
			defer pw.Close()
			req, _ := http.NewRequest(http.MethodConnect, "https://"+tr.addr, pr)
			req.Host = echo
			req.Header.Set(keyHeader, testKey)
			resp, err := client.Do(req)
			if err != nil {
				t.Error(err)
				return
			}
			defer resp.Body.Close()
			msg := strings.Repeat(string(rune('a'+i)), 5000)
			go io.WriteString(pw, msg)
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(resp.Body, got); err != nil || string(got) != msg {
				t.Errorf("stream %d: %v", i, err)
			}
		}(i)
	}
	wg.Wait()
}

// h1Connect dials the relay over TLS (ALPN http/1.1) and sends CONNECT.
func (tr testRelay) h1Connect(t *testing.T, target string, extra string) (*tls.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	conn, err := tls.Dial("tcp", tr.addr, &tls.Config{
		RootCAs: tr.roots, ServerName: "127.0.0.1", NextProtos: []string{"http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if got := conn.ConnectionState().NegotiatedProtocol; got != "http/1.1" {
		t.Fatalf("ALPN %q", got)
	}
	_, _ = io.WriteString(conn, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n"+extra+"\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	return conn, br, resp
}

func TestHTTP1ConnectTunnel(t *testing.T) {
	echo := echoServer(t)
	tr := startRelay(t, true, nil)
	conn, br, resp := tr.h1Connect(t, echo, keyHeader+": "+testKey+"\r\n")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	roundTrip(t, conn, br, "hello over http/1.1\n")
	roundTrip(t, conn, br, strings.Repeat("y", 70_000))
	_ = conn.CloseWrite()
	if rest, err := io.ReadAll(br); err != nil || len(rest) != 0 {
		t.Fatalf("after half-close: %q, %v", rest, err)
	}
}

func TestHTTP1ConnectBasicAuth(t *testing.T) {
	echo := echoServer(t)
	tr := startRelay(t, true, nil)
	auth := basicHeaders(basicUser, testKey).Get("Proxy-Authorization")
	conn, br, resp := tr.h1Connect(t, echo, "Proxy-Authorization: "+auth+"\r\n")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	roundTrip(t, conn, br, "basic ok")
}

func TestHTTP2BasicAuth(t *testing.T) {
	echo := echoServer(t)
	tr := startRelay(t, true, nil)
	resp, pw := tr.h2Connect(t, echo, basicHeaders(basicUser, testKey))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	roundTrip(t, pw, resp.Body, "basic over h2")
}

func TestAuthRejected(t *testing.T) {
	echo := echoServer(t)
	tr := startRelay(t, true, nil)
	cases := map[string]http.Header{
		"missing":         {},
		"wrong key":       {keyHeader: {"nope-nope-nope-nope"}},
		"wrong basic":     basicHeaders(basicUser, "wrong"),
		"wrong user":      basicHeaders("admin", testKey),
		"garbage basic":   {"Proxy-Authorization": {"Basic !!!"}},
		"bearer scheme":   {"Proxy-Authorization": {"Bearer " + testKey}},
		"key prefix only": {keyHeader: {testKey[:10]}},
	}
	for name, hdr := range cases {
		t.Run(name, func(t *testing.T) {
			resp, _ := tr.h2Connect(t, echo, hdr)
			if resp.StatusCode != http.StatusProxyAuthRequired {
				t.Fatalf("status %d, want 407", resp.StatusCode)
			}
			if got := resp.Header.Get("Proxy-Authenticate"); got != `Basic realm="FreeVPN"` {
				t.Fatalf("Proxy-Authenticate %q", got)
			}
			if got := resp.Header.Get("Proxy-Status"); got != "freevpn-relay; error=http_request_denied" {
				t.Fatalf("Proxy-Status %q", got)
			}
		})
	}
	_, _, resp := tr.h1Connect(t, echo, "")
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("h1 status %d, want 407", resp.StatusCode)
	}
}

func TestNonConnectIs404(t *testing.T) {
	tr := startRelay(t, true, nil)
	resp, err := tr.h2Client(t).Get("https://" + tr.addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if resp.Header.Get("Proxy-Authenticate") != "" {
		t.Fatal("404 must not advertise proxy auth")
	}
}

func TestPrivateDestinationsBlocked(t *testing.T) {
	echo := echoServer(t)
	tr := startRelay(t, false, nil)
	_, port, _ := net.SplitHostPort(echo)
	for _, target := range []string{echo, "localhost:" + port, "10.0.0.1:443", "[::1]:" + port, "169.254.169.254:80"} {
		resp, _ := tr.h2Connect(t, target, keyHeaders())
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: status %d, want 403", target, resp.StatusCode)
		}
		if got := resp.Header.Get("Proxy-Status"); got != "freevpn-relay; error=destination_ip_prohibited" {
			t.Fatalf("%s: Proxy-Status %q", target, got)
		}
	}
}

func TestBlockedIP(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1",
		"169.254.169.254", "100.64.0.1", "100.127.255.255", "0.0.0.0", "224.0.0.1",
		"255.255.255.255", "::1", "fe80::1", "fd00::1", "::ffff:127.0.0.1", "::",
	}
	for _, s := range blocked {
		if !blockedIP(netip.MustParseAddr(s)) {
			t.Errorf("%s should be blocked", s)
		}
	}
	for _, s := range []string{"1.1.1.1", "8.8.8.8", "100.128.0.1", "172.32.0.1", "2606:4700::1111"} {
		if blockedIP(netip.MustParseAddr(s)) {
			t.Errorf("%s should be allowed", s)
		}
	}
}

func TestCertificateHotReload(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "relay.crt"), filepath.Join(dir, "relay.key")
	writeCert(t, certFile, keyFile, 1)
	loader, err := newCertLoader(certFile, keyFile, 0)
	if err != nil {
		t.Fatal(err)
	}
	serial := func() int64 {
		c, err := loader.GetCertificate(nil)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		return leaf.SerialNumber.Int64()
	}
	if got := serial(); got != 1 {
		t.Fatalf("serial %d", got)
	}
	writeCert(t, certFile, keyFile, 2)
	later := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(certFile, later, later)
	if got := serial(); got != 2 {
		t.Fatalf("after renewal serial %d, want 2", got)
	}
	// A broken renewal keeps serving the last good certificate.
	_ = os.WriteFile(certFile, []byte("not a cert"), 0o600)
	if got := serial(); got != 2 {
		t.Fatalf("after bad write serial %d, want 2", got)
	}
}

func TestCertificateReloadThrottled(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "relay.crt"), filepath.Join(dir, "relay.key")
	writeCert(t, certFile, keyFile, 1)
	loader, err := newCertLoader(certFile, keyFile, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = loader.GetCertificate(nil)
	writeCert(t, certFile, keyFile, 2)
	c, _ := loader.GetCertificate(nil)
	leaf, _ := x509.ParseCertificate(c.Certificate[0])
	if leaf.SerialNumber.Int64() != 1 {
		t.Fatal("reload should wait for the check interval")
	}
}

func TestNotifierEvents(t *testing.T) {
	var mu sync.Mutex
	var events []event
	var badKey bool
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev event
		_ = json.NewDecoder(r.Body).Decode(&ev)
		mu.Lock()
		if r.Header.Get(internalHeader) != "internal-secret" {
			badKey = true
		}
		events = append(events, ev)
		mu.Unlock()
	}))
	defer gw.Close()
	n := newNotifier(gw.URL, "internal-secret")
	echo := echoServer(t)
	tr := startRelay(t, true, n)
	resp, pw := tr.h2Connect(t, echo, keyHeaders())
	roundTrip(t, pw, resp.Body, "count me")
	pw.Close()
	_, _ = io.ReadAll(resp.Body)

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		var sawConnect, sawDisconnect bool
		var rx, tx int64
		for _, ev := range events {
			switch ev.Event {
			case "connect":
				sawConnect = true
			case "disconnect":
				sawDisconnect = true
			case "activity":
				rx += ev.RX
				tx += ev.TX
			}
		}
		mu.Unlock()
		if sawConnect && sawDisconnect && rx == 8 && tx == 8 {
			if badKey {
				t.Fatal("notification sent without the internal key")
			}
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	t.Fatalf("events not delivered: %+v", events)
}

func TestParseConfig(t *testing.T) {
	cfg, err := parseConfig([]string{"--fwmark", "0x100", "--dns", "1.1.1.1, 9.9.9.9:5353", "--listen", "127.0.0.1:9"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Fwmark != 256 {
		t.Fatalf("fwmark %d", cfg.Fwmark)
	}
	if strings.Join(cfg.DNS, ",") != "1.1.1.1:53,9.9.9.9:5353" {
		t.Fatalf("dns %v", cfg.DNS)
	}
	if cfg.AllowPrivate {
		t.Fatal("allow-private must default to false")
	}
	if _, err := parseConfig([]string{"--fwmark", "zz"}); err == nil {
		t.Fatal("bad fwmark accepted")
	}
}

// waitTunnels waits until the relay tracks want open tunnels.
func waitTunnels(t *testing.T, rl *relay, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		rl.mu.Lock()
		n := len(rl.tunnels)
		rl.mu.Unlock()
		if n == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("relay tracks %d tunnels, want %d", n, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// readEnds reads r until it fails or ends and reports how long that took.
func readEnds(t *testing.T, r io.Reader) time.Duration {
	t.Helper()
	start := time.Now()
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, r)
		close(done)
	}()
	select {
	case <-done:
		return time.Since(start)
	case <-time.After(3 * time.Second):
		t.Fatal("tunnel still open after reset")
		return 0
	}
}

func TestResetTunnelsClosesH2AndH1(t *testing.T) {
	echo := echoServer(t)
	tr := startRelay(t, true, nil)
	resp, pw := tr.h2Connect(t, echo, keyHeaders())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("h2 status %d", resp.StatusCode)
	}
	roundTrip(t, pw, resp.Body, "before reset")
	conn, br, h1resp := tr.h1Connect(t, echo, keyHeader+": "+testKey+"\r\n")
	if h1resp.StatusCode != http.StatusOK {
		t.Fatalf("h1 status %d", h1resp.StatusCode)
	}
	roundTrip(t, conn, br, "h1 before reset")
	waitTunnels(t, tr.rl, 2)

	if n := tr.rl.resetTunnels(); n != 2 {
		t.Fatalf("resetTunnels closed %d, want 2", n)
	}
	readEnds(t, resp.Body)
	readEnds(t, br)
	waitTunnels(t, tr.rl, 0)

	// The relay keeps serving: a new tunnel works right away.
	resp2, pw2 := tr.h2Connect(t, echo, keyHeaders())
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("after reset: status %d", resp2.StatusCode)
	}
	roundTrip(t, pw2, resp2.Body, "after reset")
}

func TestResetTunnelsH2IsStreamError(t *testing.T) {
	echo := echoServer(t)
	tr := startRelay(t, true, nil)
	resp, pw := tr.h2Connect(t, echo, keyHeaders())
	roundTrip(t, pw, resp.Body, "x")
	waitTunnels(t, tr.rl, 1)
	tr.rl.resetTunnels()
	// A reset must not look like the server closing the connection cleanly.
	if _, err := io.ReadAll(resp.Body); err == nil {
		t.Fatal("reset tunnel ended with a clean EOF, want a stream error")
	}
}

func TestSIGHUPResetsTunnels(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "relay.crt"), filepath.Join(dir, "relay.key")
	cert := writeCert(t, certFile, keyFile, 1)
	keyFilePath := filepath.Join(dir, "relay_key")
	if err := os.WriteFile(keyFilePath, []byte(testKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Pick a free port, then let run() listen on it.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	errc := make(chan error, 1)
	go func() {
		errc <- run([]string{"--listen", addr, "--cert", certFile, "--key", keyFile,
			"--key-file", keyFilePath, "--fwmark", "0", "--dns", "", "--allow-private"})
	}()
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	tr := testRelay{addr: addr, roots: roots}
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := net.Dial("tcp4", addr)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("relay did not start: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}

	echo := echoServer(t)
	resp, pw := tr.h2Connect(t, echo, keyHeaders())
	roundTrip(t, pw, resp.Body, "before hup")
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	readEnds(t, resp.Body)

	resp2, pw2 := tr.h2Connect(t, echo, keyHeaders())
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("after SIGHUP: status %d", resp2.StatusCode)
	}
	roundTrip(t, pw2, resp2.Body, "after hup")
	select {
	case err := <-errc:
		t.Fatalf("relay exited on SIGHUP: %v", err)
	default:
	}
	resp2.Body.Close()
	pw2.Close()
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errc:
		if err != nil {
			t.Fatalf("relay exit: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("relay did not stop on SIGTERM")
	}
	signal.Reset(syscall.SIGHUP, syscall.SIGTERM, syscall.SIGINT)
}

func TestProxyStatusOnErrors(t *testing.T) {
	refused := func() string {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		ln.Close()
		return addr
	}()
	failingDNS := &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("no DNS in this test")
	}}
	open := startRelayWith(t, true, nil, func(rl *relay) { rl.resolver = failingDNS })
	strict := startRelayWith(t, false, nil, func(rl *relay) { rl.resolver = failingDNS })
	cases := []struct {
		name   string
		tr     testRelay
		target string
		status int
		errTyp string
	}{
		{"ipv6 literal", strict, "[2606:4700::1111]:443", http.StatusBadGateway, "destination_ip_unroutable"},
		{"ipv6 loopback", strict, "[::1]:443", http.StatusForbidden, "destination_ip_prohibited"},
		{"tailscale cgnat", strict, "100.100.100.100:443", http.StatusForbidden, "destination_ip_prohibited"},
		{"dns failure", open, "no-such-host.example:443", http.StatusBadGateway, "dns_error"},
		{"refused", open, refused, http.StatusBadGateway, "connection_refused"},
		{"bad port", open, "1.1.1.1:0", http.StatusBadRequest, "http_request_error"},
		{"empty host", open, ":443", http.StatusBadRequest, "http_request_error"},
		{"empty brackets", open, "[]:443", http.StatusBadRequest, "http_request_error"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resp, _ := c.tr.h2Connect(t, c.target, keyHeaders())
			if resp.StatusCode != c.status {
				t.Fatalf("status %d, want %d", resp.StatusCode, c.status)
			}
			if got, want := resp.Header.Get("Proxy-Status"), "freevpn-relay; error="+c.errTyp; got != want {
				t.Fatalf("Proxy-Status %q, want %q", got, want)
			}
		})
	}
}

func TestProxyStatusClassification(t *testing.T) {
	cases := []struct {
		err    error
		status int
		errTyp string
	}{
		{&net.DNSError{Err: "timeout", IsTimeout: true}, http.StatusGatewayTimeout, "dns_timeout"},
		{&net.DNSError{Err: "no such host", IsNotFound: true}, http.StatusBadGateway, "dns_error"},
		{context.DeadlineExceeded, http.StatusGatewayTimeout, "connection_timeout"},
		{&net.OpError{Op: "dial", Err: os.ErrDeadlineExceeded}, http.StatusGatewayTimeout, "connection_timeout"},
		{&net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}, http.StatusBadGateway, "connection_refused"},
		{&net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.EHOSTUNREACH)}, http.StatusBadGateway, "destination_unavailable"},
		{context.Canceled, http.StatusBadGateway, "destination_unavailable"},
	}
	for _, c := range cases {
		status, errTyp := proxyStatus(c.err)
		if status != c.status || errTyp != c.errTyp {
			t.Errorf("%v: got %d %s, want %d %s", c.err, status, errTyp, c.status, c.errTyp)
		}
	}
}

func TestExtendedConnectIs501(t *testing.T) {
	rl := newRelay(config{AllowPrivate: true, MaxTunnels: 1}, testKey, nil)
	req := httptest.NewRequest(http.MethodConnect, "https://relay.example", nil)
	req.Host = "1.1.1.1:443"
	req.Proto, req.ProtoMajor, req.ProtoMinor = "HTTP/2.0", 2, 0
	req.Header.Set(keyHeader, testKey)
	req.Header[":protocol"] = []string{"connect-udp"}
	rec := httptest.NewRecorder()
	rl.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotImplemented {
		t.Fatalf("status %d, want 501", rec.Code)
	}
	if got := rec.Header().Get("Proxy-Status"); got != "freevpn-relay; error=http_protocol_error" {
		t.Fatalf("Proxy-Status %q", got)
	}
}

// logCapture collects relay log lines; handlers log from their own goroutines.
type logCapture struct {
	mu    sync.Mutex
	lines []string
}

func (c *logCapture) logf(format string, args ...any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lines = append(c.lines, fmt.Sprintf(format, args...))
}

func (c *logCapture) all() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.lines...)
}

func (c *logCapture) has(sub string) bool {
	for _, line := range c.all() {
		if strings.Contains(line, sub) {
			return true
		}
	}
	return false
}

func TestRefusedConnectsAreLogged(t *testing.T) {
	refused := func() string {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		ln.Close()
		return addr
	}()
	failingDNS := &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("no DNS in this test")
	}}
	logs := &logCapture{}
	tr := startRelayWith(t, false, nil, func(rl *relay) {
		rl.resolver = failingDNS
		rl.logf = logs.logf
	})
	open := startRelayWith(t, true, nil, func(rl *relay) { rl.logf = logs.logf })
	for _, c := range []struct {
		tr     testRelay
		target string
		want   string
	}{
		{tr, "no-such-host.example:443", "CONNECT no-such-host.example:443 -> 502 (dns_error): "},
		{tr, "10.0.0.1:443", "CONNECT 10.0.0.1:443 -> 403 (destination_ip_prohibited): destination not allowed"},
		{open, refused, "CONNECT " + refused + " -> 502 (connection_refused): "},
	} {
		resp, _ := c.tr.h2Connect(t, c.target, keyHeaders())
		if resp.StatusCode < 400 {
			t.Fatalf("%s: status %d, want an error", c.target, resp.StatusCode)
		}
		if !logs.has(c.want) {
			t.Fatalf("no log line containing %q in %q", c.want, logs.all())
		}
	}
}

func TestAuthFailuresLoggedWithoutSecrets(t *testing.T) {
	echo := echoServer(t)
	logs := &logCapture{}
	tr := startRelayWith(t, true, nil, func(rl *relay) { rl.logf = logs.logf })
	const wrongKey = "wrong-key-should-not-be-logged-123"
	// Right key with the wrong user: the real secret is on the wire.
	resp, _ := tr.h2Connect(t, echo, basicHeaders("admin", testKey))
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("status %d, want 407", resp.StatusCode)
	}
	resp, _ = tr.h2Connect(t, echo, http.Header{keyHeader: {wrongKey}})
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("status %d, want 407", resp.StatusCode)
	}
	_, _, h1 := tr.h1Connect(t, echo, "Proxy-Authorization: Basic "+base64.StdEncoding.EncodeToString([]byte(basicUser+":"+wrongKey))+"\r\n")
	if h1.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("h1 status %d, want 407", h1.StatusCode)
	}
	// A successful tunnel logs nothing.
	ok, _ := tr.h2Connect(t, echo, keyHeaders())
	if ok.StatusCode != http.StatusOK {
		t.Fatalf("status %d, want 200", ok.StatusCode)
	}
	lines := logs.all()
	if len(lines) != 3 {
		t.Fatalf("want 3 log lines, got %q", lines)
	}
	want := "CONNECT " + echo + " -> 407 (unauthorized)"
	secrets := []string{
		testKey, wrongKey, keyHeader, "Proxy-Authorization", "Basic ",
		base64.StdEncoding.EncodeToString([]byte("admin:" + testKey)),
		base64.StdEncoding.EncodeToString([]byte(basicUser + ":" + wrongKey)),
	}
	for _, line := range lines {
		if line != want {
			t.Errorf("log line %q, want %q", line, want)
		}
		for _, s := range secrets {
			if strings.Contains(line, s) {
				t.Errorf("log line %q leaks %q", line, s)
			}
		}
	}
}

func TestNonConnectNotLogged(t *testing.T) {
	logs := &logCapture{}
	tr := startRelayWith(t, true, nil, func(rl *relay) { rl.logf = logs.logf })
	resp, err := tr.h2Client(t).Get("https://" + tr.addr + "/wp-login.php")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if lines := logs.all(); len(lines) != 0 {
		t.Fatalf("scanner 404 logged: %q", lines)
	}
}

func TestLogTargetCannotForgeLines(t *testing.T) {
	if got := logTarget("example.com:443"); got != "example.com:443" {
		t.Fatalf("plain target %q", got)
	}
	if got := logTarget("evil\nCONNECT x -> 200"); strings.ContainsAny(got, "\r\n") {
		t.Fatalf("newline survived: %q", got)
	}
	long := logTarget(strings.Repeat("a", 5000))
	if len(long) > maxLoggedTarget+3 {
		t.Fatalf("long target logged at %d bytes", len(long))
	}
	if got := logTarget(""); got != `""` {
		t.Fatalf("empty target %q", got)
	}
}

func TestDNSDialTimeoutFailsOverFast(t *testing.T) {
	if dnsDialTimeout != 3*time.Second {
		t.Fatalf("dnsDialTimeout %v, want 3s", dnsDialTimeout)
	}
}

// eventSink is a fake gateway /api/relay/event endpoint that keeps every event.
type eventSink struct {
	mu     sync.Mutex
	events []event
	raw    []map[string]any
}

func newEventSink(t *testing.T) (*eventSink, *notifier) {
	t.Helper()
	s := &eventSink{}
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var ev event
		var raw map[string]any
		_ = json.Unmarshal(body, &ev)
		_ = json.Unmarshal(body, &raw)
		s.mu.Lock()
		s.events = append(s.events, ev)
		s.raw = append(s.raw, raw)
		s.mu.Unlock()
	}))
	t.Cleanup(gw.Close)
	return s, newNotifier(gw.URL, "internal-secret")
}

// waitFor polls until match finds an event, and fails the test otherwise.
func (s *eventSink) waitFor(t *testing.T, what string, match func(event) bool) event {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		for _, ev := range s.events {
			if match(ev) {
				s.mu.Unlock()
				return ev
			}
		}
		s.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t.Fatalf("no %s event in %+v", what, s.events)
	return event{}
}

func (s *eventSink) count(match func(event) bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, ev := range s.events {
		if match(ev) {
			n++
		}
	}
	return n
}

func TestProfileVersionHeaderParsing(t *testing.T) {
	for _, c := range []struct {
		header []string
		want   int
	}{
		{nil, 1}, // pre-v3.7.2 profiles send no header
		{[]string{""}, 1},
		{[]string{"   "}, 1},
		{[]string{"2"}, 2},
		{[]string{" 3 "}, 3},
		{[]string{"10000"}, 10000},
		{[]string{"10001"}, 1},
		{[]string{"0"}, 1},
		{[]string{"-2"}, 1},
		{[]string{"+2"}, 1},
		{[]string{"02"}, 1},
		{[]string{"2.0"}, 1},
		{[]string{"v2"}, 1},
		{[]string{"99999999999999999999"}, 1},
	} {
		r := httptest.NewRequest(http.MethodConnect, "https://relay.example/", nil)
		for _, v := range c.header {
			r.Header.Add(profileVersionHeader, v)
		}
		if got := profileVersion(r); got != c.want {
			t.Errorf("header %q: version %d, want %d", c.header, got, c.want)
		}
	}
}

func TestConnectEventCarriesProfileVersion(t *testing.T) {
	sink, n := newEventSink(t)
	echo := echoServer(t)
	tr := startRelay(t, true, n)

	v2 := keyHeaders()
	v2.Set(profileVersionHeader, "2")
	resp, pw := tr.h2Connect(t, echo, v2)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("v2 status %d", resp.StatusCode)
	}
	roundTrip(t, pw, resp.Body, "v2")
	sink.waitFor(t, "v2 connect", func(ev event) bool { return ev.Event == "connect" && ev.ProfileVersion == 2 })

	resp, pw = tr.h2Connect(t, echo, keyHeaders()) // no header: an old profile
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("v1 status %d (no --min-profile-version must accept every profile)", resp.StatusCode)
	}
	roundTrip(t, pw, resp.Body, "v1")
	sink.waitFor(t, "v1 connect", func(ev event) bool { return ev.Event == "connect" && ev.ProfileVersion == 1 })

	// Only connect events say which profile connected; byte counts and
	// disconnects leave the field out of the JSON.
	pw.Close()
	_, _ = io.ReadAll(resp.Body)
	sink.waitFor(t, "disconnect", func(ev event) bool { return ev.Event == "disconnect" })
	sink.mu.Lock()
	defer sink.mu.Unlock()
	for _, raw := range sink.raw {
		if _, has := raw["profile_version"]; has && raw["event"] != "connect" {
			t.Fatalf("%v event carries profile_version", raw)
		}
	}
}

func TestMinProfileVersionRefusesOutdatedProfiles(t *testing.T) {
	sink, n := newEventSink(t)
	logs := &logCapture{}
	echo := echoServer(t)
	tr := startRelayWith(t, true, n, func(rl *relay) {
		rl.minProfileVersion = 2
		rl.logf = logs.logf
	})

	for _, hdr := range []http.Header{
		keyHeaders(),
		{keyHeader: {testKey}, profileVersionHeader: {"1"}},
		{keyHeader: {testKey}, profileVersionHeader: {"garbage"}},
	} {
		resp, _ := tr.h2Connect(t, echo, hdr)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("outdated profile %v: status %d, want 403", hdr[profileVersionHeader], resp.StatusCode)
		}
		if got := resp.Header.Get("Proxy-Status"); got != "freevpn-relay; error=proxy_configuration_error" {
			t.Fatalf("outdated profile Proxy-Status %q", got)
		}
	}
	want := "CONNECT " + echo + " -> 403 (proxy_configuration_error): profile v1 < required v2"
	if !logs.has(want) {
		t.Fatalf("no log line containing %q in %q", want, logs.all())
	}
	// The gateway hears about the outdated profile without a connection
	// being counted: an activity event with no bytes.
	ev := sink.waitFor(t, "outdated activity", func(ev event) bool {
		return ev.Event == "activity" && ev.ProfileVersion == 1
	})
	if ev.RX != 0 || ev.TX != 0 {
		t.Fatalf("outdated activity event carries bytes: %+v", ev)
	}
	if c := sink.count(func(ev event) bool { return ev.Event == "connect" || ev.Event == "disconnect" }); c != 0 {
		t.Fatalf("refused CONNECTs sent %d connect/disconnect events", c)
	}

	current := keyHeaders()
	current.Set(profileVersionHeader, "2")
	resp, pw := tr.h2Connect(t, echo, current)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("v2 profile: status %d, want 200", resp.StatusCode)
	}
	roundTrip(t, pw, resp.Body, "current profile")
	sink.waitFor(t, "v2 connect", func(ev event) bool { return ev.Event == "connect" && ev.ProfileVersion == 2 })

	newer := keyHeaders()
	newer.Set(profileVersionHeader, "3")
	resp, _ = tr.h2Connect(t, echo, newer)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("v3 profile: status %d, want 200", resp.StatusCode)
	}
}

func TestMinProfileVersionStillChecksAuthFirst(t *testing.T) {
	logs := &logCapture{}
	tr := startRelayWith(t, true, nil, func(rl *relay) {
		rl.minProfileVersion = 2
		rl.logf = logs.logf
	})
	resp, _ := tr.h2Connect(t, echoServer(t), http.Header{keyHeader: {"wrong-key-wrong-key"}})
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("status %d, want 407", resp.StatusCode)
	}
	if logs.has("proxy_configuration_error") {
		t.Fatalf("unauthorized CONNECT reached the profile check: %q", logs.all())
	}
}

func TestParseConfigMinProfileVersion(t *testing.T) {
	cfg, err := parseConfig(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MinProfileVersion != 0 {
		t.Fatalf("min-profile-version defaults to %d, want 0", cfg.MinProfileVersion)
	}
	if cfg, err = parseConfig([]string{"--min-profile-version", "2"}); err != nil || cfg.MinProfileVersion != 2 {
		t.Fatalf("--min-profile-version 2: %d, %v", cfg.MinProfileVersion, err)
	}
	if newRelay(cfg, testKey, nil).minProfileVersion != 2 {
		t.Fatal("newRelay dropped MinProfileVersion")
	}
	for _, bad := range []string{"-1", "abc", "10001"} {
		if _, err := parseConfig([]string{"--min-profile-version", bad}); err == nil {
			t.Fatalf("--min-profile-version %s accepted", bad)
		}
	}
}

// The dialer is handed the canonical port: "+443" and "0443" both parse as
// 443, and the connection must go to exactly that port.
func TestDialUsesCanonicalPort(t *testing.T) {
	echo := echoServer(t)
	_, port, _ := net.SplitHostPort(echo)
	rl := newRelay(config{AllowPrivate: true, MaxTunnels: 1}, testKey, nil)
	for _, target := range []string{"127.0.0.1:+" + port, "127.0.0.1:0" + port, "[127.0.0.1]:" + port} {
		conn, err := rl.dial(context.Background(), target)
		if err != nil {
			t.Fatalf("%s: %v", target, err)
		}
		if got := conn.RemoteAddr().String(); got != echo {
			t.Fatalf("%s dialed %s, want %s", target, got, echo)
		}
		conn.Close()
	}
}

func TestEventsCarryTheOpenTunnelCount(t *testing.T) {
	sink, n := newEventSink(t)
	echo := echoServer(t)
	tr := startRelay(t, true, n)
	resp, pw := tr.h2Connect(t, echo, keyHeaders())
	roundTrip(t, pw, resp.Body, "one")
	sink.waitFor(t, "connect", func(ev event) bool { return ev.Event == "connect" && ev.Active == 1 })
	pw.Close()
	_, _ = io.ReadAll(resp.Body)
	sink.waitFor(t, "disconnect", func(ev event) bool { return ev.Event == "disconnect" && ev.Active == 0 })
	sink.mu.Lock()
	defer sink.mu.Unlock()
	for _, raw := range sink.raw {
		// Always present, 0 included: the gateway resyncs to it.
		if _, has := raw["active"]; !has {
			t.Fatalf("%v event has no active count", raw)
		}
	}
}

func TestEventCountsFollowQueueOrder(t *testing.T) {
	sink, n := newEventSink(t)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n.sendDelta(event{Event: "connect"}, 1)
			n.sendDelta(event{Event: "disconnect"}, -1)
		}()
	}
	wg.Wait()
	deadline := time.Now().Add(5 * time.Second)
	for sink.count(func(event) bool { return true }) < 100 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	// Delivered in the order they were counted: the last one says 0, and no
	// connect ever reports fewer tunnels than the event before it implies.
	prev := int64(0)
	for _, ev := range sink.events {
		want := prev + 1
		if ev.Event == "disconnect" {
			want = prev - 1
		}
		if ev.Active != want {
			t.Fatalf("event %+v after count %d", ev, prev)
		}
		prev = ev.Active
	}
	if prev != 0 {
		t.Fatalf("final count %d", prev)
	}
}

func TestLostEventIsResynced(t *testing.T) {
	var mu sync.Mutex
	var events []event
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev event
		_ = json.NewDecoder(r.Body).Decode(&ev)
		mu.Lock()
		defer mu.Unlock()
		if ev.Event == "disconnect" {
			// The gateway is stalled: this POST fails like a timeout would.
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		events = append(events, ev)
	}))
	defer gw.Close()
	n := newNotifier(gw.URL, "internal-secret")
	n.sendDelta(event{Event: "connect"}, 1)
	n.sendDelta(event{Event: "disconnect"}, -1)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		for _, ev := range events {
			if ev.Event == "activity" && ev.Active == 0 && ev.RX == 0 && ev.TX == 0 {
				mu.Unlock()
				if n.lost.Load() {
					t.Fatal("resync delivered but still marked lost")
				}
				return
			}
		}
		mu.Unlock()
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	t.Fatalf("no resync after a lost disconnect: %+v", events)
}

func TestDroppedEventIsMarkedLost(t *testing.T) {
	n := &notifier{queue: make(chan event, 1)} // no run(): the queue stays full
	n.sendDelta(event{Event: "connect"}, 1)
	if n.lost.Load() {
		t.Fatal("queued event marked lost")
	}
	n.sendDelta(event{Event: "disconnect"}, -1)
	if !n.lost.Load() {
		t.Fatal("dropped event not marked lost")
	}
	if n.active != 0 {
		t.Fatalf("count %d after a dropped disconnect, want 0", n.active)
	}
}

func TestRejectedEventIsNotRetried(t *testing.T) {
	done := make(chan struct{}, 4)
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden) // a wrong key stays wrong: no resync loop
		done <- struct{}{}
	}))
	defer gw.Close()
	n := newNotifier(gw.URL, "wrong")
	n.sendDelta(event{Event: "connect"}, 1)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("event never posted")
	}
	time.Sleep(50 * time.Millisecond)
	if n.lost.Load() {
		t.Fatal("a 4xx answer marked the event lost")
	}
}
