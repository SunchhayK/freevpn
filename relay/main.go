// Command freevpn-relay is the FreeVPN gateway's Apple Network Relay server.
//
// iOS 17+ and macOS 14+ route traffic through it when a
// com.apple.relay.managed profile names it as the HTTP2RelayURL. Each TCP
// flow arrives as an authenticated HTTP/2 CONNECT stream (HTTP/1.1 CONNECT
// is accepted too). Outbound sockets and DNS carry SO_MARK 0x100 so the
// gateway's policy routing pins them to tun0 and its FREEVPN_OUT kill switch
// applies, exactly like the Quick Tunnel's sing-box sockets.
//
// Standard library only.
package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	keyHeader       = "X-FreeVPN-Relay-Key"
	internalHeader  = "X-FreeVPN-Internal-Key"
	basicUser       = "freevpn"
	dialTimeout     = 15 * time.Second
	copyBufferSize  = 32 * 1024
	activityEvery   = time.Second
	notifyTimeout   = 3 * time.Second
	notifyQueueSize = 4096
	minKeyLength    = 16
	// A tunnel with no bytes in either direction for this long is closed, so an
	// authenticated client that goes quiet cannot pin sockets forever.
	tunnelIdle        = 10 * time.Minute
	defaultMaxTunnels = 512
)

type config struct {
	Listen           string
	CertFile         string
	KeyFile          string
	RelayKeyFile     string
	Fwmark           int
	DNS              []string
	AllowPrivate     bool
	NotifyURL        string
	NotifySecretFile string
	MaxTunnels       int
}

// blockedPrefixes are destinations the relay refuses unless --allow-private,
// so the public relay cannot reach the host, the LAN or the container network.
var blockedPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8",      // "this" network
		"10.0.0.0/8",     // RFC 1918
		"100.64.0.0/10",  // CGNAT (also Tailscale)
		"127.0.0.0/8",    // loopback
		"169.254.0.0/16", // link-local
		"172.16.0.0/12",  // RFC 1918
		"192.0.0.0/24",   // IETF protocol assignments
		"192.168.0.0/16", // RFC 1918
		"198.18.0.0/15",  // benchmarking
		"224.0.0.0/4",    // multicast
		"240.0.0.0/4",    // reserved + broadcast
		"::/128",         // unspecified
		"::1/128",        // loopback
		"fc00::/7",       // unique local
		"fe80::/10",      // link-local
		"ff00::/8",       // multicast
		"64:ff9b:1::/48", // local-use NAT64
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// blockedIP reports whether ip is a loopback, private, link-local, CGNAT,
// multicast, reserved or unspecified address.
func blockedIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return true
	}
	for _, p := range blockedPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// --- TLS certificate hot reload --------------------------------------------

// certLoader serves the certificate at certFile/keyFile and reloads it when
// either file's mtime or size changes, so a renewal needs no restart.
type certLoader struct {
	certFile, keyFile string
	checkEvery        time.Duration

	mu        sync.Mutex
	cert      *tls.Certificate
	stamp     string
	lastCheck time.Time
}

func newCertLoader(certFile, keyFile string, checkEvery time.Duration) (*certLoader, error) {
	l := &certLoader{certFile: certFile, keyFile: keyFile, checkEvery: checkEvery}
	if err := l.reload(); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *certLoader) fileStamp() (string, error) {
	var parts []string
	for _, name := range []string{l.certFile, l.keyFile} {
		st, err := os.Stat(name)
		if err != nil {
			return "", err
		}
		parts = append(parts, fmt.Sprintf("%d:%d", st.ModTime().UnixNano(), st.Size()))
	}
	return strings.Join(parts, "|"), nil
}

// reload must be called with l.mu held, or before the loader is shared.
func (l *certLoader) reload() error {
	stamp, err := l.fileStamp()
	if err != nil {
		return err
	}
	cert, err := tls.LoadX509KeyPair(l.certFile, l.keyFile)
	if err != nil {
		return err
	}
	l.cert, l.stamp = &cert, stamp
	return nil
}

func (l *certLoader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if now.Sub(l.lastCheck) >= l.checkEvery {
		l.lastCheck = now
		if stamp, err := l.fileStamp(); err == nil && stamp != l.stamp {
			// A half-written renewal keeps serving the old certificate; the
			// next check retries.
			if err := l.reload(); err != nil {
				log.Printf("certificate reload failed, keeping the old one: %v", err)
			} else {
				log.Printf("reloaded TLS certificate %s", l.certFile)
			}
		}
	}
	return l.cert, nil
}

// --- gateway notifications -------------------------------------------------

type event struct {
	Event string `json:"event"`
	RX    int64  `json:"rx"`
	TX    int64  `json:"tx"`
}

// notifier reports connect/activity/disconnect to the gateway web app so its
// tunnel stats and phone auto-connect see Apple Network Relay clients.
type notifier struct {
	url    string
	secret string
	client *http.Client
	queue  chan event
	rx, tx atomic.Int64
}

func newNotifier(url, secret string) *notifier {
	if url == "" {
		return nil
	}
	n := &notifier{
		url:    url,
		secret: secret,
		// Loopback only: never route the notification through a proxy.
		client: &http.Client{Timeout: notifyTimeout, Transport: &http.Transport{Proxy: nil}},
		queue:  make(chan event, notifyQueueSize),
	}
	go n.run()
	go n.flushLoop()
	return n
}

func (n *notifier) send(ev event) {
	if n == nil {
		return
	}
	select {
	case n.queue <- ev:
	default: // never block a tunnel on the gateway being slow
	}
}

func (n *notifier) addBytes(rx, tx int64) {
	if n == nil {
		return
	}
	n.rx.Add(rx)
	n.tx.Add(tx)
}

func (n *notifier) flushLoop() {
	t := time.NewTicker(activityEvery)
	defer t.Stop()
	for range t.C {
		rx, tx := n.rx.Swap(0), n.tx.Swap(0)
		if rx != 0 || tx != 0 {
			n.send(event{Event: "activity", RX: rx, TX: tx})
		}
	}
}

func (n *notifier) run() {
	for ev := range n.queue {
		body, _ := json.Marshal(ev)
		req, err := http.NewRequest(http.MethodPost, n.url, bytes.NewReader(body))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(internalHeader, n.secret)
		resp, err := n.client.Do(req)
		if err != nil {
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
}

// --- relay -----------------------------------------------------------------

type relay struct {
	key          []byte
	allowPrivate bool
	dialer       *net.Dialer
	resolver     *net.Resolver
	notify       *notifier
	// slots bounds concurrent tunnels; a full channel answers 503.
	slots chan struct{}
}

func newRelay(cfg config, key string, n *notifier) *relay {
	control := markControl(cfg.Fwmark)
	dialer := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second, Control: control}
	resolver := net.DefaultResolver
	if len(cfg.DNS) > 0 {
		servers := append([]string(nil), cfg.DNS...)
		var next atomic.Uint32
		resolver = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				// Rotate across the configured servers; the mark sends DNS
				// out tun0 too. TCP is only used for truncated answers.
				server := servers[int(next.Add(1)-1)%len(servers)]
				proto := "udp4"
				if strings.HasPrefix(network, "tcp") {
					proto = "tcp4"
				}
				d := net.Dialer{Timeout: 5 * time.Second, Control: control}
				return d.DialContext(ctx, proto, server)
			},
		}
	}
	maxTunnels := cfg.MaxTunnels
	if maxTunnels <= 0 {
		maxTunnels = defaultMaxTunnels
	}
	return &relay{
		key: []byte(key), allowPrivate: cfg.AllowPrivate, dialer: dialer, resolver: resolver, notify: n,
		slots: make(chan struct{}, maxTunnels),
	}
}

func (rl *relay) authorized(r *http.Request) bool {
	if v := r.Header.Get(keyHeader); v != "" {
		return subtle.ConstantTimeCompare([]byte(v), rl.key) == 1
	}
	v := r.Header.Get("Proxy-Authorization")
	scheme, encoded, ok := strings.Cut(v, " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return false
	}
	user, pass, ok := strings.Cut(string(raw), ":")
	if !ok {
		return false
	}
	userOK := subtle.ConstantTimeCompare([]byte(user), []byte(basicUser))
	passOK := subtle.ConstantTimeCompare([]byte(pass), rl.key)
	return userOK&passOK == 1
}

var errBlocked = errors.New("destination not allowed")

// dial resolves target (IPv4 only: the OpenVPN egress has no IPv6) and
// connects to the first allowed address that answers.
func (rl *relay) dial(ctx context.Context, target string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	if p, err := strconv.Atoi(port); err != nil || p <= 0 || p > 65535 {
		return nil, fmt.Errorf("bad port %q", port)
	}
	var addrs []netip.Addr
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		addrs = []netip.Addr{ip.Unmap()}
	} else {
		ips, err := rl.resolver.LookupNetIP(ctx, "ip4", host)
		if err != nil {
			return nil, err
		}
		for _, ip := range ips {
			addrs = append(addrs, ip.Unmap())
		}
	}
	var allowed []netip.Addr
	for _, ip := range addrs {
		if !ip.Is4() {
			continue
		}
		if !rl.allowPrivate && blockedIP(ip) {
			continue
		}
		allowed = append(allowed, ip)
	}
	if len(allowed) == 0 {
		return nil, errBlocked
	}
	var lastErr error
	for _, ip := range allowed {
		conn, err := rl.dialer.DialContext(ctx, "tcp4", net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

func (rl *relay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		// Nothing to see for scanners hitting the public URL.
		http.Error(w, "404 page not found", http.StatusNotFound)
		return
	}
	if !rl.authorized(r) {
		w.Header().Set("Proxy-Authenticate", `Basic realm="FreeVPN"`)
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	}
	if r.ProtoMajor == 2 && r.Proto != "HTTP/2.0" {
		// Extended CONNECT (e.g. connect-udp) is not supported.
		http.Error(w, "unsupported protocol", http.StatusNotImplemented)
		return
	}
	target := r.Host
	if target == "" && r.URL != nil {
		target = r.URL.Host
	}
	select {
	case rl.slots <- struct{}{}:
		defer func() { <-rl.slots }()
	default:
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), dialTimeout)
	upstream, err := rl.dial(ctx, target)
	cancel()
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, errBlocked) {
			status = http.StatusForbidden
		}
		http.Error(w, http.StatusText(status), status)
		return
	}
	rl.notify.send(event{Event: "connect"})
	defer rl.notify.send(event{Event: "disconnect"})
	// Both directions pass through the upstream socket, so refreshing its
	// deadline on every read and write is a full idle timeout for the tunnel.
	upstream = &idleConn{Conn: upstream, idle: tunnelIdle}
	if r.ProtoMajor >= 2 {
		rl.serveH2(w, r, upstream)
	} else {
		rl.serveH1(w, upstream)
	}
}

// flushWriter flushes the HTTP/2 stream after every write so interactive
// protocols (TLS handshakes, SSH) never sit in a buffer.
type flushWriter struct {
	w  io.Writer
	rc *http.ResponseController
}

func (f flushWriter) Write(p []byte) (int, error) {
	n, err := f.w.Write(p)
	if err == nil {
		err = f.rc.Flush()
	}
	return n, err
}

// countingWriter reports bytes to the gateway as they pass.
type countingWriter struct {
	w   io.Writer
	add func(int64)
}

func (c countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.add(int64(n))
	return n, err
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

// idleConn fails a Read or Write once the connection has carried nothing in
// either direction for idle; every successful operation pushes the deadline.
type idleConn struct {
	net.Conn
	idle time.Duration
}

func (c *idleConn) Read(p []byte) (int, error) {
	_ = c.Conn.SetDeadline(time.Now().Add(c.idle))
	return c.Conn.Read(p)
}

func (c *idleConn) Write(p []byte) (int, error) {
	_ = c.Conn.SetDeadline(time.Now().Add(c.idle))
	return c.Conn.Write(p)
}

// CloseWrite keeps the half-close that closeWrite relies on.
func (c *idleConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (rl *relay) addRX(n int64) { rl.notify.addBytes(n, 0) }
func (rl *relay) addTX(n int64) { rl.notify.addBytes(0, n) }

func (rl *relay) serveH2(w http.ResponseWriter, r *http.Request, upstream net.Conn) {
	defer upstream.Close()
	rc := http.NewResponseController(w)
	w.WriteHeader(http.StatusOK)
	if err := rc.Flush(); err != nil {
		return
	}
	// A reset stream or a closed client connection cancels the context.
	stop := context.AfterFunc(r.Context(), func() { upstream.Close() })
	defer stop()

	go func() {
		buf := make([]byte, copyBufferSize)
		_, _ = io.CopyBuffer(countingWriter{upstream, rl.addRX}, r.Body, buf)
		// END_STREAM from the client: half-close so the server sees EOF
		// while its response keeps streaming back.
		closeWrite(upstream)
	}()
	buf := make([]byte, copyBufferSize)
	_, _ = io.CopyBuffer(countingWriter{flushWriter{w, rc}, rl.addTX}, upstream, buf)
	// Returning ends the response stream (END_STREAM) and closes r.Body.
}

func (rl *relay) serveH1(w http.ResponseWriter, upstream net.Conn) {
	defer upstream.Close()
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	client, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	// The hijacked socket inherits the header-read deadline; replace it with
	// the same rolling idle deadline the upstream side has.
	_ = client.SetDeadline(time.Time{})
	client = &idleConn{Conn: client, idle: tunnelIdle}
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, copyBufferSize)
		// brw.Reader first drains anything the server already buffered.
		var src io.Reader = client
		if brw != nil && brw.Reader.Buffered() > 0 {
			src = io.MultiReader(io.LimitReader(brw.Reader, int64(brw.Reader.Buffered())), client)
		}
		_, _ = io.CopyBuffer(countingWriter{upstream, rl.addRX}, src, buf)
		closeWrite(upstream)
	}()
	buf := make([]byte, copyBufferSize)
	_, _ = io.CopyBuffer(countingWriter{client, rl.addTX}, upstream, buf)
	closeWrite(client)
	<-done
}

// --- wiring ----------------------------------------------------------------

func readSecret(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

func newServer(rl *relay, certs *certLoader) *http.Server {
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)
	return &http.Server{
		Handler:           rl,
		Protocols:         &protocols,
		ReadHeaderTimeout: 15 * time.Second,
		// Idle keep-alive connections (not hijacked tunnels) are closed so an
		// authenticated client cannot pin unbounded sockets by going quiet.
		IdleTimeout: 2 * time.Minute,
		ErrorLog:    log.New(io.Discard, "", 0), // TLS scanner noise
		TLSConfig: &tls.Config{
			MinVersion:     tls.VersionTLS12,
			NextProtos:     []string{"h2", "http/1.1"},
			GetCertificate: certs.GetCertificate,
		},
	}
}

func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			if _, _, err := net.SplitHostPort(part); err != nil {
				part = net.JoinHostPort(part, "53")
			}
			out = append(out, part)
		}
	}
	return out
}

func parseConfig(args []string) (config, error) {
	fs := flag.NewFlagSet("freevpn-relay", flag.ContinueOnError)
	var cfg config
	var fwmark, dns string
	fs.StringVar(&cfg.Listen, "listen", ":8443", "TLS listen address")
	fs.StringVar(&cfg.CertFile, "cert", "/certs/relay.crt", "TLS certificate (PEM), reloaded when it changes")
	fs.StringVar(&cfg.KeyFile, "key", "/certs/relay.key", "TLS private key (PEM)")
	fs.StringVar(&cfg.RelayKeyFile, "key-file", "/data/tunnel/relay_key", "file holding the relay auth key")
	fs.StringVar(&fwmark, "fwmark", "0x100", "SO_MARK for outbound sockets and DNS (0 disables; Linux only)")
	fs.StringVar(&dns, "dns", "1.1.1.1:53,9.9.9.9:53", "comma-separated DNS servers (empty uses the system resolver)")
	fs.BoolVar(&cfg.AllowPrivate, "allow-private", false, "allow loopback/private/link-local/CGNAT destinations")
	fs.StringVar(&cfg.NotifyURL, "notify-url", "", "loopback URL for connect/activity/disconnect events")
	fs.StringVar(&cfg.NotifySecretFile, "notify-secret-file", "", "file holding the X-FreeVPN-Internal-Key value")
	fs.IntVar(&cfg.MaxTunnels, "max-tunnels", defaultMaxTunnels, "concurrent CONNECT tunnels before answering 503")
	if err := fs.Parse(args); err != nil {
		return cfg, err
	}
	mark, err := strconv.ParseUint(fwmark, 0, 32)
	if err != nil {
		return cfg, fmt.Errorf("bad --fwmark %q: %w", fwmark, err)
	}
	cfg.Fwmark = int(mark)
	cfg.DNS = splitList(dns)
	return cfg, nil
}

func run(args []string) error {
	cfg, err := parseConfig(args)
	if err != nil {
		return err
	}
	key, err := readSecret(cfg.RelayKeyFile)
	if err != nil {
		return fmt.Errorf("relay key: %w", err)
	}
	if len(key) < minKeyLength {
		return fmt.Errorf("relay key in %s is shorter than %d characters", cfg.RelayKeyFile, minKeyLength)
	}
	certs, err := newCertLoader(cfg.CertFile, cfg.KeyFile, 5*time.Second)
	if err != nil {
		return fmt.Errorf("TLS certificate: %w", err)
	}
	var n *notifier
	if cfg.NotifyURL != "" {
		secret := ""
		if cfg.NotifySecretFile != "" {
			if secret, err = readSecret(cfg.NotifySecretFile); err != nil {
				return fmt.Errorf("notify secret: %w", err)
			}
		}
		n = newNotifier(cfg.NotifyURL, secret)
	}
	srv := newServer(newRelay(cfg, key, n), certs)
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sigs
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		_ = srv.Close()
	}()
	log.Printf("freevpn-relay listening on %s (h2, http/1.1)", ln.Addr())
	if err := srv.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func main() {
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("freevpn-relay: ")
	if err := run(os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}
