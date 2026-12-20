// Command freevpn-relay is the FreeVPN gateway's Apple Network Relay server.
//
// iOS 17+ and macOS 14+ route traffic through it when a
// com.apple.relay.managed profile names it as the HTTP2RelayURL. Each TCP
// flow arrives as an authenticated HTTP/2 CONNECT stream (HTTP/1.1 CONNECT
// is accepted too). Outbound sockets and DNS carry SO_MARK 0x100 so the
// gateway's policy routing pins them to tun0 and its FREEVPN_OUT kill switch
// applies, exactly like the Quick Tunnel's sing-box sockets.
//
// SIGHUP closes every open tunnel without stopping the server. The gateway
// sends it when tun0 goes down or changes, so phones reconnect at once over
// the new route instead of waiting on sockets bound to the old one.
//
// Error responses carry an RFC 9209 Proxy-Status header. Without it iOS
// reports any non-2xx answer as "Unknown server error" on the relay. Each
// refused CONNECT also logs one line (target, status, error type, cause) so
// those errors can be traced; credentials and headers are never logged.
//
// Each CONNECT may carry X-FreeVPN-Profile-Version, the version of the
// installed .mobileconfig (missing means v1, from before the header existed).
// It rides along on connect events so the gateway can ask outdated phones to
// reinstall, and --min-profile-version refuses older profiles outright.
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
	dnsDialTimeout  = 3 * time.Second
	copyBufferSize  = 32 * 1024
	activityEvery   = time.Second
	notifyTimeout   = 3 * time.Second
	notifyQueueSize = 4096
	minKeyLength    = 16
	// A tunnel with no bytes in either direction for this long is closed, so an
	// authenticated client that goes quiet cannot pin sockets forever.
	tunnelIdle        = 10 * time.Minute
	defaultMaxTunnels = 512
	// maxLoggedTarget caps how much of a client-chosen CONNECT target a log
	// line repeats.
	maxLoggedTarget = 256
)

const (
	// profileVersionHeader carries the installed profile's version.
	profileVersionHeader = "X-FreeVPN-Profile-Version"
	// maxProfileVersion caps the header so a client cannot report nonsense.
	maxProfileVersion = 10000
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
	// MinProfileVersion refuses CONNECTs from older profiles (0 accepts all).
	MinProfileVersion int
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
	Event          string `json:"event"`
	RX             int64  `json:"rx"`
	TX             int64  `json:"tx"`
	ProfileVersion int    `json:"profile_version,omitempty"`
	// Active is this relay's open-tunnel count once the event happened. The
	// gateway adopts it, so a lost connect or disconnect self-corrects;
	// gateways that predate the field ignore it.
	Active int64 `json:"active"`
}

// notifier reports connect/activity/disconnect to the gateway web app so its
// tunnel stats and phone auto-connect see Apple Network Relay clients.
type notifier struct {
	url    string
	secret string
	client *http.Client
	queue  chan event
	rx, tx atomic.Int64
	// mu orders counting with queueing: events reach the gateway in the
	// order their Active counts were taken.
	mu     sync.Mutex
	active int64
	// lost is set when an event is dropped (queue full) or its POST fails;
	// the next flush resends the current count.
	lost atomic.Bool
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

func (n *notifier) send(ev event) { n.sendDelta(ev, 0) }

// sendDelta moves the open-tunnel count by delta (+1 connect, -1 disconnect)
// and queues ev stamped with the new count.
func (n *notifier) sendDelta(ev event, delta int64) {
	if n == nil {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.active += delta
	ev.Active = n.active
	select {
	case n.queue <- ev:
	default: // never block a tunnel on the gateway being slow
		n.lost.Store(true)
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
		// After a lost event, any event carries the current count; a
		// byte-less activity resends it when no bytes moved.
		if rx != 0 || tx != 0 || n.lost.Swap(false) {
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
			n.lost.Store(true)
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode >= 500 {
			// A 4xx (wrong key, bad body) would fail again: no resync loop.
			n.lost.Store(true)
		}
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
	// logf records refused CONNECTs (log.Printf; tests capture it).
	logf func(format string, args ...any)
	// minProfileVersion refuses older profiles when > 0.
	minProfileVersion int

	mu      sync.Mutex
	tunnels map[*tunnel]struct{}
}

// tunnel tracks one CONNECT stream so resetTunnels can tear it down: first
// the dial's cancel func, then the sockets once they exist.
type tunnel struct {
	mu      sync.Mutex
	closers []func()
	reset   bool
}

// onReset registers f to run when the tunnel is reset. If the reset already
// happened, f runs now and onReset reports false.
func (t *tunnel) onReset(f func()) bool {
	t.mu.Lock()
	if t.reset {
		t.mu.Unlock()
		f()
		return false
	}
	t.closers = append(t.closers, f)
	t.mu.Unlock()
	return true
}

func (t *tunnel) wasReset() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.reset
}

func (t *tunnel) fire() {
	t.mu.Lock()
	if t.reset {
		t.mu.Unlock()
		return
	}
	t.reset = true
	closers := t.closers
	t.closers = nil
	t.mu.Unlock()
	for _, f := range closers {
		f()
	}
}

func (rl *relay) track() *tunnel {
	t := &tunnel{}
	rl.mu.Lock()
	rl.tunnels[t] = struct{}{}
	rl.mu.Unlock()
	return t
}

func (rl *relay) untrack(t *tunnel) {
	rl.mu.Lock()
	delete(rl.tunnels, t)
	rl.mu.Unlock()
}

// resetTunnels closes every open tunnel and cancels every dial in progress.
// Sockets bound to a tun0 that no longer exists would otherwise blackhole
// until tunnelIdle. The server keeps accepting new tunnels. It returns the
// number of tunnels it closed.
func (rl *relay) resetTunnels() int {
	rl.mu.Lock()
	open := make([]*tunnel, 0, len(rl.tunnels))
	for t := range rl.tunnels {
		open = append(open, t)
	}
	rl.mu.Unlock()
	for _, t := range open {
		t.fire()
	}
	return len(open)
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
				// Short per-server timeout: a dropped UDP packet fails over
				// to the next server instead of eating the dial budget.
				d := net.Dialer{Timeout: dnsDialTimeout, Control: control}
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
		slots: make(chan struct{}, maxTunnels), tunnels: make(map[*tunnel]struct{}),
		logf: log.Printf, minProfileVersion: cfg.MinProfileVersion,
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

// profileVersion reads X-FreeVPN-Profile-Version. Profiles from before
// v3.7.2 do not send it, so a missing, empty or malformed value is v1.
func profileVersion(r *http.Request) int {
	v := strings.TrimSpace(r.Header.Get(profileVersionHeader))
	if v == "" || len(v) > 5 {
		return 1
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > maxProfileVersion || strconv.Itoa(n) != v {
		return 1
	}
	return n
}

var (
	errBlocked    = errors.New("destination not allowed")
	errUnroutable = errors.New("destination has no IPv4 address")
	errBadTarget  = errors.New("malformed CONNECT target")
)

// dial resolves target (IPv4 only: the OpenVPN egress has no IPv6) and
// connects to the first allowed address that answers.
func (rl *relay) dial(ctx context.Context, target string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errBadTarget, err)
	}
	p, err := strconv.Atoi(port)
	if err != nil || p <= 0 || p > 65535 {
		return nil, fmt.Errorf("%w: bad port %q", errBadTarget, port)
	}
	// Dial the canonical port: Atoi and the dialer both accept "+443".
	port = strconv.Itoa(p)
	host = strings.Trim(host, "[]")
	if host == "" {
		// Not a DNS failure: iOS must not blame the relay's resolver.
		return nil, fmt.Errorf("%w: empty host", errBadTarget)
	}
	var addrs []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{ip.Unmap()}
	} else {
		ips, err := rl.resolver.LookupNetIP(ctx, "ip4", host)
		if err != nil {
			// A name with only AAAA records is not a DNS failure: say the
			// destination is unroutable so iOS does not blame the relay.
			var dnsErr *net.DNSError
			if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
				if v6, err6 := rl.resolver.LookupNetIP(ctx, "ip6", host); err6 == nil && len(v6) > 0 {
					for _, ip := range v6 {
						addrs = append(addrs, ip.Unmap())
					}
				}
			}
			if len(addrs) == 0 {
				return nil, err
			}
		}
		for _, ip := range ips {
			addrs = append(addrs, ip.Unmap())
		}
	}
	var allowed []netip.Addr
	blocked := false
	for _, ip := range addrs {
		if !rl.allowPrivate && blockedIP(ip) {
			blocked = true
			continue
		}
		if !ip.Is4() {
			continue
		}
		allowed = append(allowed, ip)
	}
	if len(allowed) == 0 {
		if blocked {
			return nil, errBlocked
		}
		return nil, errUnroutable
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

// proxyStatus maps a dial error to an HTTP status and an RFC 9209
// Proxy-Status error type.
func proxyStatus(err error) (int, string) {
	var dnsErr *net.DNSError
	var netErr net.Error
	switch {
	case errors.Is(err, errBlocked):
		return http.StatusForbidden, "destination_ip_prohibited"
	case errors.Is(err, errUnroutable):
		return http.StatusBadGateway, "destination_ip_unroutable"
	case errors.Is(err, errBadTarget):
		return http.StatusBadRequest, "http_request_error"
	case errors.As(err, &dnsErr):
		if dnsErr.IsTimeout {
			return http.StatusGatewayTimeout, "dns_timeout"
		}
		return http.StatusBadGateway, "dns_error"
	case errors.Is(err, context.DeadlineExceeded),
		errors.As(err, &netErr) && netErr.Timeout():
		return http.StatusGatewayTimeout, "connection_timeout"
	case errors.Is(err, syscall.ECONNREFUSED):
		return http.StatusBadGateway, "connection_refused"
	default:
		// Unreachable network or host, or a dial cancelled by a reset.
		return http.StatusBadGateway, "destination_unavailable"
	}
}

// proxyError answers with status and a Proxy-Status header naming the relay
// and the error type, e.g. "freevpn-relay; error=dns_error", and logs one
// line naming the target and cause. Nothing from the request but its target
// is logged: never the Proxy-Authorization or relay key headers.
func (rl *relay) proxyError(w http.ResponseWriter, target string, status int, errType string, cause error) {
	if cause != nil {
		rl.logf("CONNECT %s -> %d (%s): %v", logTarget(target), status, errType, cause)
	} else {
		rl.logf("CONNECT %s -> %d (%s)", logTarget(target), status, errType)
	}
	w.Header().Set("Proxy-Status", "freevpn-relay; error="+errType)
	http.Error(w, http.StatusText(status), status)
}

// logTarget quotes a client-chosen CONNECT target for a log line, so control
// characters cannot forge log lines, and caps its length.
func logTarget(target string) string {
	if len(target) > maxLoggedTarget {
		target = target[:maxLoggedTarget] + "..."
	}
	if target == "" {
		return `""`
	}
	q := strconv.Quote(target)
	if q[1:len(q)-1] == target {
		return target // plain host:port needs no quotes
	}
	return q
}

func connectTarget(r *http.Request) string {
	if r.Host != "" {
		return r.Host
	}
	if r.URL != nil {
		return r.URL.Host
	}
	return ""
}

func (rl *relay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		// Nothing to see for scanners hitting the public URL.
		http.Error(w, "404 page not found", http.StatusNotFound)
		return
	}
	target := connectTarget(r)
	if !rl.authorized(r) {
		// An outdated profile (rotated relay key) shows up here.
		rl.logf("CONNECT %s -> %d (unauthorized)", logTarget(target), http.StatusProxyAuthRequired)
		w.Header().Set("Proxy-Authenticate", `Basic realm="FreeVPN"`)
		// Like every other refusal: iOS shows "Unknown server error" without it.
		w.Header().Set("Proxy-Status", "freevpn-relay; error=http_request_denied")
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	}
	if r.Header.Get(":protocol") != "" || (r.ProtoMajor == 2 && r.Proto != "HTTP/2.0") {
		// Extended CONNECT (e.g. connect-udp) is not supported.
		rl.proxyError(w, target, http.StatusNotImplemented, "http_protocol_error", nil)
		return
	}
	profileVer := profileVersion(r)
	if rl.minProfileVersion > 0 && profileVer < rl.minProfileVersion {
		// No connect: the tunnel counters stay put, but the gateway still
		// learns that an outdated profile tried to connect.
		rl.notify.send(event{Event: "activity", ProfileVersion: profileVer})
		rl.proxyError(w, target, http.StatusForbidden, "proxy_configuration_error",
			fmt.Errorf("profile v%d < required v%d", profileVer, rl.minProfileVersion))
		return
	}
	select {
	case rl.slots <- struct{}{}:
		defer func() { <-rl.slots }()
	default:
		rl.proxyError(w, target, http.StatusServiceUnavailable, "connection_limit_reached", nil)
		return
	}
	t := rl.track()
	defer rl.untrack(t)
	ctx, cancel := context.WithTimeout(r.Context(), dialTimeout)
	t.onReset(cancel)
	upstream, err := rl.dial(ctx, target)
	cancel()
	if conn := upstream; err == nil && !t.onReset(func() { conn.Close() }) {
		// Reset while the dial finished: the route it used is gone.
		err = errors.New("tunnel reset during dial")
	}
	if err != nil {
		status, errType := proxyStatus(err)
		rl.proxyError(w, target, status, errType, err)
		return
	}
	rl.notify.sendDelta(event{Event: "connect", ProfileVersion: profileVer}, 1)
	defer rl.notify.sendDelta(event{Event: "disconnect"}, -1)
	// Both directions pass through the upstream socket, so refreshing its
	// deadline on every read and write is a full idle timeout for the tunnel.
	upstream = &idleConn{Conn: upstream, idle: tunnelIdle}
	if r.ProtoMajor >= 2 {
		rl.serveH2(w, r, upstream, t)
	} else {
		rl.serveH1(w, upstream, t)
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

func (rl *relay) serveH2(w http.ResponseWriter, r *http.Request, upstream net.Conn, t *tunnel) {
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
	if t.wasReset() {
		// RST_STREAM rather than END_STREAM: the client must see an error,
		// not a clean end of the connection it was proxying.
		panic(http.ErrAbortHandler)
	}
	// Returning ends the response stream (END_STREAM) and closes r.Body.
}

func (rl *relay) serveH1(w http.ResponseWriter, upstream net.Conn, t *tunnel) {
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
	if raw := client; !t.onReset(func() { raw.Close() }) {
		return
	}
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
	fs.IntVar(&cfg.MinProfileVersion, "min-profile-version", 0,
		"refuse CONNECTs whose "+profileVersionHeader+" is lower (0 accepts every profile)")
	if err := fs.Parse(args); err != nil {
		return cfg, err
	}
	if cfg.MinProfileVersion < 0 || cfg.MinProfileVersion > maxProfileVersion {
		return cfg, fmt.Errorf("bad --min-profile-version %d: want 0-%d", cfg.MinProfileVersion, maxProfileVersion)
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
	// Catch SIGHUP before anything else: its default action would kill a
	// relay the gateway signals while it is still starting up.
	hups := make(chan os.Signal, 1)
	signal.Notify(hups, syscall.SIGHUP)
	defer signal.Stop(hups)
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
	rl := newRelay(cfg, key, n)
	srv := newServer(rl, certs)
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	go func() {
		for range hups {
			log.Printf("SIGHUP: closed %d open tunnels", rl.resetTunnels())
		}
	}()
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
