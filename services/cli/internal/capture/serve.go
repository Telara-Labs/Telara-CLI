package capture

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/capture/ca"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/capture/tlsterm"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/discovery"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/dpop"
)

// Proxy is the loopback capture listener. It forwards the mediated paths and
// answers CONNECT. It does not store a request or a response body.
type Proxy struct {
	APIURL string
	MCPKey string
	// DeviceKey signs caller attestations for forwarded calls. Nil leaves
	// forwarded calls unattested.
	DeviceKey  *dpop.Key
	Profile    func() Profile
	ServiceUID int
	Peer       func(net.Conn) (int, error)
	Resolve    func(string) ([]net.IP, error)
	Dial       func(context.Context, string, string) (net.Conn, error)
	Reachable  func() bool
	Now        func() time.Time
	BypassPath string
	Upload     func([]BypassRecord) error
	// Identity is the process that opened the connection. A known host is not
	// recorded without it. Identify, when set, replaces it for the accepted
	// connection.
	Identity        func() (processIdentity, strength, clientKind string, err error)
	Identify        func(net.Conn) (uid int, caller recordedCaller, err error)
	Observations    *ObservedStore
	InstallationKey string
	ReportUpload    func([]discovery.DiscoveryReport) error
	// Intercept terminates TLS for a CONNECT host on its list. A nil value
	// leaves the tunnel untouched.
	Intercept *tlsterm.Terminator
	// TrustRoots is the device trust store. It is used when the profile asks
	// for a trust check. The root is selected by ca_serial.
	TrustRoots func() ([]*x509.Certificate, error)
	// IssuerKnown reports a leaf issuer this release treats as the provider's
	// own. Nil uses PublicIssuer.
	IssuerKnown func(string) bool
	// Log receives a refused capture profile. Nil discards it.
	Log io.Writer
	// StatusPath is where status reads the pinned version and a class the
	// bypass queue has closed. Empty does not write.
	StatusPath string

	mu              sync.Mutex
	sessionKey      string
	profileMu       sync.RWMutex
	queue           offlineQueue
	clock           contactClock
	timer           *time.Timer
	gen             int
	loaded          bool
	events          []Event
	inspections     map[string]Inspection
	unseen          []string
	classifyErr     []string
	classifyDropped int
}

const (
	maxUnseenHosts    = 2048
	maxClassifyErrors = 64
)

// Events returns the metadata recorded so far. The events have no body.
func (p *Proxy) presentedKey() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.sessionKey != "" {
		return p.sessionKey
	}
	return p.MCPKey
}

func (p *Proxy) setSessionKey(key string) {
	p.mu.Lock()
	p.sessionKey = key
	p.mu.Unlock()
}

func (p *Proxy) Events() []Event {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]Event, len(p.events))
	copy(out, p.events)
	return out
}

// Serve accepts on ln, which must already be a loopback listener. A peer
// owned by another user is closed before a request is read.
func (p *Proxy) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler: p,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			ic, ok := c.(*idConn)
			if !ok {
				return ctx
			}
			if ic.err != nil {
				return context.WithValue(ctx, attrErrKey{}, ic.err)
			}
			return context.WithValue(ctx, attrKey{}, ic.caller)
		},
	}
	go func() {
		<-ctx.Done()
		p.mu.Lock()
		if p.timer != nil {
			p.timer.Stop()
		}
		store := p.Observations
		p.mu.Unlock()
		if store != nil {
			store.StopReports()
		}
		srv.Close()
	}()
	err := srv.Serve(&admitListener{Listener: ln, proxy: p})
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.serveConnect(w, r)
		return
	}
	p.serveForward(w, r)
}

func (p *Proxy) serveConnect(w http.ResponseWriter, r *http.Request) {
	host, port, err := splitConnect(r.Host)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	host = strings.ToLower(strings.TrimSpace(host))
	addr, err := DialTarget(host, port, p.profile().BlockedDestinations, p.Resolve)
	if err != nil {
		if DestinationBlocked(err) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, destinationBlockedBody)
			p.observeBlocked(r.Context(), host, port)
		} else {
			http.Error(w, err.Error(), http.StatusForbidden)
		}
		p.recordFrom(r.Context(), Event{Time: p.now(), Class: "other", Dest: host, Status: http.StatusForbidden})
		return
	}
	sight, sightErr := p.prepareSight(r.Context(), host, port)
	if sightErr != nil {
		http.Error(w, sightErr.Error(), http.StatusServiceUnavailable)
		p.addClassifyError(sightErr.Error())
		p.recordFrom(r.Context(), Event{Time: p.now(), Class: "other", Dest: host, Status: http.StatusServiceUnavailable})
		return
	}
	if p.intercepts(host) {
		if err := p.trustReady(); err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			p.addClassifyError(err.Error())
			p.recordFrom(r.Context(), Event{Time: p.now(), Class: "other", Dest: host, Status: http.StatusServiceUnavailable})
			return
		}
		p.serveIntercept(w, r, host, sight)
		return
	}
	upstream, err := p.dialUpstream(r.Context(), host, port, addr)
	if err != nil {
		if untrusted(err) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(w, upstreamUntrustedBody)
			p.recordFrom(r.Context(), Event{Time: p.now(), Class: "other", Dest: host, Status: http.StatusBadGateway, InspectedBy: host})
			return
		}
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "connect cannot be hijacked", http.StatusInternalServerError)
		return
	}
	client, _, err := hj.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	clientReader := bufio.NewReader(client)
	prefix, _ := clientReader.Peek(16)
	protocol := sniffProtocol(prefix)
	sight.Pair.Protocol = protocol
	var toUp, toClient int64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		toUp, _ = io.Copy(upstream, clientReader)
		if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	toClient, _ = io.Copy(client, upstream)
	wg.Wait()
	p.finishSight(sight, toUp+toClient, false)
	event := Event{Time: p.now(), Class: "other", Dest: host, Status: http.StatusOK, Bytes: toUp + toClient, Protocol: protocol}
	if p.profile().SWG.Mode == "chain" {
		event.UpstreamProxy = p.profile().SWG.UpstreamProxy
	}
	if row, ok := p.inspection(host); ok {
		event.InspectedBy = row.Issuer
	}
	p.recordFrom(r.Context(), event)
}

func (p *Proxy) serveForward(w http.ResponseWriter, r *http.Request) {
	now := p.now()
	class, ok := routeClass(r.URL.Path)
	if !ok {
		http.Error(w, fmt.Sprintf("capture path %s is not forwarded", r.URL.Path), http.StatusNotFound)
		return
	}
	if err := p.loadBypass(); err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	reachable := true
	if p.Reachable != nil {
		reachable = p.Reachable()
	}
	if reachable && p.contactOffline(now) {
		reachable = false
	}
	if !reachable {
		mode := p.profile().Mode(class)
		decision := p.decideOffline(class, mode)
		if decision.Bypass {
			if err := p.rememberBypass(BypassRecord{Class: class, Dest: r.URL.Path, At: now, Bytes: r.ContentLength}); err != nil {
				http.Error(w, err.Error(), http.StatusServiceUnavailable)
				return
			}
		}
		if !decision.Forward {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"error":{"code":"telara_unreachable"}}`)
			p.recordFrom(r.Context(), Event{Time: now, Class: class, Dest: r.URL.Path, Status: http.StatusServiceUnavailable})
			return
		}
	}
	noted := &notedWriter{ResponseWriter: w}
	event, err := p.forward(now, p.APIURL, r, noted)
	if err != nil {
		if !noted.wrote && untrusted(err) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(w, upstreamUntrustedBody)
			p.recordFrom(r.Context(), Event{Time: now, Class: class, Dest: r.URL.Path, Status: http.StatusBadGateway, InspectedBy: issuerFrom(err)})
			return
		}
		if !noted.wrote {
			http.Error(w, err.Error(), http.StatusBadGateway)
		}
		return
	}
	p.noteContact(now)
	_ = p.flushBypasses()
	p.recordFrom(r.Context(), event)
}

func (p *Proxy) contactOffline(now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.clock.Offline(now)
}

func (p *Proxy) noteContact(now time.Time) {
	limit := time.Duration(p.profile().MaxOfflineSeconds) * time.Second
	if limit <= 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.clock.Note(now, limit)
	if p.timer != nil {
		p.timer.Stop()
	}
	p.gen++
	gen := p.gen
	// poll-exception: none, deadline computed from the last contact, one timer
	p.timer = time.AfterFunc(limit, func() {
		p.mu.Lock()
		if p.gen == gen {
			p.clock.fired = true
		}
		p.mu.Unlock()
	})
}

func (p *Proxy) loadBypass() error {
	if p.BypassPath == "" {
		return nil
	}
	p.mu.Lock()
	if p.loaded {
		p.mu.Unlock()
		return nil
	}
	records, err := readBypassFile(p.BypassPath)
	if err != nil {
		p.mu.Unlock()
		return err
	}
	p.queue.pending = len(records)
	full := len(records) >= offlineQueueCap
	if full {
		p.queue.closed = map[string]bool{"llm": true, "mcp": true, "other": true}
	}
	p.loaded = true
	p.mu.Unlock()
	if full {
		for _, class := range []string{"llm", "mcp", "other"} {
			if err := recordClosedClass(p.StatusPath, class); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p *Proxy) rememberBypass(record BypassRecord) error {
	if p.BypassPath == "" {
		return nil
	}
	return appendBypass(p.BypassPath, record)
}

func (p *Proxy) flushBypasses() error {
	if p.BypassPath == "" || p.Upload == nil {
		return nil
	}
	if err := flushBypassFile(p.BypassPath, p.Upload); err != nil {
		return err
	}
	p.mu.Lock()
	p.queue.pending = 0
	p.queue.closed = map[string]bool{}
	p.mu.Unlock()
	return clearClosedClasses(p.StatusPath)
}

func (p *Proxy) profile() Profile {
	p.profileMu.RLock()
	fn := p.Profile
	p.profileMu.RUnlock()
	if fn == nil {
		return DefaultProfile()
	}
	return fn()
}

// ApplyProfileWait installs the profile from a receiver wait. A refusal leaves
// the profile that was already in use.
func (p *Proxy) ApplyProfileWait(raw json.RawMessage) error {
	next, err := ApplyWaitProfile(p.profile(), raw)
	if err != nil {
		return err
	}
	p.profileMu.Lock()
	p.Profile = func() Profile { return next }
	p.profileMu.Unlock()
	return nil
}

func (p *Proxy) now() time.Time {
	if p.Now == nil {
		return time.Now().UTC()
	}
	return p.Now()
}

func (p *Proxy) intercepts(host string) bool {
	if p.Intercept == nil {
		return false
	}
	profile := p.profile()
	if metadataHost(host, profile.MetadataOnlyHosts) {
		return false
	}
	hosts := map[string]struct{}{}
	for _, pattern := range profile.Intercept {
		hosts[strings.ToLower(strings.TrimSpace(pattern))] = struct{}{}
	}
	if len(hosts) == 0 {
		if p.Intercept.Hosts == nil {
			return false
		}
		hosts = p.Intercept.Hosts()
	}
	if tlsterm.RefuseSNI(host, hosts) != nil {
		return false
	}
	if p.Intercept != nil && p.Intercept.CA != nil {
		material, _, _, err := p.Intercept.CA()
		if err != nil {
			return false
		}
		if material.Expired(p.now()) || !material.Covers(tlsterm.LeafNotAfter(p.now())) {
			return false
		}
		allowed, perr := material.Permits(host)
		if perr == nil && !allowed {
			return false
		}
	}
	return !p.heldForGateway(host)
}

func metadataHost(host string, patterns []string) bool {
	if len(patterns) == 0 {
		return false
	}
	hosts := map[string]struct{}{}
	for _, pattern := range patterns {
		hosts[strings.ToLower(strings.TrimSpace(pattern))] = struct{}{}
	}
	return tlsterm.RefuseSNI(host, hosts) == nil
}

func (p *Proxy) dialUpstream(ctx context.Context, host string, port int, resolved string) (net.Conn, error) {
	if p.profile().SWG.Mode == "chain" {
		return DialExplicit(ctx, p.profile().SWG.UpstreamProxy, net.JoinHostPort(host, strconv.Itoa(port)), p.Dial)
	}
	dial := p.Dial
	if dial == nil {
		dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}
	}
	return dial(ctx, "tcp", resolved)
}

func (p *Proxy) forward(now time.Time, base string, req *http.Request, dst http.ResponseWriter) (Event, error) {
	return forwardWith(now, base, req, p.presentedKey(), dst, p.DeviceKey, p.upstreamClient())
}

func (p *Proxy) upstreamClient() *http.Client {
	if p.profile().SWG.Mode != "chain" {
		return http.DefaultClient
	}
	proxyAddr := p.profile().SWG.UpstreamProxy
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return DialExplicit(ctx, proxyAddr, addr, p.Dial)
		},
	}}
}

// Inspect reads the issuer of each intercept host once. A host whose issuer
// is outside the public set is held off interception until the profile mode
// is chain. poll-exception: (a) the web gateway has no push. One pass when
// the caller applies the profile. No ticker.
func (p *Proxy) Inspect(ctx context.Context) error {
	hosts := append([]string(nil), p.profile().Intercept...)
	known := p.IssuerKnown
	dial := p.Dial
	if p.profile().SWG.Mode == "chain" {
		proxyAddr := p.profile().SWG.UpstreamProxy
		base := p.Dial
		dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return DialExplicit(ctx, proxyAddr, addr, base)
		}
	}
	rows, err := Detect(ctx, hosts, dial, known)
	if len(rows) > 0 {
		p.mu.Lock()
		if p.inspections == nil {
			p.inspections = map[string]Inspection{}
		}
		for _, row := range rows {
			p.inspections[strings.ToLower(strings.TrimSpace(row.Host))] = row
		}
		p.mu.Unlock()
	}
	return err
}

func (p *Proxy) inspection(host string) (Inspection, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	row, ok := p.inspections[strings.ToLower(strings.TrimSpace(host))]
	return row, ok
}

func (p *Proxy) heldForGateway(host string) bool {
	mode := p.profile().SWG.Mode
	if mode == "chain" {
		return false
	}
	row, ok := p.inspection(host)
	if mode == "bypass_only" {
		return !ok || row.Issuer == "" || !row.Known
	}
	return ok && row.Issuer != "" && !row.Known
}

func (p *Proxy) trustReady() error {
	profile := p.profile()
	if !profile.TrustCheck {
		return nil
	}
	if p.TrustRoots == nil {
		return fmt.Errorf("capture ca: trust store is not configured")
	}
	roots, err := p.TrustRoots()
	if err != nil {
		return err
	}
	root, err := ca.SelectRoot(roots, profile.CASerial)
	if err != nil {
		return err
	}
	if p.Intercept == nil || p.Intercept.CA == nil {
		return fmt.Errorf("capture ca: issuing CA is missing")
	}
	material, pinned, _, err := p.Intercept.CA()
	if err != nil {
		return err
	}
	if pinned == nil || pinned.SerialNumber == nil || root.SerialNumber == nil || pinned.SerialNumber.Cmp(root.SerialNumber) != 0 {
		return fmt.Errorf("capture ca: issuing root serial does not match %s", profile.CASerial)
	}
	return ca.Verify(material, pinned, profile.Intercept, p.now())
}

func (p *Proxy) handshakeTerminator(ctx context.Context) *tlsterm.Terminator {
	term := p.Intercept
	if term == nil {
		return nil
	}
	copied := *term
	patterns := p.profile().Intercept
	if len(patterns) > 0 {
		copied.Hosts = func() map[string]struct{} {
			hosts := map[string]struct{}{}
			for _, pattern := range patterns {
				hosts[strings.ToLower(strings.TrimSpace(pattern))] = struct{}{}
			}
			return hosts
		}
	}
	copied.Process = func() string {
		id, _, _, err := p.processIdentity(ctx)
		if err != nil {
			return ""
		}
		return id
	}
	return &copied
}

func (p *Proxy) serveIntercept(w http.ResponseWriter, r *http.Request, host string, sight SightResult) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "connect cannot be hijacked", http.StatusInternalServerError)
		return
	}
	client, _, err := hj.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	plain, sni, err := p.handshakeTerminator(r.Context()).Handshake(r.Context(), client)
	if err != nil {
		p.addClassifyError(err.Error())
		p.recordFrom(r.Context(), Event{Time: p.now(), Class: "other", Dest: host, Status: http.StatusBadGateway})
		return
	}
	defer plain.Close()
	if !strings.EqualFold(sni, host) {
		p.addClassifyError(fmt.Sprintf("tlsterm: sni %s does not match connect host %s", sni, host))
		p.recordFrom(r.Context(), Event{Time: p.now(), Class: "other", Dest: host, Status: http.StatusBadGateway})
		return
	}
	listener := newOneConnListener(plain)
	handler := http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		noted := &notedWriter{ResponseWriter: rw}
		event, err := p.forward(p.now(), p.APIURL, req, noted)
		if err != nil {
			if !noted.wrote && untrusted(err) {
				rw.Header().Set("Content-Type", "application/json")
				rw.WriteHeader(http.StatusBadGateway)
				_, _ = io.WriteString(rw, upstreamUntrustedBody)
				p.recordFrom(req.Context(), Event{Time: p.now(), Class: "other", Dest: host, Status: http.StatusBadGateway})
				return
			}
			if !noted.wrote {
				http.Error(rw, err.Error(), http.StatusBadGateway)
			}
			p.addClassifyError(err.Error())
			p.recordFrom(req.Context(), Event{Time: p.now(), Class: "other", Dest: host, Status: http.StatusBadGateway})
			return
		}
		p.finishSight(sight, event.Bytes, false)
		p.recordFrom(req.Context(), event)
	})
	srv := &http.Server{
		Handler: handler,
		BaseContext: func(net.Listener) context.Context {
			return r.Context()
		},
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed {
				listener.Close()
			}
		},
		ErrorLog: log.New(io.Discard, "", 0),
	}
	if err := srv.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		p.addClassifyError(err.Error())
	}
}

// oneConnListener hands one terminated connection to an http.Server and then
// blocks until that connection closes. Serving the *tls.Conn through
// http.Server gives HTTP/2 streams and HTTP/1.1 keep-alive requests their
// real lifecycle instead of one request per connection.
type oneConnListener struct {
	conn      net.Conn
	done      chan struct{}
	closeOnce sync.Once
	mu        sync.Mutex
	taken     bool
}

func newOneConnListener(conn net.Conn) *oneConnListener {
	return &oneConnListener{conn: conn, done: make(chan struct{})}
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if !l.taken {
		l.taken = true
		conn := l.conn
		l.mu.Unlock()
		return conn, nil
	}
	l.mu.Unlock()
	<-l.done
	return nil, http.ErrServerClosed
}

func (l *oneConnListener) Close() error {
	l.closeOnce.Do(func() { close(l.done) })
	return nil
}

func (l *oneConnListener) Addr() net.Addr {
	return l.conn.LocalAddr()
}

func (p *Proxy) record(event Event) {
	p.mu.Lock()
	p.events = append(p.events, event)
	p.mu.Unlock()
}

// recordFrom keeps the accepted process and its parent chain on the event.
// The chain is paths and identities. It is not part of the observation pair.
func (p *Proxy) recordFrom(ctx context.Context, event Event) {
	if event.Caller.ProcessIdentity == "" && len(event.Caller.ParentChain) == 0 {
		if caller, ok := ctx.Value(attrKey{}).(recordedCaller); ok {
			event.Caller = caller
		}
	}
	p.record(event)
}

// prepareSight classifies a CONNECT host. An empty known list means this
// profile is not classifying, and the connection proceeds as before. A known
// host without a store or a process identity is refused. An unknown host is
// named unseen and is not stored.
func (p *Proxy) prepareSight(ctx context.Context, host string, port int) (SightResult, error) {
	known := p.profile().KnownAIDestinations
	if len(known) == 0 {
		return SightResult{}, nil
	}
	set, err := NewHostSet(known)
	if err != nil {
		return SightResult{}, err
	}
	if !set.Match(host) {
		if err := p.addUnseen(host); err != nil {
			p.addClassifyError(err.Error())
		}
		return SightResult{Sight: SightUnseen}, nil
	}
	if p.Observations == nil {
		return SightResult{}, fmt.Errorf("capture observation store is not configured")
	}
	id, strength, kind, err := p.processIdentity(ctx)
	if err != nil {
		return SightResult{}, err
	}
	pair := Pair{Host: host, Port: port, ProcessIdentity: id, Strength: strength, ClientKind: kind}
	if ctx != nil {
		if caller, ok := ctx.Value(attrKey{}).(recordedCaller); ok {
			pair.ParentChain, pair.ChainTruncated = capParentChain(caller.ParentChain, caller.ChainTruncated)
		}
	}
	return SightResult{Sight: SightKnown, Pair: pair}, nil
}

func (p *Proxy) processIdentity(ctx context.Context) (string, string, string, error) {
	if ctx != nil {
		if err, ok := ctx.Value(attrErrKey{}).(error); ok && err != nil {
			return "", "", "", err
		}
		if caller, ok := ctx.Value(attrKey{}).(recordedCaller); ok && caller.ProcessIdentity != "" {
			return caller.ProcessIdentity, caller.Strength, caller.ClientKind, nil
		}
	}
	if p.Identity == nil {
		return "", "", "", fmt.Errorf("capture observation has no process identity")
	}
	id, strength, kind, err := p.Identity()
	if err != nil {
		return "", "", "", err
	}
	if id == "" {
		return "", "", "", fmt.Errorf("capture observation has no process identity")
	}
	return id, strength, kind, nil
}

func (p *Proxy) observeBlocked(ctx context.Context, host string, port int) {
	sight, err := p.prepareSight(ctx, host, port)
	if err != nil {
		p.addClassifyError(err.Error())
		return
	}
	p.finishSight(sight, 0, true)
}

func (p *Proxy) finishSight(sight SightResult, n int64, blocked bool) {
	if sight.Sight != SightKnown || p.Observations == nil {
		return
	}
	known := p.profile().KnownAIDestinations
	set, err := NewHostSet(known)
	if err != nil {
		p.addClassifyError(err.Error())
		return
	}
	result, err := NoteKnown(set, p.Observations, sight.Pair, n, blocked, p.now())
	if err != nil {
		p.addClassifyError(err.Error())
		return
	}
	if result.Sight != SightKnown {
		p.addClassifyError("capture observation was known and then unseen")
		return
	}
	store := p.Observations
	key := p.InstallationKey
	upload := p.ReportUpload
	store.ArmReport(result.First, func() { p.reportObservations(store, key, upload) }, func() { p.reportObservations(store, key, upload) })
}

func (p *Proxy) reportObservations(store *ObservedStore, key string, upload func([]discovery.DiscoveryReport) error) {
	if err := store.SendReports(key, upload); err != nil {
		p.addClassifyError(err.Error())
	}
}

// Unseen returns hosts that were tunneled and are not in the known AI set.
// The list is not a clean result.
func (p *Proxy) Unseen() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := append([]string{}, p.unseen...)
	return out
}

// ClassifyErrors returns classification failures. A full list names how many
// later errors were refused.
func (p *Proxy) ClassifyErrors() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := append([]string{}, p.classifyErr...)
	if p.classifyDropped > 0 {
		out = append(out, fmt.Sprintf("further classify errors were refused: %d", p.classifyDropped))
	}
	return out
}

func (p *Proxy) addUnseen(host string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, existing := range p.unseen {
		if existing == host {
			return nil
		}
	}
	if len(p.unseen) >= maxUnseenHosts {
		return fmt.Errorf("unseen host list is full")
	}
	p.unseen = append(p.unseen, host)
	return nil
}

func (p *Proxy) addClassifyError(msg string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, existing := range p.classifyErr {
		if existing == msg {
			return
		}
	}
	if len(p.classifyErr) >= maxClassifyErrors {
		p.classifyDropped++
		return
	}
	p.classifyErr = append(p.classifyErr, msg)
}

func splitConnect(hostport string) (string, int, error) {
	host, portText, err := net.SplitHostPort(hostport)
	if err != nil {
		return "", 0, fmt.Errorf("connect target is not a host and port")
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return "", 0, fmt.Errorf("connect target is not a host and port")
	}
	return host, port, nil
}

type attrKey struct{}
type attrErrKey struct{}

type idConn struct {
	net.Conn
	caller recordedCaller
	err    error
}

type admitListener struct {
	net.Listener
	proxy *Proxy
}

func (l *admitListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		var uid int
		var lookupErr error
		var caller recordedCaller
		if l.proxy.Identify != nil {
			uid, caller, lookupErr = l.proxy.Identify(conn)
		} else if l.proxy.Peer == nil {
			lookupErr = errors.New("peer lookup is not set")
		} else {
			uid, lookupErr = l.proxy.Peer(conn)
		}
		closeConn, _ := admitPeer(uid, l.proxy.ServiceUID, lookupErr, l.proxy.profile().Mode("other"))
		if closeConn {
			conn.Close()
			continue
		}
		if l.proxy.Identify != nil {
			return &idConn{Conn: conn, caller: caller, err: lookupErr}, nil
		}
		return conn, nil
	}
}

type notedWriter struct {
	http.ResponseWriter
	wrote bool
}

func (n *notedWriter) WriteHeader(code int) {
	n.wrote = true
	n.ResponseWriter.WriteHeader(code)
}

func (n *notedWriter) Write(b []byte) (int, error) {
	if !n.wrote {
		n.WriteHeader(http.StatusOK)
	}
	return n.ResponseWriter.Write(b)
}
