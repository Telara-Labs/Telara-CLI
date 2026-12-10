package capture

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// Proxy is the loopback capture listener. It forwards the mediated paths and
// answers CONNECT. It does not store a request or a response body.
type Proxy struct {
	APIURL     string
	MCPKey     string
	Profile    func() Profile
	ServiceUID int
	Peer       func(net.Conn) (int, error)
	Resolve    func(string) ([]net.IP, error)
	Dial       func(context.Context, string, string) (net.Conn, error)
	Reachable  func() bool
	Now        func() time.Time
	BypassPath string
	Upload     func([]BypassRecord) error

	mu        sync.Mutex
	profileMu sync.RWMutex
	queue     offlineQueue
	clock     contactClock
	timer     *time.Timer
	gen       int
	loaded    bool
	events    []Event
}

// Events returns the metadata recorded so far. The events have no body.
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
	srv := &http.Server{Handler: p}
	go func() {
		<-ctx.Done()
		p.mu.Lock()
		if p.timer != nil {
			p.timer.Stop()
		}
		p.mu.Unlock()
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
	addr, err := WriteConnect(w, host, port, p.profile().BlockedDestinations, p.Resolve)
	if err != nil {
		if !DestinationBlocked(err) {
			http.Error(w, err.Error(), http.StatusForbidden)
		}
		p.record(Event{Time: p.now(), Class: "other", Dest: host, Status: http.StatusForbidden})
		return
	}
	dial := p.Dial
	if dial == nil {
		dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}
	}
	upstream, err := dial(r.Context(), "tcp", addr)
	if err != nil {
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
	var toUp, toClient int64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		toUp, _ = io.Copy(upstream, client)
		if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	toClient, _ = io.Copy(client, upstream)
	wg.Wait()
	p.record(Event{Time: p.now(), Class: "other", Dest: host, Status: http.StatusOK, Bytes: toUp + toClient})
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
		p.mu.Lock()
		decision := p.queue.decide(class, mode, false)
		p.mu.Unlock()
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
			p.record(Event{Time: now, Class: class, Dest: r.URL.Path, Status: http.StatusServiceUnavailable})
			return
		}
	}
	noted := &notedWriter{ResponseWriter: w}
	event, err := forwardOnce(now, p.APIURL, r, p.MCPKey, noted)
	if err != nil {
		if !noted.wrote {
			http.Error(w, err.Error(), http.StatusBadGateway)
		}
		return
	}
	p.noteContact(now)
	_ = p.flushBypasses()
	p.record(event)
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
	defer p.mu.Unlock()
	if p.loaded {
		return nil
	}
	records, err := readBypassFile(p.BypassPath)
	if err != nil {
		return err
	}
	p.queue.pending = len(records)
	if len(records) >= offlineQueueCap {
		p.queue.closed = map[string]bool{"llm": true, "mcp": true, "other": true}
	}
	p.loaded = true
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
	return nil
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

func (p *Proxy) record(event Event) {
	p.mu.Lock()
	p.events = append(p.events, event)
	p.mu.Unlock()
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
		if l.proxy.Peer == nil {
			lookupErr = errors.New("peer lookup is not set")
		} else {
			uid, lookupErr = l.proxy.Peer(conn)
		}
		closeConn, _ := admitPeer(uid, l.proxy.ServiceUID, lookupErr, l.proxy.profile().Mode("other"))
		if closeConn {
			conn.Close()
			continue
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
