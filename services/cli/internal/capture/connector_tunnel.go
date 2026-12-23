package capture

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"strconv"
	"strings"
	"sync"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/netrule"
)

type SnapshotConnector struct {
	Resource   string   `json:"resource"`
	ResourceID string   `json:"resource_id"`
	Connector  string   `json:"connector"`
	Hosts      []string `json:"hosts"`
	Port       int      `json:"port"`
	TunnelPort int      `json:"tunnel_port"`
}

const (
	tunnelProtocol     = "telara-device/1"
	connectorTokenName = "X-Telara-Token"
	tunnelTimeout      = 15 * time.Second
	clientFirstByte    = 2 * time.Second
	tunnelLineLimit    = 64 << 10
)

func (p *Proxy) connectorFor(resource string) (SnapshotConnector, error) {
	p.rules.mu.RLock()
	defer p.rules.mu.RUnlock()
	var found []SnapshotConnector
	for _, c := range p.rules.snapshot.Connectors {
		if c.Resource == resource {
			found = append(found, c)
		}
	}
	switch {
	case p.rules.snapshot.Connectors != nil && !p.rules.snapshot.ConnectorsComplete:
		return SnapshotConnector{}, errors.New("the connector addresses could not be read")
	case len(found) == 0:
		return SnapshotConnector{}, fmt.Errorf("no connector serves %s", resource)
	case !p.rules.signed:
		return SnapshotConnector{}, errors.New("connector addresses are accepted only from a signed rule set on an enrolled device")
	case len(found) > 1:
		return SnapshotConnector{}, fmt.Errorf("%s names %d connector connections; the rule must name one", resource, len(found))
	}
	return found[0], nil
}

type tunnelAnswer struct {
	Challenge string `json:"challenge"`
	OK        bool   `json:"ok"`
	Error     string `json:"error"`
}

func readTunnelLine(r io.Reader) (tunnelAnswer, error) {
	var answer tunnelAnswer
	line := make([]byte, 0, 256)
	one := make([]byte, 1)
	for {
		if _, err := io.ReadFull(r, one); err != nil {
			return answer, err
		}
		if one[0] == '\n' {
			return answer, json.Unmarshal(line, &answer)
		}
		if len(line) == tunnelLineLimit {
			return answer, errors.New("the connector sent a longer answer than is read")
		}
		line = append(line, one[0])
	}
}

func proxyHeaderFor(host string, port int) ([]byte, error) {
	if host == "" || len(host) > 255 || port < 1 || port > 65535 {
		return nil, errors.New("the destination cannot be named to the connector")
	}
	body := make([]byte, 12, 15+len(host))
	binary.BigEndian.PutUint16(body[10:], uint16(port))
	body = append(body, 0x02, 0, byte(len(host)))
	body = append(body, host...)
	head := append([]byte("\r\n\r\n\x00\r\nQUIT\n"), 0x21, 0x11, byte(len(body)>>8), byte(len(body)))
	return append(head, body...), nil
}

func (p *Proxy) openTunnel(ctx context.Context, target SnapshotConnector, host string, port int) (*tls.Conn, string, string, error) {
	if p.PersonToken == nil {
		return nil, "", "", errors.New("sign in with telara login to reach a connector")
	}
	token, err := p.PersonToken()
	if err != nil || token == "" {
		return nil, "", "", errors.New("sign in with telara login to reach a connector")
	}
	var last error
	for _, name := range target.Hosts {
		conn, err := p.tunnelTo(ctx, name, target, token, host, port)
		if err == nil {
			return conn, name, token, nil
		}
		var refused refusedByConnector
		if errors.As(err, &refused) {
			return nil, "", "", err
		}
		last = err
	}
	if last == nil {
		last = errors.New("the connector has no address")
	}
	return nil, "", "", fmt.Errorf("connector %s cannot be reached: %w", target.Connector, last)
}

type refusedByConnector string

func (r refusedByConnector) Error() string { return "the connector refused: " + string(r) }

func (p *Proxy) tunnelTo(ctx context.Context, name string, target SnapshotConnector, token, host string, port int) (*tls.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, tunnelTimeout)
	defer cancel()
	dial := p.Dial
	if dial == nil {
		var d net.Dialer
		dial = d.DialContext
	}
	raw, err := dial(ctx, "tcp", net.JoinHostPort(name, strconv.Itoa(target.TunnelPort)))
	if err != nil {
		return nil, err
	}
	conn := tls.Client(raw, &tls.Config{ServerName: name, RootCAs: p.ConnectorRoots, MinVersion: tls.VersionTLS13, NextProtos: []string{tunnelProtocol}})
	fail := func(err error) (*tls.Conn, error) {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(tunnelTimeout))
	if err := conn.HandshakeContext(ctx); err != nil {
		return fail(err)
	}
	if conn.ConnectionState().NegotiatedProtocol != tunnelProtocol {
		return fail(errors.New("the server is not a connector device tunnel"))
	}
	answer, err := readTunnelLine(conn)
	if err != nil || answer.Challenge == "" {
		return fail(errors.Join(errors.New("the connector sent no challenge"), err))
	}
	hello, err := json.Marshal(map[string]any{"challenge": answer.Challenge, "token": token, "resource_id": target.ResourceID, "port": target.Port})
	if err != nil {
		return fail(err)
	}
	header, err := proxyHeaderFor(host, port)
	if err != nil {
		return fail(err)
	}
	for _, message := range [][]byte{append(hello, '\n'), header} {
		if _, err := conn.Write(message); err != nil {
			return fail(err)
		}
		answer, err := readTunnelLine(conn)
		if err != nil {
			return fail(err)
		}
		if !answer.OK {
			return fail(refusedByConnector(answer.Error))
		}
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func (p *Proxy) serveConnector(w http.ResponseWriter, r *http.Request, host string, port int, decision netrule.Result) {
	target, err := p.connectorFor(decision.ResourceName)
	if err != nil {
		p.refuseByRule(w, r, host, decision, err)
		return
	}
	tunnel, name, token, err := p.openTunnel(r.Context(), target, host, port)
	if err != nil {
		p.refuseByRule(w, r, host, decision, err)
		return
	}
	defer tunnel.Close()
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "connect cannot be hijacked", http.StatusInternalServerError)
		return
	}
	client, buffered, err := hj.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	defer p.trackFlow(p.flowFacts(r.Context(), host, port), client, tunnel)()
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	reader := buffered.Reader
	_ = client.SetReadDeadline(time.Now().Add(clientFirstByte))
	first, peekErr := reader.Peek(1)
	_ = client.SetReadDeadline(time.Time{})
	event := Event{Time: p.now(), Class: "other", Dest: host, Status: http.StatusOK, Rule: decision.RuleID}
	switch {
	case peekErr == nil && first[0] == 0x16:
		p.serveConnectorTLS(r.Context(), &bufferedConn{Conn: client, reader: reader}, tunnel, host, port, target, name, token, decision)
	default:
		var wg sync.WaitGroup
		var up int64
		wg.Add(1)
		go func() {
			defer wg.Done()
			up, _ = io.Copy(tunnel, reader)
			_ = tunnel.CloseWrite()
		}()
		down, _ := io.Copy(client, tunnel)
		_ = client.Close()
		wg.Wait()
		event.Bytes = up + down
		p.recordFrom(r.Context(), event)
	}
}

func (p *Proxy) serveConnectorTLS(ctx context.Context, client net.Conn, first *tls.Conn, host string, port int, target SnapshotConnector, name, token string, decision netrule.Result) {
	refused := func(reason string) {
		p.addClassifyError(reason)
		p.recordFrom(ctx, Event{Time: p.now(), Class: "other", Dest: host, Status: http.StatusBadGateway, Rule: decision.RuleID})
	}
	if !p.canIssueFor(host) {
		refused("the device certificate cannot inspect " + host + " to reach its connector")
		return
	}
	if err := p.trustReady(); err != nil {
		refused(err.Error())
		return
	}
	plain, sni, err := p.handshakeTerminator(ctx, host).Handshake(ctx, client)
	if err != nil {
		refused(err.Error())
		return
	}
	defer plain.Close()
	if sni != "" && !strings.EqualFold(sni, host) {
		refused(fmt.Sprintf("tlsterm: sni %s does not match connect host %s", sni, host))
		return
	}
	forward := p.connectorHandler(host, port, target, name, token, decision, first)
	defer forward.close()
	listener := newOneConnListener(plain)
	srv := &http.Server{
		Handler:     forward,
		BaseContext: func(net.Listener) context.Context { return ctx },
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed || state == http.StateHijacked {
				listener.Close()
			}
		},
		ErrorLog: log.New(io.Discard, "", 0),
	}
	if err := srv.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		p.addClassifyError(err.Error())
	}
}

type connectorForwarder struct {
	proxy     *httputil.ReverseProxy
	transport *http.Transport
}

func (f *connectorForwarder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.proxy.ServeHTTP(w, r)
}

func (f *connectorForwarder) close() { f.transport.CloseIdleConnections() }

func (p *Proxy) connectorHandler(host string, port int, target SnapshotConnector, name, token string, decision netrule.Result, first *tls.Conn) *connectorForwarder {
	var mu sync.Mutex
	transport := &http.Transport{DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		mu.Lock()
		tunnel := first
		first = nil
		mu.Unlock()
		if tunnel == nil {
			var err error
			if tunnel, err = p.tunnelTo(ctx, name, target, token, host, port); err != nil {
				return nil, err
			}
		}
		inner := tls.Client(tunnel, &tls.Config{ServerName: name, RootCAs: p.ConnectorRoots, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
		if err := inner.HandshakeContext(ctx); err != nil {
			_ = inner.Close()
			return nil, err
		}
		return inner, nil
	}}
	proxy := &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(out *httputil.ProxyRequest) {
			out.Out.URL.Scheme = "https"
			out.Out.URL.Host = net.JoinHostPort(host, strconv.Itoa(port))
			out.Out.Host = out.In.Host
			out.Out.Header.Set(connectorTokenName, token)
		},
		ModifyResponse: func(res *http.Response) error {
			p.recordFrom(res.Request.Context(), Event{Time: p.now(), Class: "other", Dest: host, Status: res.StatusCode, Bytes: max(res.Request.ContentLength, 0), Rule: decision.RuleID})
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			writeRuleRefusal(w, fmt.Errorf("connector %s cannot be reached", target.Connector))
			p.addClassifyError(err.Error())
			p.recordFrom(r.Context(), Event{Time: p.now(), Class: "other", Dest: host, Status: http.StatusBadGateway, Rule: decision.RuleID})
		},
		ErrorLog: log.New(io.Discard, "", 0),
	}
	return &connectorForwarder{proxy: proxy, transport: transport}
}

func firstForward(results ...netrule.Result) netrule.Result {
	for _, r := range results {
		if r.Action == netrule.ForwardToConnector {
			return r
		}
	}
	return netrule.Result{}
}

type connectorForwards struct {
	proxy *Proxy
	host  string
	port  int

	mu   sync.Mutex
	open map[string]*connectorForwarder
}

func (p *Proxy) newConnectorForwards(host string, port int) *connectorForwards {
	return &connectorForwards{proxy: p, host: host, port: port, open: map[string]*connectorForwarder{}}
}

func (c *connectorForwards) serve(w http.ResponseWriter, r *http.Request, decision netrule.Result) {
	handler, err := c.handler(r.Context(), decision)
	if err != nil {
		c.proxy.refuseByRule(w, r, c.host, decision, err)
		return
	}
	handler.ServeHTTP(w, r)
}

func (c *connectorForwards) handler(ctx context.Context, decision netrule.Result) (*connectorForwarder, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if handler := c.open[decision.ResourceName]; handler != nil {
		return handler, nil
	}
	target, err := c.proxy.connectorFor(decision.ResourceName)
	if err != nil {
		return nil, err
	}
	tunnel, name, token, err := c.proxy.openTunnel(ctx, target, c.host, c.port)
	if err != nil {
		return nil, err
	}
	handler := c.proxy.connectorHandler(c.host, c.port, target, name, token, decision, tunnel)
	c.open[decision.ResourceName] = handler
	return handler, nil
}

func (c *connectorForwards) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, handler := range c.open {
		handler.close()
	}
}
