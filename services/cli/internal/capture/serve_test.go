package capture

import (
	"bufio"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/capture/ca"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/capture/tlsterm"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/discovery"
)

func TestServe_BlockedConnectDoesNotDialAndForwardsAMediatedCall(t *testing.T) {
	const answer = "model answer that must not be stored"
	const prompt = "secret prompt that must not be stored"
	var hits int
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.Header.Get("Authorization") != "Bearer client" {
			t.Errorf("authorization %q", r.Header.Get("Authorization"))
		}
		body, _ := io.ReadAll(r.Body)
		if string(body) != prompt {
			t.Errorf("body %q", body)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, answer)
	})
	api := http.Server{Handler: upstream}
	apiLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer api.Close()
	go api.Serve(apiLn)

	var dialed []string
	proxy := &Proxy{
		APIURL:     "http://" + apiLn.Addr().String(),
		MCPKey:     "proxy-key",
		ServiceUID: 501,
		Peer:       func(net.Conn) (int, error) { return 501, nil },
		Profile: func() Profile {
			p := DefaultProfile()
			p.BlockedDestinations = []string{"*.moonshot.cn"}
			return p
		},
		Resolve: func(host string) ([]net.IP, error) {
			if strings.Contains(host, "moonshot") {
				t.Errorf("resolved blocked host %s", host)
			}
			return []net.IP{net.ParseIP("1.1.1.1")}, nil
		},
		Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			return nil, io.EOF
		},
		Now: func() time.Time { return time.Unix(20, 0).UTC() },
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := listenCapture(0)
	if err != nil {
		t.Fatal(err)
	}
	go proxy.Serve(ctx, ln)

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, "CONNECT api.moonshot.cn:443 HTTP/1.1\r\nHost: api.moonshot.cn:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	conn.Close()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 403 || string(body) != `{"error":{"code":"destination_blocked"}}` {
		t.Fatalf("status %d body %s", resp.StatusCode, body)
	}
	if len(dialed) != 0 || hits != 0 {
		t.Fatalf("dialed %v hits %d", dialed, hits)
	}

	req, err := http.NewRequest(http.MethodPost, "http://"+ln.Addr().String()+"/mediated/v1/messages", strings.NewReader(prompt))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer client")
	got, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	gotBody, _ := io.ReadAll(got.Body)
	got.Body.Close()
	if got.StatusCode != 200 || string(gotBody) != answer || hits != 1 {
		t.Fatalf("status %d body %s hits %d", got.StatusCode, gotBody, hits)
	}
	raw, _ := json.Marshal(proxy.Events())
	if strings.Contains(string(raw), prompt) || strings.Contains(string(raw), answer) {
		t.Fatalf("event stored content %s", raw)
	}
}

func TestServe_UnreachableIsClosedAndAnotherUserIsDropped(t *testing.T) {
	var hits int
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ })
	api := http.Server{Handler: upstream}
	apiLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer api.Close()
	go api.Serve(apiLn)

	var uid atomic.Int32
	uid.Store(501)
	proxy := &Proxy{
		APIURL:     "http://" + apiLn.Addr().String(),
		ServiceUID: 501,
		Peer:       func(net.Conn) (int, error) { return int(uid.Load()), nil },
		Reachable:  func() bool { return false },
		Profile:    func() Profile { return DefaultProfile() },
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := listenCapture(0)
	if err != nil {
		t.Fatal(err)
	}
	go proxy.Serve(ctx, ln)

	resp, err := http.Post("http://"+ln.Addr().String()+"/mcp", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 503 || string(body) != `{"error":{"code":"telara_unreachable"}}` || hits != 0 {
		t.Fatalf("status %d body %s hits %d", resp.StatusCode, body, hits)
	}

	uid.Store(502)
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(conn, "GET /mcp HTTP/1.1\r\nHost: capture\r\n\r\n")
	buf := make([]byte, 32)
	n, err := conn.Read(buf)
	if n != 0 || err == nil {
		t.Fatalf("another user received %q err %v", buf[:n], err)
	}
}

func TestServe_PermittedConnectDialsTheResolvedAddress(t *testing.T) {
	const payload = "tunnel-payload-not-stored"
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	got := make(chan string, 1)
	go func() {
		c, err := echo.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, len(payload))
		_, _ = io.ReadFull(c, buf)
		got <- string(buf)
		_, _ = io.WriteString(c, "pong")
		c.Close()
	}()

	var dialed string
	proxy := &Proxy{
		ServiceUID: 501,
		Peer:       func(net.Conn) (int, error) { return 501, nil },
		Resolve: func(string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("1.1.1.1")}, nil
		},
		Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = addr
			return net.Dial("tcp", echo.Addr().String())
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := listenCapture(0)
	if err != nil {
		t.Fatal(err)
	}
	go proxy.Serve(ctx, ln)

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if _, err := io.WriteString(conn, payload); err != nil {
		t.Fatal(err)
	}
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.CloseWrite()
	}
	reply, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	var seen string
	select {
	case seen = <-got:
	case <-time.After(2 * time.Second):
		t.Fatal("the dialed side did not see the payload")
	}
	if dialed != "1.1.1.1:443" || string(reply) != "pong" || seen != payload {
		t.Fatalf("dialed %s reply %q payload %q", dialed, reply, seen)
	}
	raw, _ := json.Marshal(proxy.Events())
	if strings.Contains(string(raw), payload) || strings.Contains(string(raw), "pong") {
		t.Fatalf("event stored tunnel bytes %s", raw)
	}
	if len(proxy.Events()) != 1 || proxy.Events()[0].Protocol != "unknown" {
		t.Fatalf("protocol %+v", proxy.Events())
	}
}

func TestServe_TunnelNamesTLSWithoutStoringBytes(t *testing.T) {
	hello := append([]byte{0x16, 0x03, 0x03, 0x00, 0x01, 0x01}, []byte("secret-body")...)
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	got := make(chan []byte, 1)
	go func() {
		c, err := echo.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, len(hello))
		_, _ = io.ReadFull(c, buf)
		got <- buf
		c.Close()
	}()
	proxy := &Proxy{
		ServiceUID: 501,
		Peer:       func(net.Conn) (int, error) { return 501, nil },
		Resolve:    func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("1.1.1.1")}, nil },
		Dial: func(context.Context, string, string) (net.Conn, error) {
			return net.Dial("tcp", echo.Addr().String())
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := listenCapture(0)
	if err != nil {
		t.Fatal(err)
	}
	go proxy.Serve(ctx, ln)
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if _, err := conn.Write(hello); err != nil {
		t.Fatal(err)
	}
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.CloseWrite()
	}
	var seen []byte
	select {
	case seen = <-got:
	case <-time.After(2 * time.Second):
		t.Fatal("the dialed side did not see the hello")
	}
	if string(seen) != string(hello) {
		t.Fatalf("forwarded %q", seen)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && len(proxy.Events()) == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	raw, _ := json.Marshal(proxy.Events())
	if len(proxy.Events()) != 1 || proxy.Events()[0].Protocol != "tls" || strings.Contains(string(raw), "secret-body") {
		t.Fatalf("event %s", raw)
	}
}

func TestServe_PastTheDeadlineRefusesUntilContact(t *testing.T) {
	var hits int
	api := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ })}
	apiLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer api.Close()
	go api.Serve(apiLn)
	start := time.Unix(1_000, 0).UTC()
	limit := 600 * time.Second
	var n atomic.Int32
	stamps := []time.Time{start, start.Add(limit), start.Add(limit)}
	proxy := &Proxy{
		APIURL:     "http://" + apiLn.Addr().String(),
		ServiceUID: 501,
		Peer:       func(net.Conn) (int, error) { return 501, nil },
		Profile:    func() Profile { return DefaultProfile() },
		Now: func() time.Time {
			i := int(n.Add(1)) - 1
			if i >= len(stamps) {
				return stamps[len(stamps)-1]
			}
			return stamps[i]
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := listenCapture(0)
	if err != nil {
		t.Fatal(err)
	}
	go proxy.Serve(ctx, ln)
	post := func() (int, string) {
		t.Helper()
		resp, err := http.Post("http://"+ln.Addr().String()+"/mediated/v1/messages", "application/json", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode, string(body)
	}
	if status, _ := post(); status != 200 || hits != 1 {
		t.Fatalf("first status %d hits %d", status, hits)
	}
	status, body := post()
	if status != 503 || body != `{"error":{"code":"telara_unreachable"}}` || hits != 1 {
		t.Fatalf("deadline status %d body %s hits %d", status, body, hits)
	}
	proxy.noteContact(start.Add(limit))
	if status, _ := post(); status != 200 || hits != 2 {
		t.Fatalf("reset status %d hits %d", status, hits)
	}
}

func TestServe_BypassFileUploadsOnTheNextContact(t *testing.T) {
	var hits int
	api := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	})}
	apiLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer api.Close()
	go api.Serve(apiLn)
	path := filepath.Join(t.TempDir(), "bypass.json")
	reachable := false
	var uploaded []BypassRecord
	proxy := &Proxy{
		APIURL:     "http://" + apiLn.Addr().String(),
		ServiceUID: 501,
		Peer:       func(net.Conn) (int, error) { return 501, nil },
		BypassPath: path,
		Reachable:  func() bool { return reachable },
		Profile: func() Profile {
			profile := DefaultProfile()
			profile.FailMode["llm"] = FailOpen
			return profile
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := listenCapture(0)
	if err != nil {
		t.Fatal(err)
	}
	go proxy.Serve(ctx, ln)
	first, err := http.Post("http://"+ln.Addr().String()+"/mediated/v1/messages", "application/json", strings.NewReader("secret prompt"))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(first.Body)
	first.Body.Close()
	if first.StatusCode != 200 || hits != 1 {
		t.Fatalf("open status %d hits %d", first.StatusCode, hits)
	}
	kept, err := readBypassFile(path)
	if err != nil || len(kept) != 1 || strings.Contains(kept[0].Dest, "secret") {
		t.Fatalf("%+v %v", kept, err)
	}
	reachable = true
	proxy.Upload = func(records []BypassRecord) error {
		uploaded = records
		return nil
	}
	second, err := http.Post("http://"+ln.Addr().String()+"/mediated/v1/messages", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(second.Body)
	second.Body.Close()
	left, err := readBypassFile(path)
	if second.StatusCode != 200 || hits != 2 || len(uploaded) != 1 || len(left) != 0 || err != nil {
		t.Fatalf("status %d hits %d uploaded %d left %d err %v", second.StatusCode, hits, len(uploaded), len(left), err)
	}
}

func TestServe_ProfileWaitChangesTheFailModeAndABadWaitDoesNot(t *testing.T) {
	var hits int
	api := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ })}
	apiLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer api.Close()
	go api.Serve(apiLn)
	proxy := &Proxy{
		APIURL:     "http://" + apiLn.Addr().String(),
		ServiceUID: 501,
		Peer:       func(net.Conn) (int, error) { return 501, nil },
		Reachable:  func() bool { return false },
		Profile:    func() Profile { return DefaultProfile() },
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := listenCapture(0)
	if err != nil {
		t.Fatal(err)
	}
	go proxy.Serve(ctx, ln)
	post := func() int {
		t.Helper()
		resp, err := http.Post("http://"+ln.Addr().String()+"/mediated/v1/messages", "application/json", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	if post() != 503 || hits != 0 {
		t.Fatalf("closed status hits %d", hits)
	}
	open := json.RawMessage(`{"fail_mode":{"llm":"fail_open","mcp":"fail_closed","other":"fail_closed"},"max_offline_seconds":600}`)
	if err := proxy.ApplyProfileWait(open); err != nil {
		t.Fatal(err)
	}
	if post() != 200 || hits != 1 {
		t.Fatalf("open status hits %d", hits)
	}
	if err := proxy.ApplyProfileWait([]byte("{")); err == nil || !strings.Contains(err.Error(), "capture profile refused") {
		t.Fatalf("%v", err)
	}
	if post() != 200 || hits != 2 {
		t.Fatalf("bad wait changed the mode, hits %d", hits)
	}
}

func TestServe_KnownHostIsObservedAndUnknownHostIsUnseen(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 32)
				n, _ := c.Read(buf)
				if string(buf[:n]) == "hi" {
					_, _ = io.WriteString(c, "pong")
				}
			}(c)
		}
	}()
	store, err := OpenObservedStore(filepath.Join(t.TempDir(), "observed.json"))
	if err != nil {
		t.Fatal(err)
	}
	var dialed atomic.Int32
	now := time.Date(2026, 12, 9, 5, 0, 0, 0, time.UTC)
	proxy := &Proxy{
		ServiceUID: 501,
		Peer:       func(net.Conn) (int, error) { return 501, nil },
		Profile: func() Profile {
			profile := DefaultProfile()
			profile.KnownAIDestinations = []string{"api.openai.com", "api.moonshot.cn"}
			profile.BlockedDestinations = []string{"*.moonshot.cn"}
			return profile
		},
		Resolve: func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("1.1.1.1")}, nil },
		Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed.Add(1)
			if addr != "1.1.1.1:443" {
				return nil, fmt.Errorf("dialed %s", addr)
			}
			return net.Dial("tcp", echo.Addr().String())
		},
		Identity: func() (string, string, string, error) {
			return "sha256:abc", "path_hash", "claude-code", nil
		},
		Observations:    store,
		InstallationKey: "device-1",
		ReportUpload:    func([]discovery.DiscoveryReport) error { return nil },
		Now:             func() time.Time { return now },
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := listenCapture(0)
	if err != nil {
		t.Fatal(err)
	}
	go proxy.Serve(ctx, ln)

	status, body := readConnect(t, ln.Addr().String(), "example.com:443", "")
	if status != 200 || dialed.Load() != 1 {
		t.Fatalf("unseen status %d body %s dials %d", status, body, dialed.Load())
	}
	if unseen := proxy.Unseen(); len(unseen) != 1 || unseen[0] != "example.com" {
		t.Fatalf("unseen %v", unseen)
	}
	if obs, _, _ := store.Snapshot(); len(obs) != 0 {
		t.Fatalf("unseen host stored %+v", obs)
	}

	status, body = readConnect(t, ln.Addr().String(), "api.moonshot.cn:443", "")
	if status != 403 || body != `{"error":{"code":"destination_blocked"}}` || dialed.Load() != 1 {
		t.Fatalf("blocked status %d body %s dials %d", status, body, dialed.Load())
	}
	blocked := waitObservation(t, store, "api.moonshot.cn")
	if blocked.Blocked != 1 || blocked.Connections != 1 || blocked.Bytes != 0 {
		t.Fatalf("%+v", blocked)
	}

	status, body = readConnect(t, ln.Addr().String(), "api.openai.com:443", "hi")
	if status != 200 || body != "pong" || dialed.Load() != 2 {
		t.Fatalf("known status %d body %s dials %d", status, body, dialed.Load())
	}
	known := waitObservation(t, store, "api.openai.com")
	if known.Connections != 1 || known.ProcessIdentity != "sha256:abc" || known.Blocked != 0 {
		t.Fatalf("%+v", known)
	}
	sight, flush := store.ReportArmed()
	if !sight || !flush {
		t.Fatalf("sight %v flush %v", sight, flush)
	}
	status, body = readConnect(t, ln.Addr().String(), "api.openai.com:443", "hi")
	if status != 200 || body != "pong" {
		t.Fatalf("repeat status %d body %s", status, body)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		known = waitObservation(t, store, "api.openai.com")
		if known.Connections == 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if known.Connections != 2 {
		t.Fatalf("%+v", known)
	}
	sightAgain, _ := store.ReportArmed()
	if !sightAgain {
		t.Fatal("the first-sight timer was not armed")
	}
	obs, _, _ := store.Snapshot()
	reports, err := BuildReports(discovery.CollectorIdentity{InstallationKey: "device-1", CollectorKind: "capture_proxy"}, "2026-12-09", obs, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(reports)
	if strings.Contains(string(raw), "example.com") || strings.Contains(string(raw), "moonshot") || strings.Contains(string(raw), "hi") || strings.Contains(string(raw), "pong") {
		t.Fatalf("report named an unseen host, a blocked-only host, or tunnel bytes: %s", raw)
	}
	if len(reports) != 1 || len(reports[0].ResourceAssertions) != 1 || reports[0].ResourceAssertions[0].EndpointHost != "api.openai.com" || reports[0].Scopes[0].CollectionStatus != discovery.WireCollectionPartial {
		t.Fatalf("%s", raw)
	}
}

func TestServe_KnownHostWithoutAStoreOrIdentityIsRefused(t *testing.T) {
	var dialed atomic.Int32
	proxy := &Proxy{
		ServiceUID: 501,
		Peer:       func(net.Conn) (int, error) { return 501, nil },
		Profile: func() Profile {
			profile := DefaultProfile()
			profile.KnownAIDestinations = []string{"api.openai.com"}
			return profile
		},
		Resolve: func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("1.1.1.1")}, nil },
		Dial: func(context.Context, string, string) (net.Conn, error) {
			dialed.Add(1)
			return nil, io.EOF
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := listenCapture(0)
	if err != nil {
		t.Fatal(err)
	}
	go proxy.Serve(ctx, ln)
	status, body := readConnect(t, ln.Addr().String(), "api.openai.com:443", "")
	if status != 503 || body != "capture observation store is not configured\n" || dialed.Load() != 0 {
		t.Fatalf("status %d body %q dials %d", status, body, dialed.Load())
	}
	if errs := proxy.ClassifyErrors(); len(errs) != 1 || errs[0] != "capture observation store is not configured" {
		t.Fatalf("%v", errs)
	}

	store, err := OpenObservedStore(filepath.Join(t.TempDir(), "observed.json"))
	if err != nil {
		t.Fatal(err)
	}
	proxy.Observations = store
	status, body = readConnect(t, ln.Addr().String(), "api.openai.com:443", "")
	if status != 503 || body != "capture observation has no process identity\n" || dialed.Load() != 0 {
		t.Fatalf("status %d body %q dials %d", status, body, dialed.Load())
	}
	if obs, _, _ := store.Snapshot(); len(obs) != 0 {
		t.Fatalf("refused host stored %+v", obs)
	}
}

func TestPrepareSight_UnseenListRefusesTheNextHost(t *testing.T) {
	proxy := &Proxy{Profile: func() Profile {
		profile := DefaultProfile()
		profile.KnownAIDestinations = []string{"api.openai.com"}
		return profile
	}}
	for i := 0; i < maxUnseenHosts; i++ {
		host := fmt.Sprintf("h%d.example", i)
		sight, err := proxy.prepareSight(context.Background(), host, 443)
		if err != nil || sight.Sight != SightUnseen {
			t.Fatalf("%s %v %+v", host, err, sight)
		}
	}
	sight, err := proxy.prepareSight(context.Background(), "overflow.example", 443)
	if err != nil || sight.Sight != SightUnseen || len(proxy.Unseen()) != maxUnseenHosts {
		t.Fatalf("%v %+v %d", err, sight, len(proxy.Unseen()))
	}
	if errs := proxy.ClassifyErrors(); len(errs) != 1 || errs[0] != "unseen host list is full" {
		t.Fatalf("%v", errs)
	}
}

func readConnect(t *testing.T, addr, target, payload string) (int, string) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(conn, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode, string(body)
	}
	resp.Body.Close()
	if payload == "" {
		return resp.StatusCode, ""
	}
	if _, err := io.WriteString(conn, payload); err != nil {
		t.Fatal(err)
	}
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.CloseWrite()
	}
	reply, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(reply)
}

func waitObservation(t *testing.T, store *ObservedStore, host string) Observation {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		obs, _, _ := store.Snapshot()
		for _, item := range obs {
			if item.Host == host {
				return item
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s was not observed: %+v", host, obs)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestIntercepts_ProfileListOverridesTheTerminator(t *testing.T) {
	proxy := &Proxy{
		Profile: func() Profile {
			profile := DefaultProfile()
			profile.Intercept = []string{"api.openai.com"}
			return profile
		},
		Intercept: &tlsterm.Terminator{
			Hosts: func() map[string]struct{} { return map[string]struct{}{"api.anthropic.com": {}} },
		},
	}
	if !proxy.intercepts("api.openai.com") || proxy.intercepts("api.anthropic.com") {
		t.Fatal("the profile list did not decide")
	}
	proxy.Profile = func() Profile { return DefaultProfile() }
	if !proxy.intercepts("api.anthropic.com") || proxy.intercepts("example.com") {
		t.Fatal("the terminator list was not used when the profile list is empty")
	}
	proxy.Intercept = nil
	if proxy.intercepts("api.anthropic.com") {
		t.Fatal("a missing terminator intercepted")
	}
}

func TestIntercepts_MetadataOnlyHostIsNotTerminated(t *testing.T) {
	proxy := &Proxy{
		Profile: func() Profile {
			profile := DefaultProfile()
			profile.MetadataOnlyHosts = []string{"slack.com", "*.googleapis.com"}
			return profile
		},
		Intercept: &tlsterm.Terminator{
			Hosts: func() map[string]struct{} {
				return map[string]struct{}{"slack.com": {}, "generativelanguage.googleapis.com": {}, "api.anthropic.com": {}}
			},
		},
	}
	if proxy.intercepts("slack.com") || proxy.intercepts("generativelanguage.googleapis.com") {
		t.Fatal("a metadata-only host was intercepted")
	}
	if !proxy.intercepts("api.anthropic.com") {
		t.Fatal("a listed host was treated as metadata-only")
	}
}

func TestServe_TrustCheckRefusesBeforeDial(t *testing.T) {
	var dialed atomic.Int32
	root := &x509.Certificate{SerialNumber: big.NewInt(0x111111)}
	pinned := &x509.Certificate{SerialNumber: big.NewInt(0x3a91c2)}
	proxy := &Proxy{
		ServiceUID: 501,
		Peer:       func(net.Conn) (int, error) { return 501, nil },
		Profile: func() Profile {
			profile := DefaultProfile()
			profile.Intercept = []string{"api.anthropic.com"}
			profile.TrustCheck = true
			profile.CASerial = "3a91c2"
			return profile
		},
		Resolve: func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("1.1.1.1")}, nil },
		Dial: func(context.Context, string, string) (net.Conn, error) {
			dialed.Add(1)
			return nil, io.EOF
		},
		Intercept: &tlsterm.Terminator{
			Hosts: func() map[string]struct{} { return map[string]struct{}{"api.anthropic.com": {}} },
			CA: func() (ca.Material, *x509.Certificate, crypto.Signer, error) {
				return ca.Material{}, root, nil, nil
			},
			Process: func() string { return "sha256:curl" },
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := listenCapture(0)
	if err != nil {
		t.Fatal(err)
	}
	go proxy.Serve(ctx, ln)
	status, body := readConnect(t, ln.Addr().String(), "api.anthropic.com:443", "")
	if status != 503 || body != "capture ca: trust store is not configured\n" || dialed.Load() != 0 {
		t.Fatalf("status %d body %q dials %d", status, body, dialed.Load())
	}
	proxy.TrustRoots = func() ([]*x509.Certificate, error) { return []*x509.Certificate{root}, nil }
	status, body = readConnect(t, ln.Addr().String(), "api.anthropic.com:443", "")
	if status != 503 || body != "capture ca: root serial 3a91c2 is not in the trust store\n" || dialed.Load() != 0 {
		t.Fatalf("status %d body %q dials %d", status, body, dialed.Load())
	}
	proxy.TrustRoots = func() ([]*x509.Certificate, error) { return []*x509.Certificate{root, pinned}, nil }
	status, body = readConnect(t, ln.Addr().String(), "api.anthropic.com:443", "")
	if status != 503 || body != "capture ca: issuing root serial does not match 3a91c2\n" || dialed.Load() != 0 {
		t.Fatalf("status %d body %q dials %d", status, body, dialed.Load())
	}
	proxy.Intercept.CA = func() (ca.Material, *x509.Certificate, crypto.Signer, error) {
		return ca.Material{IssuingCertPEM: []byte("not a certificate")}, pinned, nil, nil
	}
	status, body = readConnect(t, ln.Addr().String(), "api.anthropic.com:443", "")
	if status != 503 || body != "capture ca: issuing CA is not signed by the tenant root\n" || dialed.Load() != 0 {
		t.Fatalf("status %d body %q dials %d", status, body, dialed.Load())
	}
	now := time.Now().UTC()
	material, issuingRoot := issuingSignedBy(t, now, big.NewInt(0x3a91c2), []string{"api.anthropic.com"})
	proxy.TrustRoots = func() ([]*x509.Certificate, error) { return []*x509.Certificate{issuingRoot}, nil }
	proxy.Intercept.CA = func() (ca.Material, *x509.Certificate, crypto.Signer, error) {
		return material, issuingRoot, nil, nil
	}
	if err := proxy.trustReady(); err != nil {
		t.Fatal(err)
	}
}

func TestServe_InterceptedConnectForwardsTheRequestAndDropsTheBody(t *testing.T) {
	const prompt = "secret-prompt"
	const answer = "model-answer"
	var saw string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == promptPolicyPath {
			_, _ = io.WriteString(w, `{"apps":[]}`)
			return
		}
		body, _ := io.ReadAll(r.Body)
		saw = string(body)
		if r.URL.Path != "/mediated/v1/messages" {
			t.Errorf("path %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, answer)
	}))
	defer upstream.Close()

	now := time.Now().UTC()
	material, root, key := testIssuing(t, now)
	pool := x509.NewCertPool()
	pool.AddCert(root)
	var dialed atomic.Int32
	store, err := OpenObservedStore(filepath.Join(t.TempDir(), "observed.json"))
	if err != nil {
		t.Fatal(err)
	}
	proxy := &Proxy{
		APIURL:     upstream.URL,
		ServiceUID: 501,
		Peer:       func(net.Conn) (int, error) { return 501, nil },
		Profile: func() Profile {
			profile := DefaultProfile()
			profile.KnownAIDestinations = []string{"api.anthropic.com"}
			return profile
		},
		Resolve: func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("1.1.1.1")}, nil },
		Dial: func(context.Context, string, string) (net.Conn, error) {
			dialed.Add(1)
			return nil, io.EOF
		},
		Identity:     func() (string, string, string, error) { return "sha256:curl", "path_hash", "curl", nil },
		Observations: store,
		Intercept: &tlsterm.Terminator{
			Hosts:    func() map[string]struct{} { return map[string]struct{}{"api.anthropic.com": {}} },
			CA:       func() (ca.Material, *x509.Certificate, crypto.Signer, error) { return material, root, key, nil },
			Process:  func() string { return "sha256:curl" },
			Clock:    func() time.Time { return now },
			Fallback: &tlsterm.Fallback{},
			Cache:    &tlsterm.Cache{},
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := listenCapture(0)
	if err != nil {
		t.Fatal(err)
	}
	go proxy.Serve(ctx, ln)

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(conn, "CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	established, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if established.StatusCode != 200 {
		body, _ := io.ReadAll(established.Body)
		t.Fatalf("connect status %d %s", established.StatusCode, body)
	}
	tlsConn := tls.Client(prefixConn{Reader: reader, Conn: conn}, &tls.Config{
		ServerName: "api.anthropic.com", RootCAs: pool, NextProtos: []string{"http/1.1"},
	})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatal(err)
	}
	request := "POST /mediated/v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\nContent-Length: 13\r\n\r\n" + prompt
	if _, err := io.WriteString(tlsConn, request); err != nil {
		t.Fatal(err)
	}
	got, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(got.Body)
	got.Body.Close()
	if got.StatusCode != 200 || string(body) != answer || saw != prompt || dialed.Load() != 0 {
		t.Fatalf("status %d body %q saw %q dials %d", got.StatusCode, body, saw, dialed.Load())
	}
	raw, _ := json.Marshal(proxy.Events())
	fallback, _ := json.Marshal(proxy.Intercept.Fallback.Events)
	if strings.Contains(string(raw), prompt) || strings.Contains(string(raw), answer) || strings.Contains(string(fallback), prompt) {
		t.Fatalf("stored body events %s fallback %s", raw, fallback)
	}
	known := waitObservation(t, store, "api.anthropic.com")
	if known.ProcessIdentity != "sha256:curl" || known.Connections != 1 {
		t.Fatalf("%+v", known)
	}
}

func TestServe_UnlistedConnectStaysATunnel(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		c, err := echo.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, "tunneled")
	}()
	now := time.Now().UTC()
	material, root, key := testIssuing(t, now)
	var dialed atomic.Int32
	proxy := &Proxy{
		ServiceUID: 501,
		Peer:       func(net.Conn) (int, error) { return 501, nil },
		Resolve:    func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("1.1.1.1")}, nil },
		Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed.Add(1)
			if addr != "1.1.1.1:443" {
				return nil, fmt.Errorf("dialed %s", addr)
			}
			return net.Dial("tcp", echo.Addr().String())
		},
		Intercept: &tlsterm.Terminator{
			Hosts:   func() map[string]struct{} { return map[string]struct{}{"api.anthropic.com": {}} },
			CA:      func() (ca.Material, *x509.Certificate, crypto.Signer, error) { return material, root, key, nil },
			Process: func() string { return "sha256:curl" },
			Clock:   func() time.Time { return now },
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := listenCapture(0)
	if err != nil {
		t.Fatal(err)
	}
	go proxy.Serve(ctx, ln)
	status, body := readConnect(t, ln.Addr().String(), "example.com:443", "")
	if status != 200 || dialed.Load() != 1 {
		t.Fatalf("status %d body %s dials %d", status, body, dialed.Load())
	}
}

func TestServe_HostOutsideTheIssuingCAStaysATunnel(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		c, err := echo.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, "tunneled")
	}()
	now := time.Now().UTC()
	material, root, key := testIssuing(t, now)
	allowed, err := material.Permits("bank.example.com")
	if err != nil || allowed {
		t.Fatalf("bank permitted %v %v", allowed, err)
	}
	var dialed atomic.Int32
	proxy := &Proxy{
		ServiceUID: 501,
		Peer:       func(net.Conn) (int, error) { return 501, nil },
		Resolve:    func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("1.1.1.1")}, nil },
		Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed.Add(1)
			return net.Dial("tcp", echo.Addr().String())
		},
		Profile: func() Profile {
			profile := DefaultProfile()
			profile.Intercept = []string{"api.anthropic.com", "bank.example.com"}
			return profile
		},
		Intercept: &tlsterm.Terminator{
			Hosts: func() map[string]struct{} {
				return map[string]struct{}{"api.anthropic.com": {}, "bank.example.com": {}}
			},
			CA:      func() (ca.Material, *x509.Certificate, crypto.Signer, error) { return material, root, key, nil },
			Process: func() string { return "sha256:curl" },
			Clock:   func() time.Time { return now },
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := listenCapture(0)
	if err != nil {
		t.Fatal(err)
	}
	go proxy.Serve(ctx, ln)
	status, body := readConnect(t, ln.Addr().String(), "bank.example.com:443", "")
	if status != 200 || dialed.Load() != 1 {
		t.Fatalf("status %d body %s dials %d", status, body, dialed.Load())
	}
}

func TestServe_ExpiredIssuingCAStaysATunnel(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		c, err := echo.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, "tunneled")
	}()
	issued := time.Now().UTC().Add(-31 * 24 * time.Hour)
	material, root, key := testIssuing(t, issued)
	if !material.Expired(time.Now().UTC()) {
		t.Fatal("issuing CA was still inside 30 days")
	}
	var dialed atomic.Int32
	proxy := &Proxy{
		ServiceUID: 501,
		Peer:       func(net.Conn) (int, error) { return 501, nil },
		Resolve:    func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("1.1.1.1")}, nil },
		Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed.Add(1)
			return net.Dial("tcp", echo.Addr().String())
		},
		Profile: func() Profile {
			profile := DefaultProfile()
			profile.Intercept = []string{"api.anthropic.com"}
			return profile
		},
		Intercept: &tlsterm.Terminator{
			Hosts:   func() map[string]struct{} { return map[string]struct{}{"api.anthropic.com": {}} },
			CA:      func() (ca.Material, *x509.Certificate, crypto.Signer, error) { return material, root, key, nil },
			Process: func() string { return "sha256:curl" },
			Clock:   func() time.Time { return time.Now().UTC() },
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := listenCapture(0)
	if err != nil {
		t.Fatal(err)
	}
	go proxy.Serve(ctx, ln)
	status, body := readConnect(t, ln.Addr().String(), "api.anthropic.com:443", "")
	if status != 200 || dialed.Load() != 1 {
		t.Fatalf("status %d body %s dials %d", status, body, dialed.Load())
	}
}

func TestServe_IssuingCAThatCannotCoverALeafStaysATunnel(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		c, err := echo.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, "tunneled")
	}()
	issued := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	material, root, key := testIssuing(t, issued)
	now := issued.Add(29*24*time.Hour + 2*time.Hour)
	if material.Expired(now) || material.Covers(tlsterm.LeafNotAfter(now)) {
		t.Fatalf("expired %v covers %v", material.Expired(now), material.Covers(tlsterm.LeafNotAfter(now)))
	}
	var dialed atomic.Int32
	proxy := &Proxy{
		ServiceUID: 501,
		Now:        func() time.Time { return now },
		Peer:       func(net.Conn) (int, error) { return 501, nil },
		Resolve:    func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("1.1.1.1")}, nil },
		Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed.Add(1)
			return net.Dial("tcp", echo.Addr().String())
		},
		Profile: func() Profile {
			profile := DefaultProfile()
			profile.Intercept = []string{"api.anthropic.com"}
			return profile
		},
		Intercept: &tlsterm.Terminator{
			Hosts:   func() map[string]struct{} { return map[string]struct{}{"api.anthropic.com": {}} },
			CA:      func() (ca.Material, *x509.Certificate, crypto.Signer, error) { return material, root, key, nil },
			Process: func() string { return "sha256:curl" },
			Clock:   func() time.Time { return now },
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := listenCapture(0)
	if err != nil {
		t.Fatal(err)
	}
	go proxy.Serve(ctx, ln)
	status, body := readConnect(t, ln.Addr().String(), "api.anthropic.com:443", "")
	if status != 200 || dialed.Load() != 1 {
		t.Fatalf("status %d body %s dials %d", status, body, dialed.Load())
	}
}

func TestServe_ChainUsesTheExplicitProxy(t *testing.T) {
	explicit, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer explicit.Close()
	var connectTarget string
	go func() {
		conn, err := explicit.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		line, _ := reader.ReadString('\n')
		connectTarget = strings.TrimSpace(line)
		for {
			extra, _ := reader.ReadString('\n')
			if extra == "\r\n" || extra == "\n" || extra == "" {
				break
			}
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		_, _ = io.WriteString(conn, "tunneled")
	}()
	var dialed []string
	proxy := &Proxy{
		ServiceUID: 501,
		Peer:       func(net.Conn) (int, error) { return 501, nil },
		Resolve:    func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("1.1.1.1")}, nil },
		Profile: func() Profile {
			profile := DefaultProfile()
			profile.SWG.Mode = "chain"
			profile.SWG.UpstreamProxy = explicit.Addr().String()
			return profile
		},
		Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			if addr != explicit.Addr().String() {
				return nil, fmt.Errorf("dialed %s", addr)
			}
			return net.Dial("tcp", addr)
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := listenCapture(0)
	if err != nil {
		t.Fatal(err)
	}
	go proxy.Serve(ctx, ln)
	status, body := readConnect(t, ln.Addr().String(), "example.com:443", "")
	if status != 200 || body != "" || connectTarget != "CONNECT example.com:443 HTTP/1.1" {
		t.Fatalf("status %d body %q target %q dials %v", status, body, connectTarget, dialed)
	}
	deadline := time.Now().Add(time.Second)
	var events []Event
	for {
		events = proxy.Events()
		if len(events) == 1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(events) != 1 || events[0].UpstreamProxy != explicit.Addr().String() {
		t.Fatalf("%+v", events)
	}
}

func TestIntercepts_UnknownIssuerStaysOffUntilChainIsChosen(t *testing.T) {
	cert := selfSigned(t, "Company Gateway")
	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer tlsLn.Close()
	go func() {
		for {
			conn, err := tlsLn.Accept()
			if err != nil {
				return
			}
			_ = conn.(*tls.Conn).Handshake()
			conn.Close()
		}
	}()
	proxy := &Proxy{
		Profile: func() Profile {
			profile := DefaultProfile()
			profile.Intercept = []string{"api.openai.com"}
			return profile
		},
		Dial: func(context.Context, string, string) (net.Conn, error) {
			return net.Dial("tcp", tlsLn.Addr().String())
		},
		Intercept: &tlsterm.Terminator{
			Hosts: func() map[string]struct{} { return map[string]struct{}{"api.openai.com": {}} },
		},
		IssuerKnown: func(string) bool { return false },
	}
	if err := proxy.Inspect(context.Background()); err == nil {
		t.Fatal("an untrusted issuer was accepted")
	}
	if proxy.intercepts("api.openai.com") {
		t.Fatal("an inspected host stayed on the intercept path")
	}
	row, ok := proxy.inspection("api.openai.com")
	if !ok || row.Issuer != "Company Gateway" || row.Known {
		t.Fatalf("%+v %v", row, ok)
	}
	proxy.Profile = func() Profile {
		profile := DefaultProfile()
		profile.Intercept = []string{"api.openai.com"}
		profile.SWG.Mode = "chain"
		profile.SWG.UpstreamProxy = "proxy.corp.example.com:8080"
		return profile
	}
	if !proxy.intercepts("api.openai.com") {
		t.Fatal("chain mode held a host the administrator chose to send through the gateway")
	}
	proxy.Profile = func() Profile {
		profile := DefaultProfile()
		profile.Intercept = []string{"api.openai.com"}
		profile.SWG.Mode = "bypass_only"
		return profile
	}
	if proxy.intercepts("api.openai.com") {
		t.Fatal("bypass_only intercepted a host that is not a known public issuer")
	}
}

func TestForward_UntrustedUpstreamIs502NotBypass(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		hits.Add(1)
	}))
	defer upstream.Close()
	explicit, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer explicit.Close()
	go func() {
		for {
			conn, err := explicit.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				reader := bufio.NewReader(conn)
				line, err := reader.ReadString('\n')
				if err != nil {
					return
				}
				var target string
				_, _ = fmt.Sscanf(line, "CONNECT %s", &target)
				for {
					extra, err := reader.ReadString('\n')
					if err != nil || extra == "\r\n" || extra == "\n" {
						break
					}
				}
				next, err := net.Dial("tcp", target)
				if err != nil {
					_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
					return
				}
				defer next.Close()
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				go io.Copy(next, reader)
				_, _ = io.Copy(conn, next)
			}(conn)
		}
	}()
	proxy := &Proxy{
		APIURL: upstream.URL,
		Profile: func() Profile {
			profile := DefaultProfile()
			profile.SWG.Mode = "chain"
			profile.SWG.UpstreamProxy = explicit.Addr().String()
			return profile
		},
	}
	req := httptest.NewRequest(http.MethodPost, "http://capture/mediated/v1/messages", strings.NewReader("secret-prompt"))
	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, req)
	if rec.Code != 502 || rec.Body.String() != upstreamUntrustedBody || hits.Load() != 0 {
		t.Fatalf("status %d body %q hits %d", rec.Code, rec.Body.String(), hits.Load())
	}
	events := proxy.Events()
	if len(events) != 1 || events[0].Status != 502 || events[0].InspectedBy == "" {
		t.Fatalf("%+v", events)
	}
}

type prefixConn struct {
	*bufio.Reader
	net.Conn
}

func (p prefixConn) Read(b []byte) (int, error) { return p.Reader.Read(b) }

func issuingSignedBy(t *testing.T, now time.Time, serial *big.Int, hosts []string) (ca.Material, *x509.Certificate) {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "tenant-root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 1,
		KeyUsage: x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTpl, rootTpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	issuingKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuingTpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "issuing"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true,
		KeyUsage:                    x509.KeyUsageCertSign,
		PermittedDNSDomains:         hosts,
		PermittedDNSDomainsCritical: true,
	}
	issuingDER, err := x509.CreateCertificate(rand.Reader, issuingTpl, root, &issuingKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	return ca.Material{IssuingCertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuingDER})}, root
}

func testIssuing(t *testing.T, now time.Time) (ca.Material, *x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "issuing"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true,
		KeyUsage:                    x509.KeyUsageCertSign,
		PermittedDNSDomains:         []string{"api.anthropic.com"},
		PermittedDNSDomainsCritical: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return ca.Material{IssuingCertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}, cert, key
}

func TestServe_CanaryAbsentFromEveryWrittenFile(t *testing.T) {
	const canaryPrompt = "canary-prompt-that-must-never-be-stored"
	const canaryKey = "sk-ant-canary-provider-key"
	dir := t.TempDir()
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 16)
				n, _ := c.Read(buf)
				if string(buf[:n]) == "hi" {
					_, _ = io.WriteString(c, "pong")
				}
			}(c)
		}
	}()
	store, err := OpenObservedStore(filepath.Join(dir, "observed.json"))
	if err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"msg_canary"}`)
	}))
	defer upstream.Close()
	reachableCalls := 0
	proxy := &Proxy{
		APIURL:     upstream.URL,
		ServiceUID: 501,
		Peer:       func(net.Conn) (int, error) { return 501, nil },
		Profile: func() Profile {
			profile := DefaultProfile()
			profile.FailMode["llm"] = FailOpen
			profile.KnownAIDestinations = []string{"api.openai.com"}
			return profile
		},
		Resolve: func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("1.1.1.1")}, nil },
		Dial: func(_ context.Context, _, _ string) (net.Conn, error) {
			return net.Dial("tcp", echo.Addr().String())
		},
		Reachable: func() bool {
			reachableCalls++
			return reachableCalls > 1
		},
		Identity:     func() (string, string, string, error) { return "sha256:canary-host", "path_hash", "curl", nil },
		Observations: store,
		BypassPath:   filepath.Join(dir, "bypass.json"),
		StatusPath:   filepath.Join(dir, "status.json"),
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := listenCapture(0)
	if err != nil {
		t.Fatal(err)
	}
	go proxy.Serve(ctx, ln)
	if err := proxy.writePinnedVersion("9.9.9"); err != nil {
		t.Fatal(err)
	}

	req, err := http.NewRequest(http.MethodPost, "http://"+ln.Addr().String()+"/v1/messages", strings.NewReader(canaryPrompt))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("x-api-key", canaryKey)
	req.Header.Set("Content-Type", "application/json")
	req.ContentLength = int64(len(canaryPrompt))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("forward status %d", resp.StatusCode)
	}
	status, body := readConnect(t, ln.Addr().String(), "api.openai.com:443", "hi")
	if status != http.StatusOK || body != "pong" {
		t.Fatalf("known CONNECT status %d body %q", status, body)
	}
	_ = waitObservation(t, store, "api.openai.com")
	if _, err := os.Stat(filepath.Join(dir, "bypass.json")); err != nil {
		t.Fatalf("bypass file was not written: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "observed.json")); err != nil {
		t.Fatalf("observation file was not written: %v", err)
	}
	var scanned []string
	err = filepath.WalkDir(dir, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		scanned = append(scanned, entry.Name())
		if strings.Contains(string(body), canaryPrompt) || strings.Contains(string(body), canaryKey) {
			t.Errorf("canary found in %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(scanned, ","), "bypass.json") || !strings.Contains(strings.Join(scanned, ","), "observed.json") {
		t.Fatalf("scanned files %v", scanned)
	}
	raw, _ := json.Marshal(proxy.Events())
	if strings.Contains(string(raw), canaryPrompt) || strings.Contains(string(raw), canaryKey) {
		t.Fatalf("canary found in events %s", raw)
	}
}

func TestServe_ClientDisconnectCancelsUpstream(t *testing.T) {
	entered := make(chan struct{}, 1)
	cancelled := make(chan struct{}, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Draining the body first starts this server close detection. A
		// handler blocked on context without reading the body cannot
		// observe the connection closing.
		_, _ = io.Copy(io.Discard, r.Body)
		_ = r.Body.Close()
		select {
		case entered <- struct{}{}:
		default:
		}
		select {
		case <-r.Context().Done():
			select {
			case cancelled <- struct{}{}:
			default:
			}
		case <-time.After(15 * time.Second):
		}
	}))
	defer func() {
		upstream.CloseClientConnections()
		closed := make(chan struct{})
		go func() {
			upstream.Close()
			close(closed)
		}()
		select {
		case <-closed:
		case <-time.After(2 * time.Second):
			t.Errorf("upstream server did not close within 2s after its client connections were closed")
		}
	}()
	proxy := &Proxy{
		APIURL:     upstream.URL,
		ServiceUID: 501,
		Peer:       func(net.Conn) (int, error) { return 501, nil },
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := listenCapture(0)
	if err != nil {
		t.Fatal(err)
	}
	go proxy.Serve(ctx, ln)

	reqCtx, cancelReq := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, "http://"+ln.Addr().String()+"/mediated/v1/messages", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = 2
	done := make(chan error, 1)
	go func() {
		resp, err := http.DefaultClient.Do(req)
		if resp != nil {
			resp.Body.Close()
		}
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("upstream never received the forwarded request")
	}
	cancelReq()
	select {
	case <-cancelled:
	case <-time.After(3 * time.Second):
		t.Fatal("upstream request was not cancelled when the client disconnected")
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("client request succeeded after cancellation")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("client request did not return after cancellation")
	}
}

func TestProxy_ProfileApplyRacingForwardsReadsWholeProfiles(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	closedRaw := []byte(`{"fail_mode":{"llm":"fail_closed","mcp":"fail_closed","other":"fail_closed"},"max_offline_seconds":600,"blocked_destinations":[]}`)
	openRaw := []byte(`{"fail_mode":{"llm":"fail_open","mcp":"fail_open","other":"fail_open"},"max_offline_seconds":600,"blocked_destinations":["*.moonshot.cn"]}`)
	proxy := &Proxy{
		APIURL:     upstream.URL,
		ServiceUID: 501,
		Peer:       func(net.Conn) (int, error) { return 501, nil },
	}
	assertWhole := func() {
		profile := proxy.profile()
		closed := profile.Mode("llm") == FailClosed
		emptyBlocked := len(profile.BlockedDestinations) == 0
		if closed != emptyBlocked {
			t.Errorf("torn profile read: mode %q blocked %v", profile.Mode("llm"), profile.BlockedDestinations)
		}
	}
	assertWhole()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			raw := closedRaw
			if i%2 == 1 {
				raw = openRaw
			}
			if err := proxy.ApplyProfileWait(raw); err != nil {
				t.Errorf("apply profile: %v", err)
				return
			}
		}
	}()
	for reader := 0; reader < 4; reader++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				assertWhole()
				rec := httptest.NewRecorder()
				req := httptest.NewRequest(http.MethodPost, "/mediated/v1/messages", strings.NewReader("{}"))
				req.ContentLength = 2
				proxy.serveForward(rec, req)
				if rec.Code != http.StatusNoContent {
					t.Errorf("forward status %d body %s", rec.Code, rec.Body.String())
					return
				}
			}
		}()
	}
	wg.Wait()
}

func interceptTestProxy(t *testing.T, upstreamURL string, store *ObservedStore) (*Proxy, *x509.CertPool) {
	t.Helper()
	now := time.Now().UTC()
	material, root, key := testIssuing(t, now)
	pool := x509.NewCertPool()
	pool.AddCert(root)
	proxy := &Proxy{
		APIURL:     upstreamURL,
		ServiceUID: 501,
		Peer:       func(net.Conn) (int, error) { return 501, nil },
		Profile: func() Profile {
			profile := DefaultProfile()
			profile.KnownAIDestinations = []string{"api.anthropic.com"}
			return profile
		},
		Resolve: func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("1.1.1.1")}, nil },
		Dial: func(context.Context, string, string) (net.Conn, error) {
			return nil, fmt.Errorf("intercepted host must not be dialed")
		},
		Identity:     func() (string, string, string, error) { return "sha256:curl", "path_hash", "curl", nil },
		Observations: store,
		Intercept: &tlsterm.Terminator{
			Hosts:    func() map[string]struct{} { return map[string]struct{}{"api.anthropic.com": {}} },
			CA:       func() (ca.Material, *x509.Certificate, crypto.Signer, error) { return material, root, key, nil },
			Process:  func() string { return "sha256:curl" },
			Clock:    func() time.Time { return now },
			Fallback: &tlsterm.Fallback{},
			Cache:    &tlsterm.Cache{},
		},
	}
	return proxy, pool
}

func connectHandshake(t *testing.T, addr, host string, pool *x509.CertPool, protos []string) (*tls.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, "CONNECT "+host+":443 HTTP/1.1\r\nHost: "+host+":443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	established, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if established.StatusCode != 200 {
		body, _ := io.ReadAll(established.Body)
		t.Fatalf("connect status %d %s", established.StatusCode, body)
	}
	tlsConn := tls.Client(prefixConn{Reader: reader, Conn: conn}, &tls.Config{
		ServerName: host, RootCAs: pool, NextProtos: protos,
	})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatal(err)
	}
	return tlsConn, bufio.NewReader(tlsConn)
}

// An unmodified curl-style provider request inside the tunnel is rewritten
// to the mediated path, its provider headers survive, and HTTP/1.1
// keep-alive carries a second request on the same connection.
func TestServe_InterceptedUnmodifiedProviderRequestKeepAlive(t *testing.T) {
	const prompt = "secret-prompt"
	var paths, apiKeys, versions []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == promptPolicyPath {
			_, _ = io.WriteString(w, `{"apps":[]}`)
			return
		}
		body, _ := io.ReadAll(r.Body)
		if string(body) != prompt {
			t.Errorf("body %q", body)
		}
		paths = append(paths, r.URL.Path)
		apiKeys = append(apiKeys, r.Header.Get("x-api-key"))
		versions = append(versions, r.Header.Get("anthropic-version"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "model-answer")
	}))
	defer upstream.Close()
	store, err := OpenObservedStore(filepath.Join(t.TempDir(), "observed.json"))
	if err != nil {
		t.Fatal(err)
	}
	proxy, pool := interceptTestProxy(t, upstream.URL, store)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := listenCapture(0)
	if err != nil {
		t.Fatal(err)
	}
	go proxy.Serve(ctx, ln)

	tlsConn, reader := connectHandshake(t, ln.Addr().String(), "api.anthropic.com", pool, []string{"http/1.1"})
	for i := 0; i < 2; i++ {
		request := "POST /v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\nContent-Type: application/json\r\nx-api-key: sk-ant-provider\r\nanthropic-version: 2023-06-01\r\nContent-Length: 13\r\n\r\n" + prompt
		if _, err := io.WriteString(tlsConn, request); err != nil {
			t.Fatal(err)
		}
		got, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(got.Body)
		got.Body.Close()
		if got.StatusCode != 200 || string(body) != "model-answer" {
			t.Fatalf("request %d status %d body %q", i, got.StatusCode, body)
		}
	}
	if len(paths) != 2 || paths[0] != "/mediated/v1/messages" || paths[1] != "/mediated/v1/messages" {
		t.Fatalf("upstream paths %v", paths)
	}
	if apiKeys[0] != "sk-ant-provider" || versions[0] != "2023-06-01" {
		t.Fatalf("provider headers %v %v", apiKeys, versions)
	}
	raw, _ := json.Marshal(proxy.Events())
	if strings.Contains(string(raw), prompt) || strings.Contains(string(raw), "model-answer") {
		t.Fatalf("stored content in events %s", raw)
	}
}

// A client that negotiates HTTP/2 gets a real HTTP/2 handler on the
// terminated connection, not an HTTP/1 parser reading frames as text.
func TestServe_InterceptedHTTP2UnmodifiedProviderRequest(t *testing.T) {
	const prompt = "secret-prompt"
	var sawPath, sawAPIKey, sawBody string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawPath = r.URL.Path
		sawAPIKey = r.Header.Get("x-api-key")
		body, _ := io.ReadAll(r.Body)
		sawBody = string(body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "model-answer")
	}))
	defer upstream.Close()
	store, err := OpenObservedStore(filepath.Join(t.TempDir(), "observed.json"))
	if err != nil {
		t.Fatal(err)
	}
	proxy, pool := interceptTestProxy(t, upstream.URL, store)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := listenCapture(0)
	if err != nil {
		t.Fatal(err)
	}
	go proxy.Serve(ctx, ln)

	tlsConn, _ := connectHandshake(t, ln.Addr().String(), "api.anthropic.com", pool, []string{"h2"})
	if got := tlsConn.ConnectionState().NegotiatedProtocol; got != "h2" {
		t.Fatalf("negotiated protocol %q, want h2", got)
	}
	transport := &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig:   &tls.Config{ServerName: "api.anthropic.com", RootCAs: pool, NextProtos: []string{"h2"}},
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			return tlsConn, nil
		},
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return tlsConn, nil
		},
	}
	defer transport.CloseIdleConnections()
	req, err := http.NewRequest(http.MethodPost, "https://api.anthropic.com/v1/messages", strings.NewReader(prompt))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("x-api-key", "sk-ant-provider")
	req.Header.Set("anthropic-version", "2023-06-01")
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "model-answer" {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
	if sawPath != "/mediated/v1/messages" || sawAPIKey != "sk-ant-provider" || sawBody != prompt {
		t.Fatalf("path %s api-key %q body %q", sawPath, sawAPIKey, sawBody)
	}
}

// A blocked known host is observed with the accepted connection caller. The
// real wiring sets Identify per connection and no Identity fallback, so
// this only passes when the connection context reaches observeBlocked.
func TestServe_BlockedKnownHostObservesTheConnectionCaller(t *testing.T) {
	store, err := OpenObservedStore(filepath.Join(t.TempDir(), "observed.json"))
	if err != nil {
		t.Fatal(err)
	}
	proxy := &Proxy{
		APIURL:     "http://127.0.0.1:9",
		ServiceUID: 501,
		Identify: func(net.Conn) (int, recordedCaller, error) {
			return 501, recordedCaller{Reported: true, Strength: "path_hash", ProcessKind: "path_hash", ProcessIdentity: "sha256:blocked-caller", ClientKind: "blocked-tool"}, nil
		},
		Profile: func() Profile {
			profile := DefaultProfile()
			profile.KnownAIDestinations = []string{"api.moonshot.cn"}
			profile.BlockedDestinations = []string{"*.moonshot.cn"}
			return profile
		},
		Resolve: func(string) ([]net.IP, error) {
			return nil, fmt.Errorf("blocked host must not be resolved")
		},
		Dial: func(context.Context, string, string) (net.Conn, error) {
			return nil, fmt.Errorf("blocked host must not be dialed")
		},
		Observations:    store,
		InstallationKey: "device-1",
		ReportUpload:    func([]discovery.DiscoveryReport) error { return nil },
		Now:             func() time.Time { return time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC) },
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := listenCapture(0)
	if err != nil {
		t.Fatal(err)
	}
	go proxy.Serve(ctx, ln)

	status, body := readConnect(t, ln.Addr().String(), "api.moonshot.cn:443", "")
	if status != 403 || body != `{"error":{"code":"destination_blocked"}}` {
		t.Fatalf("status %d body %s", status, body)
	}
	blocked := waitObservation(t, store, "api.moonshot.cn")
	if blocked.ProcessIdentity != "sha256:blocked-caller" || blocked.Blocked != 1 || blocked.Connections != 1 {
		t.Fatalf("blocked observation %+v", blocked)
	}
	events := proxy.Events()
	found := false
	for _, event := range events {
		if event.Dest == "api.moonshot.cn" && event.Caller.ProcessIdentity == "sha256:blocked-caller" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no blocked event carried the caller: %+v", events)
	}
}
