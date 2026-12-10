package capture

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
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
