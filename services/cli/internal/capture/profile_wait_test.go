package capture

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestAcceptProfileUpdate_SameVersionDoesNotReplaceAndARefusalKeepsThePrevious(t *testing.T) {
	var log bytes.Buffer
	proxy := &Proxy{Profile: DefaultProfile, Log: &log}
	var cursor profileCursor
	valid := json.RawMessage(`{"fail_mode":{"llm":"fail_closed","mcp":"fail_closed","other":"fail_closed"},"max_offline_seconds":600,"blocked_destinations":["api.moonshot.cn"]}`)
	if !cursor.accept(proxy, ProfileUpdate{Version: "v1", Raw: valid}) {
		t.Fatal("the first profile was not applied")
	}
	if len(proxy.profile().BlockedDestinations) != 1 {
		t.Fatalf("blocked %+v", proxy.profile().BlockedDestinations)
	}
	cleared := json.RawMessage(`{"fail_mode":{"llm":"fail_closed","mcp":"fail_closed","other":"fail_closed"},"max_offline_seconds":600}`)
	if cursor.accept(proxy, ProfileUpdate{Version: "v1", Raw: cleared}) {
		t.Fatal("the same version was applied again")
	}
	if len(proxy.profile().BlockedDestinations) != 1 {
		t.Fatal("the same version cleared the block")
	}
	if cursor.accept(proxy, ProfileUpdate{Version: "v2", Raw: json.RawMessage(`{`)}) {
		t.Fatal("a malformed profile was applied")
	}
	if len(proxy.profile().BlockedDestinations) != 1 || !strings.Contains(log.String(), "capture profile refused") {
		t.Fatalf("blocked %+v log %q", proxy.profile().BlockedDestinations, log.String())
	}
}

func TestServe_ProfileFromTheWaitBlocksTheHost(t *testing.T) {
	proxy := &Proxy{
		Profile:    DefaultProfile,
		ServiceUID: 501,
		Peer:       func(net.Conn) (int, error) { return 501, nil },
		Resolve: func(host string) ([]net.IP, error) {
			t.Errorf("resolved %s", host)
			return nil, io.EOF
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	updates := make(chan ProfileUpdate, 1)
	go applyProfileUpdates(ctx, proxy, updates, nil)
	updates <- ProfileUpdate{Version: "v1", Raw: json.RawMessage(`{"fail_mode":{"llm":"fail_closed","mcp":"fail_closed","other":"fail_closed"},"max_offline_seconds":600,"blocked_destinations":["api.moonshot.cn"]}`)}
	deadline := time.Now().Add(2 * time.Second)
	for len(proxy.profile().BlockedDestinations) != 1 {
		if time.Now().After(deadline) {
			t.Fatal("the wait profile was not applied")
		}
		time.Sleep(5 * time.Millisecond)
	}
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
	if _, err := io.WriteString(conn, "CONNECT api.moonshot.cn:443 HTTP/1.1\r\nHost: api.moonshot.cn:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 403 || string(body) != `{"error":{"code":"destination_blocked"}}` {
		t.Fatalf("status %d body %s", resp.StatusCode, body)
	}
}
