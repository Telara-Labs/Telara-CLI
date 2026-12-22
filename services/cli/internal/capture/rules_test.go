package capture

import (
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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func snapshotJSON(t *testing.T, version uint64, rules ...SnapshotRule) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(RuleSnapshot{Version: version, Rules: rules})
	require.NoError(t, err)
	return raw
}

func rulesProxy(t *testing.T, process string) (*Proxy, string, *atomic.Int32) {
	t.Helper()
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { echo.Close() })
	go func() {
		for {
			conn, err := echo.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(conn, conn)
				conn.Close()
			}()
		}
	}()
	var dialed atomic.Int32
	proxy := &Proxy{
		ServiceUID: 501,
		Peer:       func(net.Conn) (int, error) { return 501, nil },
		Profile:    DefaultProfile,
		Resolve:    func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("1.1.1.1")}, nil },
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			dialed.Add(1)
			var d net.Dialer
			return d.DialContext(ctx, network, echo.Addr().String())
		},
		Identity: func() (string, string, string, error) { return process, "path_hash", "", nil },
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ln, err := listenCapture(0)
	require.NoError(t, err)
	go proxy.Serve(ctx, ln)
	return proxy, ln.Addr().String(), &dialed
}

func blockCurl(id string, priority int) SnapshotRule {
	return SnapshotRule{ID: id, Status: "active", Priority: priority, Action: "block",
		ConnectCEL: `process == "curl" && host == "api.example.com"`}
}

func TestStageOrder(t *testing.T) {
	set, err := compileSnapshot(RuleSnapshot{Version: 1, Rules: []SnapshotRule{
		{ID: "a", Status: "active", Priority: 2, Action: "block", RequestCEL: `host == "x"`},
		{ID: "b", Status: "active", Priority: 1, Action: "tunnel", ConnectCEL: `host == "x"`},
	}})
	require.NoError(t, err)
	p := &Proxy{}
	p.rules.set = set
	input := ruleInput(recordedCaller{ProcessIdentity: "/usr/bin/curl"}, -1, "x", 443, "")
	assert.Equal(t, "b", p.ruleDecision("connect", input).RuleID)
	assert.False(t, p.ruleDecision("hello", input).Matched)
	assert.Equal(t, "a", p.ruleDecision("request", input).RuleID)
}

func TestUnmatchedUntouched(t *testing.T) {
	proxy, addr, dialed := rulesProxy(t, "/usr/bin/curl")
	require.NoError(t, proxy.ApplyRules(snapshotJSON(t, 1, blockCurl("r1", 1))))
	status, reply := readConnect(t, addr, "other.example.com:443", "hello")
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, "hello", reply)
	assert.Equal(t, int32(1), dialed.Load())
	assert.Empty(t, proxy.Events())
}

func TestBlockByProcess(t *testing.T) {
	proxy, addr, dialed := rulesProxy(t, "/usr/bin/curl")
	require.NoError(t, proxy.ApplyRules(snapshotJSON(t, 1, blockCurl("r1", 1))))
	status, body := readConnect(t, addr, "api.example.com:443", "")
	assert.Equal(t, http.StatusForbidden, status)
	assert.Contains(t, body, "network_rule_blocked")
	assert.Zero(t, dialed.Load())
	events := proxy.Events()
	require.Len(t, events, 1)
	assert.Equal(t, "r1", events[0].Rule)

	browser, browserAddr, _ := rulesProxy(t, "/Applications/Browser")
	require.NoError(t, browser.ApplyRules(snapshotJSON(t, 1, blockCurl("r1", 1))))
	status, _ = readConnect(t, browserAddr, "api.example.com:443", "ping")
	assert.Equal(t, http.StatusOK, status)
}

func TestDesktopRuleEnforcement(t *testing.T) {
	proxy, addr, dialed := rulesProxy(t, "/usr/bin/curl")
	draft := blockCurl("draft", 1)
	draft.Status = "draft"
	require.NoError(t, proxy.ApplyRules(snapshotJSON(t, 3, draft)))
	status, _ := readConnect(t, addr, "api.example.com:443", "ping")
	assert.Equal(t, http.StatusOK, status, "a draft changes nothing")

	err := proxy.ApplyRules(snapshotJSON(t, 2, blockCurl("old", 1)))
	assert.ErrorIs(t, err, errRuleSnapshotStale)
	bad := blockCurl("bad", 1)
	bad.ConnectCEL = `process ==`
	assert.Error(t, proxy.ApplyRules(snapshotJSON(t, 4, bad)))
	assert.Equal(t, uint64(3), proxy.AppliedRulesVersion())

	connector := blockCurl("relay", 1)
	connector.Action, connector.Resource = "forward_to_connector", "db.internal"
	require.NoError(t, proxy.ApplyRules(snapshotJSON(t, 5, connector)))
	before := dialed.Load()
	status, body := readConnect(t, addr, "api.example.com:443", "")
	assert.Equal(t, http.StatusForbidden, status)
	assert.Contains(t, body, "no connector serves db.internal")
	assert.Equal(t, before, dialed.Load())
}

func TestDeletedDesktopRuleApplied(t *testing.T) {
	proxy, addr, _ := rulesProxy(t, "/usr/bin/curl")
	file := filepath.Join(t.TempDir(), "rules.json")
	require.NoError(t, proxy.LoadRules(file))
	require.NoError(t, proxy.ApplyRules(snapshotJSON(t, 1, blockCurl("r1", 1))))
	status, _ := readConnect(t, addr, "api.example.com:443", "")
	assert.Equal(t, http.StatusForbidden, status)

	restarted := &Proxy{}
	require.NoError(t, restarted.LoadRules(file))
	assert.Equal(t, uint64(1), restarted.AppliedRulesVersion(), "the rules hold across a restart")

	require.NoError(t, proxy.ApplyRules(snapshotJSON(t, 2)))
	status, _ = readConnect(t, addr, "api.example.com:443", "ping")
	assert.Equal(t, http.StatusOK, status)
}

func TestDesktopRuleUpdateApplied(t *testing.T) {
	proxy, addr, _ := rulesProxy(t, "/usr/bin/curl")
	require.NoError(t, proxy.ApplyRules(snapshotJSON(t, 1)))

	conn, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = io.WriteString(conn, "CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n")
	require.NoError(t, err)
	buf := make([]byte, 128)
	n, err := conn.Read(buf)
	require.NoError(t, err)
	require.True(t, strings.Contains(string(buf[:n]), "200"))
	_, err = io.WriteString(conn, "0123456789abcdef")
	require.NoError(t, err)
	_, err = io.ReadFull(conn, buf[:16])
	require.NoError(t, err)

	require.NoError(t, proxy.ApplyRules(snapshotJSON(t, 2, blockCurl("r1", 1))))
	_, err = conn.Read(buf)
	assert.Error(t, err, "an open tunnel the new rules block is closed")
}
