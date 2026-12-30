package capture

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func setTestHome(t *testing.T, home string) {
	t.Helper()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
}

func modeIs(info os.FileInfo, want os.FileMode) bool {
	return runtime.GOOS == "windows" || info.Mode().Perm() == want
}

func readTestState(t *testing.T, home string) State {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(home, ".telara", "capture", "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var st State
	if err := json.Unmarshal(body, &st); err != nil {
		t.Fatal(err)
	}
	return st
}

func writeTestState(t *testing.T, home string, st State) {
	t.Helper()
	path := filepath.Join(home, ".telara", "capture", "state.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
}

func stubPeerIdentify(t *testing.T) {
	t.Helper()
	previous := peerIdentify
	peerIdentify = func(net.Conn) (int, recordedCaller, error) {
		return os.Getuid(), recordedCaller{Reported: true, Strength: "path_hash", ProcessKind: "path_hash", ProcessIdentity: "sha256:test-process", ClientKind: "test"}, nil
	}
	t.Cleanup(func() { peerIdentify = previous })
}

// TestRunWithProfilesConfig_RealWiringForwardsUnmodifiedProviderFlow runs
// the exact constructor cmd/capture.go calls, against a local upstream, with
// an unmodified provider request. Only peer identification is replaced,
// because an in-process listener is its own peer and the OS lookup would
// rightly refuse it.
func TestRunWithProfilesConfig_RealWiringForwardsUnmodifiedProviderFlow(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	if _, err := EnsurePort(); err != nil {
		t.Fatal(err)
	}
	stubPeerIdentify(t)

	const prompt = `{"model":"claude-test","max_tokens":4,"messages":[]}`
	var sawPath, sawQuery, sawAPIKey, sawVersion, sawContentType, sawTelara, sawBody string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawPath = r.URL.Path
		sawQuery = r.URL.RawQuery
		sawAPIKey = r.Header.Get("x-api-key")
		sawVersion = r.Header.Get("anthropic-version")
		sawContentType = r.Header.Get("Content-Type")
		sawTelara = r.Header.Get("X-Telara-Api-Key")
		body, _ := io.ReadAll(r.Body)
		sawBody = string(body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"msg_test"}`)
	}))
	defer upstream.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- RunWithProfilesConfig(ctx, nil, LaptopConfig{APIURL: upstream.URL, MCPKey: "stored-mcp-key"})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("run: %v", err)
		}
	}()

	st := readTestState(t, home)
	deadline := time.Now().Add(3 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", st.Port), 100*time.Millisecond)
		if err == nil {
			conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("proxy never listened: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	req, err := http.NewRequest(http.MethodPost,
		fmt.Sprintf("http://127.0.0.1:%d/v1/messages?beta=true", st.Port), strings.NewReader(prompt))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("x-api-key", "sk-ant-provider")
	req.Header.Set("anthropic-version", "2023-06-01")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != `{"id":"msg_test"}` {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
	if sawPath != "/mediated/v1/messages" || sawQuery != "beta=true" || sawBody != prompt {
		t.Fatalf("path %s query %s body %q", sawPath, sawQuery, sawBody)
	}
	if sawAPIKey != "sk-ant-provider" || sawVersion != "2023-06-01" || sawContentType != "application/json" || sawTelara != "stored-mcp-key" {
		t.Fatalf("headers api-key %q version %q content-type %q telara %q", sawAPIKey, sawVersion, sawContentType, sawTelara)
	}
	if after := readTestState(t, home); after.LastSeen.IsZero() || after.PID == 0 {
		t.Fatalf("state after bind %+v", after)
	}
}

// TestRunWithProfilesConfig_FailedBindLeavesLastSeenAlone proves a taken
// port does not write a fresh last_seen for a proxy that never listened.
func TestRunWithProfilesConfig_FailedBindLeavesLastSeenAlone(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	old := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	writeTestState(t, home, State{Port: port, LastSeen: old})

	err = RunWithProfilesConfig(context.Background(), nil, LaptopConfig{APIURL: "http://127.0.0.1:9", MCPKey: "k"})
	if err == nil || !strings.Contains(err.Error(), "is in use") {
		t.Fatalf("%v", err)
	}
	if got := readTestState(t, home); !got.LastSeen.Equal(old) {
		t.Fatalf("last_seen moved on a failed bind: %v want %v", got.LastSeen, old)
	}
}

// TestRunWithProfilesConfig_HeartbeatAndStopWriteLastSeen proves a running
// proxy keeps last_seen fresh and writes the stop time on graceful exit, so
// capture_silent measures absence from the actual stop.
func TestRunWithProfilesConfig_HeartbeatAndStopWriteLastSeen(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	if _, err := EnsurePort(); err != nil {
		t.Fatal(err)
	}
	previous := captureLastSeenHeartbeat
	captureLastSeenHeartbeat = 20 * time.Millisecond
	defer func() { captureLastSeenHeartbeat = previous }()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- RunWithProfilesConfig(ctx, nil, LaptopConfig{APIURL: "http://127.0.0.1:9", MCPKey: "k"})
	}()
	deadline := time.Now().Add(3 * time.Second)
	var started State
	for {
		started = readTestState(t, home)
		if !started.LastSeen.IsZero() {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			<-done
			t.Fatal("proxy never wrote last_seen after bind")
		}
		time.Sleep(10 * time.Millisecond)
	}
	for {
		got := readTestState(t, home)
		if got.LastSeen.After(started.LastSeen) {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			<-done
			t.Fatalf("heartbeat did not refresh last_seen past %v", started.LastSeen)
		}
		time.Sleep(10 * time.Millisecond)
	}
	beforeStop := time.Now().UTC()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := readTestState(t, home); got.LastSeen.Before(beforeStop) {
		t.Fatalf("last_seen %v predates the stop at %v", got.LastSeen, beforeStop)
	}
}

func TestRunWithProfilesConfig_RefusesEmptyAPIURL(t *testing.T) {
	home := t.TempDir()
	setTestHome(t, home)
	if _, err := EnsurePort(); err != nil {
		t.Fatal(err)
	}
	if err := RunWithProfilesConfig(context.Background(), nil, LaptopConfig{}); err == nil || err.Error() != "capture API URL is not configured" {
		t.Fatalf("%v", err)
	}
}
