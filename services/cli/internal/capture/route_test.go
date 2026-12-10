package capture

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestForward_UnknownPathIsNotSent(t *testing.T) {
	var hits int
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	req := httptest.NewRequest(http.MethodPost, "http://capture.local/v1/chat/completions", strings.NewReader("secret prompt"))
	if _, err := forwardOnce(time.Unix(0, 0), upstream.URL, req, "mcp-key", nil); err == nil || !strings.Contains(err.Error(), "is not forwarded") {
		t.Fatalf("%v", err)
	}
	if hits != 0 {
		t.Fatalf("upstream hits %d", hits)
	}
}

func TestForward_AddsAPIKeyOnlyWhenTheClientDidNotSendOne(t *testing.T) {
	const secret = "secret prompt that must not be stored"
	var sawAuth, sawKey string
	var sawBody string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = r.Header.Get("Authorization")
		sawKey = r.Header.Get("X-Telara-Api-Key")
		body, _ := io.ReadAll(r.Body)
		sawBody = string(body)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	req := httptest.NewRequest(http.MethodPost, "http://capture.local/mediated/v1/messages", strings.NewReader(secret))
	req.Header.Set("Authorization", "Bearer sk-provider")
	req.ContentLength = int64(len(secret))
	event, err := forwardOnce(time.Unix(10, 0), upstream.URL, req, "mcp-key", nil)
	if err != nil {
		t.Fatal(err)
	}
	if sawAuth != "Bearer sk-provider" || sawKey != "mcp-key" || sawBody != secret {
		t.Fatalf("auth %q key %q body %q", sawAuth, sawKey, sawBody)
	}
	if event.Class != "llm" || strings.Contains(event.Dest, secret) || event.Bytes < int64(len(secret)) {
		t.Fatalf("%+v", event)
	}

	req = httptest.NewRequest(http.MethodPost, "http://capture.local/mediated/v1/chat/completions", nil)
	req.Header.Set("X-Telara-Api-Key", "client-key")
	event, err = forwardOnce(time.Unix(10, 0), upstream.URL, req, "mcp-key", nil)
	if err != nil {
		t.Fatal(err)
	}
	if sawKey != "client-key" || event.Class != "llm" {
		t.Fatalf("key %q event %+v", sawKey, event)
	}
}

func TestForward_MCPLeavesTheClientKeyUntouched(t *testing.T) {
	var sawKey, sawAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawKey = r.Header.Get("X-Telara-Api-Key")
		sawAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	req := httptest.NewRequest(http.MethodPost, "http://capture.local/mcp", nil)
	req.Header.Set("Authorization", "Bearer client-mcp")
	event, err := forwardOnce(time.Unix(0, 0), upstream.URL, req, "proxy-mcp-key", nil)
	if err != nil {
		t.Fatal(err)
	}
	if sawAuth != "Bearer client-mcp" || sawKey != "" || event.Class != "mcp" {
		t.Fatalf("auth %q key %q event %+v", sawAuth, sawKey, event)
	}
}
