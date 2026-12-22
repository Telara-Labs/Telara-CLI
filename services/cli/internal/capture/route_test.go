package capture

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/dpop"
)

func TestForward_UnknownPathIsNotSent(t *testing.T) {
	var hits int
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	req := httptest.NewRequest(http.MethodPost, "http://capture.local/v1/completions", strings.NewReader("secret prompt"))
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

func TestForward_ProviderPathRewritesAndPreservesHeaders(t *testing.T) {
	const secret = "secret prompt that must not be stored"
	var sawPath, sawQuery, sawAPIKey, sawVersion, sawContentType, sawBeta, sawTelara string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawPath = r.URL.Path
		sawQuery = r.URL.RawQuery
		sawAPIKey = r.Header.Get("x-api-key")
		sawVersion = r.Header.Get("anthropic-version")
		sawContentType = r.Header.Get("Content-Type")
		sawBeta = r.Header.Get("anthropic-beta")
		sawTelara = r.Header.Get("X-Telara-Api-Key")
		body, _ := io.ReadAll(r.Body)
		if string(body) != secret {
			t.Errorf("body %q", body)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("anthropic-ratelimit-requests-reset", "later")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "answer")
	}))
	defer upstream.Close()

	req := httptest.NewRequest(http.MethodPost, "http://capture.local/v1/messages?beta=true", strings.NewReader(secret))
	req.Header.Set("x-api-key", "sk-ant-provider")
	req.Header.Set("anthropic-version", "2023-06-01")
	req.Header.Set("anthropic-beta", "message-batches-2024")
	req.Header.Set("Content-Type", "application/json")
	req.ContentLength = int64(len(secret))
	dst := httptest.NewRecorder()
	event, err := forwardOnce(time.Unix(10, 0), upstream.URL, req, "mcp-key", dst)
	if err != nil {
		t.Fatal(err)
	}
	if sawPath != "/mediated/v1/messages" || sawQuery != "beta=true" {
		t.Fatalf("path %s query %s", sawPath, sawQuery)
	}
	if sawAPIKey != "sk-ant-provider" || sawVersion != "2023-06-01" || sawContentType != "application/json" || sawBeta != "message-batches-2024" {
		t.Fatalf("provider headers api-key %q version %q content-type %q beta %q", sawAPIKey, sawVersion, sawContentType, sawBeta)
	}
	if sawTelara != "mcp-key" {
		t.Fatalf("telara key %q", sawTelara)
	}
	if dst.Code != http.StatusOK || dst.Body.String() != "answer" || dst.Header().Get("anthropic-ratelimit-requests-reset") != "later" {
		t.Fatalf("dst status %d body %q ratelimit %q", dst.Code, dst.Body.String(), dst.Header().Get("anthropic-ratelimit-requests-reset"))
	}
	if event.Class != "llm" || event.Dest != "/mediated/v1/messages" || strings.Contains(event.Dest, secret) {
		t.Fatalf("%+v", event)
	}

	var sawOpenAIPath, sawAuth, sawOpenAITelara string
	openAI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawOpenAIPath = r.URL.Path
		sawAuth = r.Header.Get("Authorization")
		sawOpenAITelara = r.Header.Get("X-Telara-Api-Key")
		w.WriteHeader(http.StatusOK)
	}))
	defer openAI.Close()
	req = httptest.NewRequest(http.MethodPost, "http://capture.local/v1/chat/completions", strings.NewReader(`{"model":"gpt-test"}`))
	req.Header.Set("Authorization", "Bearer sk-openai-provider")
	req.Header.Set("Content-Type", "application/json")
	req.ContentLength = int64(len(`{"model":"gpt-test"}`))
	if _, err := forwardOnce(time.Unix(10, 0), openAI.URL, req, "mcp-key", nil); err != nil {
		t.Fatal(err)
	}
	if sawOpenAIPath != "/mediated/v1/chat/completions" || sawAuth != "Bearer sk-openai-provider" || sawOpenAITelara != "mcp-key" {
		t.Fatalf("path %s auth %q telara %q", sawOpenAIPath, sawAuth, sawOpenAITelara)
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

func decodeProofClaims(t *testing.T, proof string) map[string]any {
	t.Helper()
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		t.Fatalf("proof has %d parts", len(parts))
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

func TestForward_AttestsWithDeviceKey(t *testing.T) {
	const body = `{"model":"claude-test"}`
	var sawAttestation string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAttestation = r.Header.Get(callerAttestationHeader)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	key, err := dpop.Generate()
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "http://capture.local/v1/messages", strings.NewReader(body))
	req.Header.Set("x-api-key", "sk-ant-provider")
	req.Header.Set("Content-Type", "application/json")
	caller := recordedCaller{
		Reported:        true,
		ClientKind:      "claude_code",
		Strength:        "path_hash",
		ProcessKind:     "path_hash",
		ProcessIdentity: "sha256:abc",
		ParentChain:     []string{"/bin/zsh"},
	}
	req = req.WithContext(context.WithValue(req.Context(), attrKey{}, caller))
	if _, err := forwardWith(time.Unix(10, 0), upstream.URL, req, "telara_mcp_stored", nil, key, http.DefaultClient); err != nil {
		t.Fatal(err)
	}
	if sawAttestation == "" {
		t.Fatal("no attestation header reached the upstream")
	}
	claims := decodeProofClaims(t, sawAttestation)
	if claims["cap_client"] != "claude_code" || claims["cap_identity"] != "sha256:abc" || claims["cap_strength"] != "path_hash" {
		t.Fatalf("caller claims %v", claims)
	}
	bodySum := sha256.Sum256([]byte(body))
	if claims["cap_bh"] != base64.RawURLEncoding.EncodeToString(bodySum[:]) {
		t.Fatalf("cap_bh %v", claims["cap_bh"])
	}
	keySum := sha256.Sum256([]byte("telara_mcp_stored"))
	if claims["ath"] != base64.RawURLEncoding.EncodeToString(keySum[:]) {
		t.Fatalf("ath %v", claims["ath"])
	}
	if claims["htu"] != upstream.URL+"/mediated/v1/messages" {
		t.Fatalf("htu %v", claims["htu"])
	}
	chain, ok := claims["cap_chain"].([]any)
	if !ok || len(chain) != 1 {
		t.Fatalf("cap_chain %v", claims["cap_chain"])
	}
}

func TestForward_ClientAttestationIsNeverForwardedUnattested(t *testing.T) {
	var sawAttestation string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAttestation = r.Header.Get(callerAttestationHeader)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	req := httptest.NewRequest(http.MethodPost, "http://capture.local/v1/messages", strings.NewReader("{}"))
	req.Header.Set(callerAttestationHeader, "forged-by-client")
	req.ContentLength = 2
	if _, err := forwardOnce(time.Unix(10, 0), upstream.URL, req, "telara_mcp_stored", nil); err != nil {
		t.Fatal(err)
	}
	if sawAttestation != "" {
		t.Fatalf("client attestation forwarded unattested: %q", sawAttestation)
	}
}

func attestedClaims(t *testing.T, caller recordedCaller) map[string]any {
	t.Helper()
	key, err := dpop.Generate()
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "http://capture.local/mcp", nil)
	req = req.WithContext(context.WithValue(req.Context(), attrKey{}, caller))
	upstream := httptest.NewRequest(http.MethodPost, "http://gateway.local/mcp", nil)
	upstream.Header.Set("X-Telara-Api-Key", "telara_mcp_key")
	attestUpstream(upstream, req, "mcp", nil, key)
	proof := upstream.Header.Get(callerAttestationHeader)
	if proof == "" {
		t.Fatal("no attestation was produced")
	}
	return decodeProofClaims(t, proof)
}

func TestForwardA2AUsesBearerBoundDeviceProof(t *testing.T) {
	var path, query, proof, auth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, query = r.URL.Path, r.URL.RawQuery
		proof, auth = r.Header.Get(callerAttestationHeader), r.Header.Get("Authorization")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	key, err := dpop.Generate()
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "http://capture.local/a2a?request=1", strings.NewReader(`{"jsonrpc":"2.0"}`))
	req.Header.Set("Authorization", "Bearer a2a-token")
	req.Header.Set("X-Telara-Api-Key", "other-key")
	req.Header.Set(callerAttestationHeader, "forged")
	req = req.WithContext(context.WithValue(req.Context(), attrKey{}, recordedCaller{Reported: true, ClientKind: "cursor", ProcessKind: "path", ProcessIdentity: "/bin/cursor"}))
	event, err := forwardWith(time.Unix(10, 0), upstream.URL, req, "", nil, key, http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	if path != "/a2a" || query != "request=1" || auth != "Bearer a2a-token" || event.Class != "mcp" {
		t.Fatalf("path=%q query=%q auth=%q event=%+v", path, query, auth, event)
	}
	if proof == "" || proof == "forged" {
		t.Fatalf("invalid proof %q", proof)
	}
	claims := decodeProofClaims(t, proof)
	sum := sha256.Sum256([]byte("a2a-token"))
	if claims["ath"] != base64.RawURLEncoding.EncodeToString(sum[:]) || claims["htu"] != upstream.URL+"/a2a" || claims["cap_client"] != "cursor" {
		t.Fatalf("claims=%v", claims)
	}
}

func TestForwardA2AWithoutDeviceKeyStripsClientProof(t *testing.T) {
	var proof string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proof = r.Header.Get(callerAttestationHeader)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	req := httptest.NewRequest(http.MethodPost, "http://capture.local/a2a", nil)
	req.Header.Set("Authorization", "Bearer token")
	req.Header.Set(callerAttestationHeader, "forged")
	if _, err := forwardOnce(time.Now(), upstream.URL, req, "", nil); err != nil {
		t.Fatal(err)
	}
	if proof != "" {
		t.Fatalf("forwarded client proof %q", proof)
	}
}
