package capture

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/dpop"
)

// callerAttestationHeader carries the device proof for one forwarded call.
// A client-supplied value is never forwarded. A proxy-produced value is
// signed by the device key over the credential and body presented here.
const callerAttestationHeader = "X-Telara-Caller-Attestation"

// forwardedPaths are the only paths the capture proxy sends to Telara.
// Anything else is refused and is not sent upstream.
func routeClass(path string) (string, bool) {
	switch path {
	case "/mediated/v1/messages", "/mediated/v1/chat/completions", "/v1/messages", "/v1/chat/completions":
		return "llm", true
	case "/mcp", "/mcp/sse", "/mcp/message":
		return "mcp", true
	default:
		return "", false
	}
}

// upstreamPathOf is the path sent to Telara. An unmodified provider request
// arrives as /v1/messages or /v1/chat/completions, either pointed straight
// at this proxy by a base URL setting or decrypted from a CONNECT tunnel.
// The mediated core serves those calls only under /mediated, so the proxy
// rewrites the provider path. An already mediated path is unchanged.
func upstreamPathOf(path string) string {
	switch path {
	case "/v1/messages":
		return "/mediated/v1/messages"
	case "/v1/chat/completions":
		return "/mediated/v1/chat/completions"
	default:
		return path
	}
}

// hopByHop headers are never copied in either direction. They describe one
// transport hop, so carrying them to the next hop would corrupt framing.
var hopByHopHeaders = map[string]bool{
	"Connection":            true,
	"Proxy-Connection":      true,
	"Keep-Alive":            true,
	"Proxy-Authenticate":    true,
	"Proxy-Authorization":   true,
	"Te":                    true,
	"Trailer":               true,
	"Transfer-Encoding":     true,
	"Upgrade":               true,
	callerAttestationHeader: true,
}

// copyForwardHeaders copies every non-hop-by-hop header verbatim. The
// mediated core forwards provider headers the same way, so a header this
// proxy does not know still reaches Telara unchanged.
func copyForwardHeaders(dst, src http.Header) {
	for name, values := range src {
		if hopByHopHeaders[http.CanonicalHeaderKey(name)] {
			continue
		}
		for _, value := range values {
			dst.Add(name, value)
		}
	}
}

// forwardOnce sends one request to the Telara base URL. The client's
// provider headers, including Authorization, are copied and never replaced.
// End-to-end headers such as the provider x-api-key, anthropic-version and
// Content-Type travel unchanged. X-Telara-Api-Key is added only for an LLM
// call that did not already send one. The body is copied upstream and is
// not stored on the event. dst receives the upstream status and body when
// it is set. The body is still not stored on the event.
func forwardOnce(now time.Time, base string, req *http.Request, mcpKey string, dst http.ResponseWriter) (Event, error) {
	return forwardWith(now, base, req, mcpKey, dst, nil, http.DefaultClient)
}

func forwardWith(now time.Time, base string, req *http.Request, mcpKey string, dst http.ResponseWriter, deviceKey *dpop.Key, client *http.Client) (Event, error) {
	class, ok := routeClass(req.URL.Path)
	if !ok {
		return Event{}, fmt.Errorf("capture path %s is not forwarded", req.URL.Path)
	}
	if strings.TrimSpace(base) == "" {
		return Event{}, fmt.Errorf("capture API URL is not configured")
	}
	if err := refuseOversize(req.ContentLength); err != nil {
		return Event{}, err
	}
	// The inbound body is read in full under the same cap before the
	// upstream request is built. Reading to EOF starts the server close
	// detection that cancels the request context when the client
	// disconnects, so the derived upstream context ends the upstream
	// request while its answer is still pending. The response streams.
	var bodyBytes []byte
	if req.Body != nil {
		var readErr error
		bodyBytes, readErr = io.ReadAll(io.LimitReader(req.Body, maxRequestBytes+1))
		if readErr != nil {
			return Event{}, readErr
		}
		if err := refuseOversize(int64(len(bodyBytes))); err != nil {
			return Event{}, err
		}
	}
	target := strings.TrimRight(base, "/") + upstreamPathOf(req.URL.Path)
	if req.URL.RawQuery != "" {
		target += "?" + req.URL.RawQuery
	}
	upstream, err := http.NewRequestWithContext(req.Context(), req.Method, target, bytes.NewReader(bodyBytes))
	if err != nil {
		return Event{}, err
	}
	upstream.ContentLength = int64(len(bodyBytes))
	copyForwardHeaders(upstream.Header, req.Header)
	if ct := req.Header.Get("Content-Type"); ct != "" {
		upstream.Header.Set("Content-Type", ct)
	}
	if class == "llm" && req.Header.Get("X-Telara-Api-Key") == "" && mcpKey != "" {
		upstream.Header.Set("X-Telara-Api-Key", mcpKey)
	}
	attestUpstream(upstream, req, class, bodyBytes, deviceKey)
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(upstream)
	if err != nil {
		return Event{}, err
	}
	defer resp.Body.Close()
	var n int64
	if dst == nil {
		n, err = io.Copy(io.Discard, resp.Body)
	} else {
		copyForwardHeaders(dst.Header(), resp.Header)
		dst.WriteHeader(resp.StatusCode)
		n, err = io.Copy(dst, resp.Body)
	}
	if err != nil {
		return Event{}, err
	}
	return Event{
		Time:   now,
		Class:  class,
		Dest:   upstreamPathOf(req.URL.Path),
		Status: resp.StatusCode,
		Bytes:  int64(len(bodyBytes)) + n,
	}, nil
}

// presentedTelaraToken returns the credential the upstream request carries
// in its Telara slot. An X-Telara-Api-Key header wins. Otherwise an MCP
// bearer is the credential, and an LLM bearer counts only with the Telara
// key prefix the gateway extracts.
func presentedTelaraToken(upstream *http.Request, class string) string {
	if value := upstream.Header.Get("X-Telara-Api-Key"); value != "" {
		return value
	}
	auth := upstream.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return ""
	}
	token := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	if class == "mcp" {
		return token
	}
	if strings.HasPrefix(token, "telara_mcp_") {
		return token
	}
	return ""
}

// attestUpstream signs the caller identity carried by the request context
// with the device key. Without a device key, a reported caller, or a
// presented credential, the upstream request carries no attestation.
func attestUpstream(upstream *http.Request, req *http.Request, class string, bodyBytes []byte, deviceKey *dpop.Key) {
	if deviceKey == nil {
		return
	}
	caller, ok := req.Context().Value(attrKey{}).(recordedCaller)
	if !ok || !caller.Reported || caller.ProcessIdentity == "" {
		return
	}
	token := presentedTelaraToken(upstream, class)
	if token == "" {
		return
	}
	extra := map[string]any{
		"cap_client":   caller.ClientKind,
		"cap_strength": caller.Strength,
		"cap_kind":     caller.ProcessKind,
		"cap_identity": caller.ProcessIdentity,
	}
	if class == "llm" {
		sum := sha256.Sum256(bodyBytes)
		extra["cap_bh"] = base64.RawURLEncoding.EncodeToString(sum[:])
	}
	truncated := caller.ChainTruncated
	if len(caller.ParentChain) > 16 {
		truncated = true
	}
	limit := len(caller.ParentChain)
	if limit > 16 {
		limit = 16
	}
	if limit > 0 {
		chain := make([]any, 0, limit)
		for _, parent := range caller.ParentChain[:limit] {
			chain = append(chain, map[string]any{"k": "path", "i": parent})
		}
		extra["cap_chain"] = chain
	}
	if truncated {
		extra["cap_trunc"] = true
	}
	proof, err := deviceKey.ProofWithClaims(req.Method, upstream.URL.String(), token, extra)
	if err != nil {
		return
	}
	upstream.Header.Set(callerAttestationHeader, proof)
}
