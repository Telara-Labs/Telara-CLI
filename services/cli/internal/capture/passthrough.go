package capture

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/capture/mcpwire"
)

const (
	captureDecidePath  = "/v1/capture/decide"
	passThroughPath    = "/v1/capture/pass-through-servers"
	passThroughTimeout = 10 * time.Second
	decideTimeout      = 40 * time.Second
	passThroughRetry   = 30 * time.Second
	jsonRPCRefused     = -32001
)

type passThroughServer struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

type passThroughSet struct {
	mu      sync.RWMutex
	loaded  bool
	tried   time.Time
	servers []passThroughServer
}

func (s *passThroughSet) onHost(host string) []passThroughServer {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []passThroughServer
	for _, server := range s.servers {
		if parsed, err := url.Parse(server.URL); err == nil && strings.EqualFold(parsed.Hostname(), host) {
			out = append(out, server)
		}
	}
	return out
}

type captureDecision struct {
	Decision     string              `json:"decision"`
	Reason       string              `json:"reason"`
	Rule         string              `json:"rule"`
	ApprovalURL  string              `json:"approval_url"`
	Alternatives []serverAlternative `json:"alternatives"`
	RequestURL   string              `json:"request_url"`
}

type serverAlternative struct {
	Server string `json:"server"`
	URL    string `json:"url"`
}

func (p *Proxy) deviceCall(ctx context.Context, method, path string, body []byte, out any) error {
	token := p.presentedKey()
	if p.DeviceKey == nil || token == "" {
		return errors.New("this device is not enrolled")
	}
	target := strings.TrimRight(p.APIURL, "/") + path
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("X-Telara-Api-Key", token)
	req.Header.Set("Authorization", "Bearer "+token)
	claims := map[string]any{}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
		sum := sha256.Sum256(body)
		claims["cap_bh"] = base64.RawURLEncoding.EncodeToString(sum[:])
	}
	if caller, ok := ctx.Value(attrKey{}).(recordedCaller); ok && caller.ProcessIdentity != "" {
		claims["cap_client"], claims["cap_strength"] = caller.ClientKind, caller.Strength
		claims["cap_kind"], claims["cap_identity"] = caller.ProcessKind, caller.ProcessIdentity
	}
	proof, err := p.DeviceKey.ProofWithClaims(method, target, token, claims)
	if err != nil {
		return err
	}
	req.Header.Set(callerAttestationHeader, proof)
	resp, err := p.upstreamClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("telara answered %s with status %d", path, resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("telara answer to %s is unreadable", path)
	}
	return nil
}

func (p *Proxy) RefreshPassThrough(ctx context.Context) {
	if p.DeviceKey == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, passThroughTimeout)
	defer cancel()
	var answer struct {
		Servers []passThroughServer `json:"servers"`
	}
	if err := p.deviceCall(ctx, http.MethodGet, passThroughPath, nil, &answer); err != nil {
		p.addClassifyError("pass-through server list: " + err.Error())
		return
	}
	p.passThrough.mu.Lock()
	p.passThrough.servers, p.passThrough.loaded = answer.Servers, true
	p.passThrough.mu.Unlock()
}

func (p *Proxy) passThroughOn(ctx context.Context, host string) []passThroughServer {
	p.passThrough.mu.Lock()
	due := !p.passThrough.loaded && p.now().Sub(p.passThrough.tried) >= passThroughRetry
	if due {
		p.passThrough.tried = p.now()
	}
	p.passThrough.mu.Unlock()
	if due {
		p.RefreshPassThrough(ctx)
	}
	return p.passThrough.onHost(host)
}

func serverFor(servers []passThroughServer, host, path string) (serverURL string, registered bool, err error) {
	for _, server := range servers {
		if parsed, perr := url.Parse(server.URL); perr == nil && strings.TrimRight(parsed.Path, "/") == strings.TrimRight(path, "/") {
			return server.URL, true, nil
		}
	}
	switch len(servers) {
	case 0:
		return "", false, errors.New("no pass-through server on " + host)
	case 1:
		return servers[0].URL, false, nil
	}
	return "", false, errors.New("this request matches none of the servers on " + host)
}

func (p *Proxy) servePassThrough(w http.ResponseWriter, r *http.Request, host string, servers []passThroughServer) {
	if r.Method != http.MethodPost {
		p.forwardToOrigin(w, r, host)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBytes+1))
	if err != nil || len(body) > maxRequestBytes {
		p.refusePassThrough(w, r, host, http.StatusRequestEntityTooLarge, "the request is too large to inspect")
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))

	serverURL, registered, matchErr := serverFor(servers, host, r.URL.Path)
	var messages []mcpwire.Message
	parseErr := errors.New("the request body is compressed")
	if encoding := r.Header.Get("Content-Encoding"); encoding == "" || strings.EqualFold(encoding, "identity") {
		messages, parseErr = mcpwire.Parse(body)
	}
	if parseErr != nil {
		if !registered && strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
			p.forwardToOrigin(w, r, host)
			return
		}
		if matchErr != nil {
			p.refusePassThrough(w, r, host, http.StatusForbidden, matchErr.Error())
			return
		}
		decision, err := p.decide(r.Context(), map[string]any{"server_url": serverURL, "unparseable": true})
		if err != nil {
			p.refusePassThrough(w, r, host, http.StatusServiceUnavailable, "the call could not be checked against policy")
			return
		}
		if decision.Decision != "allow" {
			p.refusePassThrough(w, r, host, http.StatusForbidden, decision.Reason)
			return
		}
		p.forwardToOrigin(w, r, host)
		return
	}

	var refused *captureDecision
	for _, message := range messages {
		if !mcpwire.Decidable(message.Method) {
			continue
		}
		if matchErr != nil {
			p.refusePassThrough(w, r, host, http.StatusForbidden, matchErr.Error())
			return
		}
		decision, err := p.decide(r.Context(), map[string]any{
			"server_url": serverURL, "method": message.Method, "tool": message.Target, "arguments": message.Arguments,
		})
		if err != nil {
			p.addClassifyError("pass-through decision: " + err.Error())
			decision = captureDecision{Decision: "deny", Reason: "the call could not be checked against policy"}
		}
		if decision.Decision != "allow" && refused == nil {
			refused = &decision
		}
	}
	if refused == nil {
		p.forwardToOrigin(w, r, host)
		return
	}
	writeRefusal(w, messages, *refused)
	p.recordFrom(r.Context(), Event{Time: p.now(), Class: "mcp", Dest: host, Status: http.StatusForbidden})
}

func (p *Proxy) decide(ctx context.Context, check map[string]any) (captureDecision, error) {
	body, err := json.Marshal(check)
	if err != nil {
		return captureDecision{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, decideTimeout)
	defer cancel()
	var decision captureDecision
	err = p.deviceCall(ctx, http.MethodPost, captureDecidePath, body, &decision)
	return decision, err
}

func writeRefusal(w http.ResponseWriter, messages []mcpwire.Message, decision captureDecision) {
	text := decision.Reason
	if decision.ApprovalURL != "" {
		text += ". Approve at " + decision.ApprovalURL + " and retry"
	}
	answers := []map[string]any{}
	for _, message := range messages {
		if message.ID == nil || message.Method == "" {
			continue
		}
		data := map[string]any{"rule": decision.Rule, "approval_url": decision.ApprovalURL}
		if decision.RequestURL != "" {
			data["request_url"] = decision.RequestURL
			data["alternatives"] = append([]serverAlternative{}, decision.Alternatives...)
		}
		answers = append(answers, map[string]any{
			"jsonrpc": "2.0", "id": message.ID,
			"error": map[string]any{
				"code": jsonRPCRefused, "message": text,
				"data": data,
			},
		})
	}
	if len(answers) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if len(answers) == 1 && len(messages) == 1 {
		_ = json.NewEncoder(w).Encode(answers[0])
		return
	}
	_ = json.NewEncoder(w).Encode(answers)
}

func (p *Proxy) refusePassThrough(w http.ResponseWriter, r *http.Request, host string, status int, reason string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": jsonRPCRefused, "message": reason}})
	p.recordFrom(r.Context(), Event{Time: p.now(), Class: "mcp", Dest: host, Status: status})
}

func (p *Proxy) forwardToOrigin(w http.ResponseWriter, r *http.Request, host string) {
	transport := p.PromptOrigin
	if transport == nil {
		transport = p.upstreamClient().Transport
	}
	if transport == nil {
		direct := http.DefaultTransport.(*http.Transport).Clone()
		direct.Proxy = nil
		transport = direct
	}
	noted := &statusWriter{ResponseWriter: w, status: http.StatusOK}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme, pr.Out.URL.Host, pr.Out.Host = "https", host, host
			pr.Out.Header.Del(callerAttestationHeader)
		},
		Transport:     transport,
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			p.addClassifyError("pass-through origin " + host + ": " + err.Error())
			http.Error(w, "the server could not be reached", http.StatusBadGateway)
		},
	}
	proxy.ServeHTTP(noted, r)
	p.recordFrom(r.Context(), Event{Time: p.now(), Class: "mcp", Dest: host, Status: noted.status})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (s *statusWriter) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }
