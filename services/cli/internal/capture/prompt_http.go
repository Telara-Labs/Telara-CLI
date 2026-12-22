package capture

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	promptPolicyPath     = "/v1/policy/evaluate-prompt"
	maxPromptBytes       = 8 << 20
	promptDeclarationTTL = 10 * time.Minute
	promptDecisionWait   = 10 * time.Second
)

type promptApp struct {
	ID    string   `json:"id"`
	Hosts []string `json:"hosts"`
	Paths []string `json:"paths"`
}

type promptDeclarations struct {
	mu     sync.Mutex
	apps   []promptApp
	readAt time.Time
}

type promptDecision struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
	Body     []byte `json:"body"`
	Block    *struct {
		Status      int    `json:"status"`
		ContentType string `json:"content_type"`
		Body        string `json:"body"`
	} `json:"block"`
}

func (p *Proxy) promptAPI(ctx context.Context, method string, body io.Reader, into any) error {
	if strings.TrimSpace(p.APIURL) == "" {
		return errors.New("capture API URL is not configured")
	}
	ctx, cancel := context.WithTimeout(ctx, promptDecisionWait)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(p.APIURL, "/")+promptPolicyPath, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+p.presentedKey())
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := p.upstreamClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("prompt policy answered %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 2*maxPromptBytes)).Decode(into)
}

func (p *Proxy) promptAppsFor(ctx context.Context, host string) []promptApp {
	d := &p.prompts
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.readAt.IsZero() || p.now().Sub(d.readAt) > promptDeclarationTTL {
		var list struct {
			Apps []promptApp `json:"apps"`
		}
		if err := p.promptAPI(ctx, http.MethodGet, nil, &list); err != nil {
			p.addClassifyError("prompt declarations: " + err.Error())
		} else {
			d.apps, d.readAt = list.Apps, p.now()
		}
	}
	var out []promptApp
	for _, app := range d.apps {
		for _, declared := range app.Hosts {
			if strings.EqualFold(declared, host) {
				out = append(out, app)
				break
			}
		}
	}
	return out
}

func declaresPrompt(apps []promptApp, method, path string) bool {
	if method != http.MethodPost {
		return false
	}
	got := strings.Split(strings.TrimSuffix(path, "/"), "/")
	for _, app := range apps {
		for _, declared := range app.Paths {
			want := strings.Split(declared, "/")
			if len(want) != len(got) {
				continue
			}
			matched := true
			for i := range want {
				if want[i] == "*" && got[i] != "" {
					continue
				}
				if want[i] != got[i] {
					matched = false
					break
				}
			}
			if matched {
				return true
			}
		}
	}
	return false
}

var directOrigin = sync.OnceValue(func() http.RoundTripper {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return transport
})

func (p *Proxy) passToOrigin(w http.ResponseWriter, r *http.Request, host string) {
	transport := p.PromptOrigin
	if transport == nil {
		transport = p.upstreamClient().Transport
	}
	if transport == nil {
		transport = directOrigin()
	}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme, pr.Out.URL.Host, pr.Out.Host = "https", host, host
		},
		Transport:     transport,
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			p.addClassifyError("prompt origin " + host + ": " + err.Error())
			http.Error(w, "the application could not be reached", http.StatusBadGateway)
		},
	}
	proxy.ServeHTTP(w, r)
}

func readPrompt(r *http.Request) (raw, plain []byte, unread string, err error) {
	raw, err = io.ReadAll(io.LimitReader(r.Body, maxPromptBytes+1))
	if err != nil {
		return nil, nil, "", err
	}
	if len(raw) > maxPromptBytes {
		return raw, nil, "oversize", nil
	}
	switch strings.ToLower(r.Header.Get("Content-Encoding")) {
	case "", "identity":
		return raw, raw, "", nil
	case "gzip":
		reader, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return raw, nil, "encoding", nil
		}
		plain, err = io.ReadAll(io.LimitReader(reader, maxPromptBytes+1))
		if err != nil {
			return raw, nil, "encoding", nil
		}
		if len(plain) > maxPromptBytes {
			return raw, nil, "oversize", nil
		}
		return raw, plain, "", nil
	default:
		return raw, nil, "encoding", nil
	}
}

type joinedBody struct {
	io.Reader
	io.Closer
}

func (p *Proxy) servePromptHost(w http.ResponseWriter, r *http.Request, host string, apps []promptApp) {
	if !declaresPrompt(apps, r.Method, r.URL.Path) {
		p.recordFrom(r.Context(), Event{Time: p.now(), Class: "other", Dest: host, Bytes: max(r.ContentLength, 0)})
		p.passToOrigin(w, r, host)
		return
	}
	original := r.Body
	raw, plain, unread, err := readPrompt(r)
	if err != nil {
		http.Error(w, "the request body could not be read", http.StatusBadRequest)
		return
	}
	send := func(body io.ReadCloser, length int64) {
		r.Body, r.ContentLength = body, length
		p.recordFrom(r.Context(), Event{Time: p.now(), Class: "llm", Dest: host, Bytes: int64(len(raw))})
		p.passToOrigin(w, r, host)
	}
	unchanged := func() {
		send(joinedBody{io.MultiReader(bytes.NewReader(raw), original), original}, r.ContentLength)
	}
	payload, err := json.Marshal(map[string]any{
		"host": host, "path": r.URL.Path, "body": plain, "unread": unread, "dry_run": p.profile().PromptDryRun,
	})
	var verdict promptDecision
	if err == nil {
		err = p.promptAPI(r.Context(), http.MethodPost, bytes.NewReader(payload), &verdict)
	}
	if err == nil {
		switch verdict.Decision {
		case "allow":
			unchanged()
			return
		case "redact":
			if len(verdict.Body) > 0 {
				r.Header.Del("Content-Encoding")
				r.Header.Set("Content-Length", strconv.Itoa(len(verdict.Body)))
				send(io.NopCloser(bytes.NewReader(verdict.Body)), int64(len(verdict.Body)))
				return
			}
		case "deny":
			if verdict.Block != nil {
				w.Header().Set("Content-Type", verdict.Block.ContentType)
				w.WriteHeader(verdict.Block.Status)
				_, _ = io.WriteString(w, verdict.Block.Body)
				p.recordFrom(r.Context(), Event{Time: p.now(), Class: "llm", Dest: host, Status: verdict.Block.Status})
				return
			}
		}
		err = fmt.Errorf("prompt policy returned an incomplete %q decision", verdict.Decision)
	}
	p.addClassifyError(err.Error())
	if p.profile().Mode("llm") == FailOpen {
		unchanged()
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = io.WriteString(w, `{"error":{"code":"telara_unreachable"}}`)
	p.recordFrom(r.Context(), Event{Time: p.now(), Class: "llm", Dest: host, Status: http.StatusServiceUnavailable})
}
