package capture

import (
	"context"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	modelRoutesPath  = "/mediated/v1/routes"
	originHostHeader = "X-Telara-Origin-Host"
	originPathHeader = "X-Telara-Origin-Path"
	modelRoutesTTL   = 10 * time.Minute
)

type modelRoute struct {
	Dialect      string   `json:"dialect"`
	Method       string   `json:"method"`
	Hosts        []string `json:"hosts"`
	Paths        []string `json:"paths"`
	GatewayPaths []string `json:"gateway_paths"`
	MatchHeader  string   `json:"match_header"`
	WebSocket    bool     `json:"websocket"`
}

type modelRouteSet struct {
	mu     sync.Mutex
	readAt time.Time
	tried  time.Time
	routes []modelRoute
}

var dialectGatewayPaths = map[string]string{
	"anthropic_messages":     "/v1/messages",
	"anthropic_count_tokens": "/v1/messages/count_tokens",
	"openai_chat":            "/v1/chat/completions",
	"openai_responses":       "/v1/responses",
}

func (p *Proxy) modelRouteList(ctx context.Context) (routes []modelRoute, known bool) {
	p.modelRoutes.mu.Lock()
	defer p.modelRoutes.mu.Unlock()
	stale := p.modelRoutes.readAt.IsZero() || p.now().Sub(p.modelRoutes.readAt) > modelRoutesTTL
	if p.DeviceKey != nil && stale && p.now().Sub(p.modelRoutes.tried) >= passThroughRetry {
		p.modelRoutes.tried = p.now()
		ctx, cancel := context.WithTimeout(ctx, passThroughTimeout)
		defer cancel()
		var answer struct {
			Routes []modelRoute `json:"routes"`
		}
		if err := p.deviceCall(ctx, http.MethodGet, modelRoutesPath, nil, &answer); err != nil {
			p.addClassifyError("model routes: " + err.Error())
		} else {
			p.modelRoutes.routes, p.modelRoutes.readAt = answer.Routes, p.now()
		}
	}
	return p.modelRoutes.routes, !p.modelRoutes.readAt.IsZero()
}

func (p *Proxy) modelRouteHost(ctx context.Context, host string) bool {
	routes, _ := p.modelRouteList(ctx)
	for _, route := range routes {
		for _, declared := range route.Hosts {
			if strings.EqualFold(declared, host) {
				return true
			}
		}
	}
	return false
}

func matchRoutePath(patterns []string, path string) bool {
	got := strings.Split(strings.TrimSuffix(path, "/"), "/")
next:
	for _, pattern := range patterns {
		want := strings.Split(pattern, "/")
		if len(want) != len(got) {
			continue
		}
		for i, segment := range want {
			if suffix, wild := strings.CutPrefix(segment, "*"); wild {
				if len(got[i]) <= len(suffix) || !strings.HasSuffix(got[i], suffix) {
					continue next
				}
			} else if segment != got[i] {
				continue next
			}
		}
		return true
	}
	return false
}

func matchModelRoute(routes []modelRoute, host string, r *http.Request) (modelRoute, bool) {
	var found modelRoute
	ok := false
	for _, route := range routes {
		method := route.Method
		if method == "" {
			method = http.MethodPost
		}
		if method != r.Method && !(route.WebSocket && isWebSocketRequest(r)) {
			continue
		}
		if route.MatchHeader != "" && r.Header.Get(route.MatchHeader) == "" {
			continue
		}
		listed := false
		for _, declared := range route.Hosts {
			listed = listed || strings.EqualFold(declared, host)
		}
		if !listed || !matchRoutePath(route.Paths, r.URL.Path) {
			continue
		}
		if !ok || (found.MatchHeader == "" && route.MatchHeader != "") {
			found, ok = route, true
		}
	}
	return found, ok
}

func gatewayRequest(r *http.Request, host string, route modelRoute) *http.Request {
	out := r.Clone(r.Context())
	path, ok := dialectGatewayPaths[route.Dialect]
	if !ok {
		path = r.URL.Path
	}
	out.Header.Set(originHostHeader, host)
	out.Header.Set(originPathHeader, r.URL.Path)
	out.URL.Path, out.URL.RawPath = "/mediated"+path, ""
	return out
}

func (p *Proxy) interceptTarget(host string, r *http.Request) (out *http.Request, toTelara bool) {
	r.Header.Del(originHostHeader)
	r.Header.Del(originPathHeader)
	if _, bedrock := bedrockMediatedPath(r.Host, r.URL.EscapedPath()); bedrock {
		return r, true
	}
	routes, known := p.modelRouteList(r.Context())
	if route, ok := matchModelRoute(routes, host, r); ok {
		return gatewayRequest(r, host, route), true
	}
	class, ok := routeClass(r.URL.Path)
	return r, !known && ok && class == "llm"
}

func isWebSocketRequest(r *http.Request) bool {
	return r.Method == http.MethodGet && strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
}

func (p *Proxy) forwardSocket(w http.ResponseWriter, r *http.Request) {
	_, path, ok := requestRoute(r)
	if !ok {
		http.Error(w, "this path is not forwarded", http.StatusNotFound)
		return
	}
	base, err := url.Parse(strings.TrimRight(p.APIURL, "/"))
	if err != nil || base.Host == "" {
		http.Error(w, "capture API URL is not configured", http.StatusBadGateway)
		return
	}
	noted := &statusWriter{ResponseWriter: w, status: http.StatusSwitchingProtocols}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme, pr.Out.URL.Host, pr.Out.Host = base.Scheme, base.Host, base.Host
			pr.Out.URL.Path, pr.Out.URL.RawPath = base.Path+path, ""
			pr.Out.Header.Del(callerAttestationHeader)
			if pr.Out.Header.Get("X-Telara-Api-Key") == "" {
				pr.Out.Header.Set("X-Telara-Api-Key", p.presentedKey())
			}
			attestUpstream(pr.Out, pr.In, "llm", nil, p.DeviceKey)
		},
		Transport:     p.upstreamClient().Transport,
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			p.addClassifyError("model socket: " + err.Error())
			http.Error(w, "Telara could not be reached", http.StatusBadGateway)
		},
	}
	proxy.ServeHTTP(noted, r)
	p.recordFrom(r.Context(), Event{Time: p.now(), Class: "llm", Dest: path, Status: noted.status})
}
