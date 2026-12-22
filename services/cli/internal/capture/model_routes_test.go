package capture

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func routedProxy() *Proxy {
	p := &Proxy{}
	p.modelRoutes.readAt = time.Now()
	p.modelRoutes.routes = []modelRoute{
		{Dialect: "openai_responses", Hosts: []string{"login.test"}, Paths: []string{"/backend/responses"}, MatchHeader: "Account-Id", WebSocket: true},
		{Dialect: "google_generate_content", Hosts: []string{"gen.test"}, Paths: []string{"/v1beta/models/*:generateContent"}},
	}
	return p
}

func TestRouteClassFromProfile(t *testing.T) {
	p := routedProxy()
	request := httptest.NewRequest(http.MethodPost, "https://login.test/backend/responses", strings.NewReader("{}"))
	request.Header.Set("Account-Id", "a")
	request.Header.Set(originHostHeader, "forged.test")
	out, toTelara := p.interceptTarget("login.test", request)
	if !toTelara || out.URL.Path != "/mediated/v1/responses" || out.Header.Get(originHostHeader) != "login.test" ||
		out.Header.Get(originPathHeader) != "/backend/responses" {
		t.Fatalf("%v %s %v", toTelara, out.URL.Path, out.Header)
	}
	if class, path, ok := requestRoute(out); !ok || class != "llm" || path != "/mediated/v1/responses" {
		t.Fatalf("%s %s %v", class, path, ok)
	}
	request = httptest.NewRequest(http.MethodPost, "https://gen.test/v1beta/models/m1:generateContent", strings.NewReader("{}"))
	out, toTelara = p.interceptTarget("gen.test", request)
	if !toTelara || out.URL.Path != "/mediated/v1beta/models/m1:generateContent" {
		t.Fatalf("%v %s", toTelara, out.URL.Path)
	}
	for _, path := range []string{"/v1/responses", "/v1/messages/count_tokens"} {
		if class, upstream, ok := requestRoute(httptest.NewRequest(http.MethodPost, "http://capture.local"+path, nil)); !ok || class != "llm" || upstream != "/mediated"+path {
			t.Fatalf("%s: %s %s %v", path, class, upstream, ok)
		}
	}
}

func TestInterceptForwardsUnknownPathToOrigin(t *testing.T) {
	p := routedProxy()
	var reached string
	p.PromptOrigin = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		reached = r.URL.String()
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("origin"))}, nil
	})
	request := httptest.NewRequest(http.MethodGet, "https://login.test/backend/settings", nil)
	out, toTelara := p.interceptTarget("login.test", request)
	if toTelara {
		t.Fatalf("sent to Telara as %s", out.URL.Path)
	}
	response := httptest.NewRecorder()
	p.passToOrigin(response, out, "login.test")
	if response.Code != http.StatusOK || reached != "https://login.test/backend/settings" {
		t.Fatalf("%d %s", response.Code, reached)
	}
}

func TestTunnelAllowsPrivateAndOtherPorts(t *testing.T) {
	resolve := func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("10.1.2.3")}, nil }
	if address, err := tunnelTarget("db.internal", 5432, resolve); err != nil || address != "10.1.2.3:5432" {
		t.Fatalf("%s %v", address, err)
	}
	if _, err := DialTarget("db.internal", 5432, nil, resolve); err == nil {
		t.Fatal("an intercepted or reported target must stay on port 443")
	}
	for _, host := range []string{"127.0.0.1", "169.254.169.254", "0.0.0.0"} {
		if _, err := tunnelTarget(host, 80, nil); err == nil {
			t.Fatalf("accepted %s", host)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
