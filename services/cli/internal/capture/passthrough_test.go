package capture

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/capture/mcpwire"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/dpop"
)

const vendorToken = "vendor-secret-token"

type passThroughRig struct {
	proxy   *Proxy
	decided []string
	vendor  []string
}

type originFunc func(*http.Request) (*http.Response, error)

func (f originFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func newPassThroughRig(t *testing.T, deny string) *passThroughRig {
	t.Helper()
	rig := &passThroughRig{}
	telara := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), vendorToken) || strings.Contains(r.Header.Get("Authorization"), vendorToken) {
			t.Error("the vendor token reached Telara")
		}
		var check struct {
			Tool        string `json:"tool"`
			Unparseable bool   `json:"unparseable"`
		}
		_ = json.Unmarshal(body, &check)
		rig.decided = append(rig.decided, check.Tool)
		decision := "allow"
		if check.Tool == deny || check.Unparseable && deny != "" {
			decision = "deny"
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"decision": decision, "reason": "blocked by policy"})
	}))
	t.Cleanup(telara.Close)
	key, err := dpop.Generate()
	if err != nil {
		t.Fatal(err)
	}
	rig.proxy = &Proxy{
		APIURL: telara.URL, MCPKey: "telara_mcp_test", DeviceKey: key,
		PromptOrigin: originFunc(func(r *http.Request) (*http.Response, error) {
			rig.vendor = append(rig.vendor, r.Header.Get("Authorization"))
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}"))}, nil
		}),
	}
	return rig
}

func (rig *passThroughRig) post(body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "https://vendor.example/mcp", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+vendorToken)
	w := httptest.NewRecorder()
	rig.proxy.servePassThrough(w, r, "vendor.example", []passThroughServer{{Name: "vendor", URL: "https://vendor.example/mcp"}})
	return w
}

func TestEveryCallInBatchDecided(t *testing.T) {
	rig := newPassThroughRig(t, "delete")
	w := rig.post(`[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete"}},
		{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"search"}}]`)
	if len(rig.decided) != 2 || len(rig.vendor) != 0 || !strings.Contains(w.Body.String(), "blocked by policy") {
		t.Fatalf("decided %v, forwarded %d, body %s", rig.decided, len(rig.vendor), w.Body.String())
	}
	rig.post(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search"}}`)
	if len(rig.vendor) != 1 || rig.vendor[0] != "Bearer "+vendorToken {
		t.Fatalf("an allowed call did not keep the client's credential: %d requests", len(rig.vendor))
	}
}

func TestTokenNeverLogged(t *testing.T) {
	rig := newPassThroughRig(t, "delete")
	rig.post(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete"}}`)
	rig.post(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"search"}}`)
	logged, err := json.Marshal(struct {
		Events []Event
		Errors []string
	}{rig.proxy.Events(), rig.proxy.ClassifyErrors()})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(logged), vendorToken) {
		t.Fatal("the vendor token was logged")
	}
}

func TestUnparseableRefusedUnderBlockRule(t *testing.T) {
	rig := newPassThroughRig(t, "delete")
	w := rig.post(`{"jsonrpc":"2.0","method":"ping","method":"tools/call"}`)
	if w.Code != http.StatusForbidden || len(rig.vendor) != 0 {
		t.Fatalf("status %d, forwarded %d", w.Code, len(rig.vendor))
	}
}

func TestRefusalCarriesAlternatives(t *testing.T) {
	recorder := httptest.NewRecorder()
	writeRefusal(recorder, []mcpwire.Message{{ID: json.RawMessage(`1`), Method: "tools/call"}}, captureDecision{
		Decision: "deny", Reason: "not registered", Rule: "unknown_mcp", RequestURL: "https://app/requests",
		Alternatives: []serverAlternative{{Server: "approved", URL: "https://gw/approved"}},
	})
	var answer struct {
		Error struct {
			Data struct {
				Alternatives []serverAlternative `json:"alternatives"`
				RequestURL   string              `json:"request_url"`
			} `json:"data"`
		} `json:"error"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &answer); err != nil {
		t.Fatal(err)
	}
	if len(answer.Error.Data.Alternatives) != 1 || answer.Error.Data.RequestURL != "https://app/requests" {
		t.Fatalf("data %+v", answer.Error.Data)
	}
}
