package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHandoffRequestArgs(t *testing.T) {
	brief := `{"objective":"read it","route":{"work_kind":"review"}}`
	for name, tc := range map[string]struct {
		options handoffRequestOptions
		brief   string
		fails   bool
	}{
		"routed":       {options: handoffRequestOptions{brief: "-"}, brief: brief},
		"named":        {options: handoffRequestOptions{brief: "-", person: "carol"}, brief: brief},
		"bad id":       {options: handoffRequestOptions{brief: "-", requestID: "nope"}, brief: brief, fails: true},
		"empty":        {options: handoffRequestOptions{brief: "-"}, brief: "  ", fails: true},
		"over limit":   {options: handoffRequestOptions{brief: "-"}, brief: strings.Repeat("a", handoffBriefMaxBytes+1), fails: true},
		"missing file": {options: handoffRequestOptions{brief: "/does/not/exist"}, fails: true},
		"two targets":  {options: handoffRequestOptions{brief: "-", person: "a", team: "b"}, brief: brief, fails: true},
	} {
		arguments, requestID, err := handoffRequestArguments(tc.options, strings.NewReader(tc.brief))
		if (err != nil) != tc.fails {
			t.Fatalf("%s: %v", name, err)
		}
		if tc.fails {
			continue
		}
		if arguments["request_id"] != requestID || arguments["source"] != "cli" {
			t.Fatalf("%s: %v", name, arguments)
		}
		if _, routed := arguments["route"]; routed == (tc.options.person != "") {
			t.Fatalf("%s: route = %v", name, arguments["route"])
		}
	}
}

func TestHandoffRequestRetryPrintsSameResult(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var request struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.Unmarshal(body, &request)
		w.Header().Set("Content-Type", "application/json")
		result := `{}`
		if request.Method == "tools/call" {
			result = `{"structuredContent":{"status":"needs_choice","reason_code":"ambiguous_rule","root_task_id":"root","decision_id":"decision"}}`
		}
		if request.ID != nil {
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(request.ID) + `,"result":` + result + `}`))
		}
	}))
	defer server.Close()
	var outputs []string
	for range 2 {
		var out bytes.Buffer
		caller := &mcpCaller{endpoint: server.URL, key: "key", http: server.Client()}
		code, err := sendHandoffRequest(context.Background(), caller, map[string]any{"request_id": "id"}, false, &out)
		if err != nil || code != handoffExitRefused {
			t.Fatalf("code=%d err=%v", code, err)
		}
		outputs = append(outputs, out.String())
	}
	if outputs[0] != outputs[1] || !strings.Contains(outputs[0], "Decision decision") {
		t.Fatalf("outputs differ: %q %q", outputs[0], outputs[1])
	}
}
