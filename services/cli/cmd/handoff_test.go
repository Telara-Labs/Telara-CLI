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

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/api"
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

func TestHandoffOrchestrateSendsOneDraftAndPrintsThePlan(t *testing.T) {
	var sent []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != handoffCommandsPath || r.Header.Get("Authorization") != "Bearer token" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		sent, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte(`{"plan":{"root_work_id":"root","revision":"1","status":"HANDOFF_PLAN_STATUS_AWAITING_CONFIRMATION","parts":[{"part_id":"p","objective":"Review the change","receiver_person_id":"carol","status":"HANDOFF_PART_STATUS_READY"}],"unavailable":["calendar"]}}`))
	}))
	defer server.Close()
	id := "11111111-1111-4111-8111-111111111111"
	body, err := handoffOrchestrateCommand(handoffRequestOptions{brief: "-", requestID: id, person: "carol"}, strings.NewReader(`{"text":"Ship it"}`))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	code, err := sendHandoffOrchestrate(context.Background(), api.NewClient(server.URL, "token"), body, false, &out)
	if err != nil || code != 0 {
		t.Fatalf("%d %v", code, err)
	}
	for _, want := range []string{`"command_key":"` + id + `"`, `"orchestrate":{"request_id":"` + id + `","text":"Ship it","named_person_ids":["carol"]}`} {
		if !strings.Contains(string(sent), want) {
			t.Fatalf("sent %s", sent)
		}
	}
	for _, want := range []string{"Work root", "Status awaiting confirmation", "1. Review the change (person carol, ready)", "Not read calendar", "Open the work in Telara"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("printed %s", out.String())
		}
	}
}

func TestHandoffOrchestrateTargetsAreReadUnlessWriteIsGiven(t *testing.T) {
	brief := `{"text":"x","targets":[{"catalog_id":"jira","resource_kind":"issue","resource_id":"1"},{"catalog_id":"jira","resource_kind":"issue","resource_id":"2","access":"write"}]}`
	body, err := handoffOrchestrateCommand(handoffRequestOptions{brief: "-"}, strings.NewReader(brief))
	if err != nil {
		t.Fatal(err)
	}
	if got := body.Orchestrate.Targets; len(got) != 2 || got[0].Access != "HANDOFF_TARGET_ACCESS_READ" || got[1].Access != "HANDOFF_TARGET_ACCESS_WRITE" {
		t.Fatalf("%+v", got)
	}
}

func TestHandoffOrchestrateRefusesWhatItCannotSend(t *testing.T) {
	for name, tc := range map[string]struct {
		options handoffRequestOptions
		brief   string
	}{
		"team":          {handoffRequestOptions{brief: "-", team: "t"}, `{"text":"x"}`},
		"no text":       {handoffRequestOptions{brief: "-"}, `{}`},
		"unknown field": {handoffRequestOptions{brief: "-"}, `{"text":"x","objective":"y"}`},
		"bad access":    {handoffRequestOptions{brief: "-"}, `{"text":"x","targets":[{"catalog_id":"jira","resource_kind":"issue","resource_id":"1","access":"admin"}]}`},
		"bad target":    {handoffRequestOptions{brief: "-"}, `{"text":"x","targets":[{"catalog_id":"jira"}]}`},
		"two objects":   {handoffRequestOptions{brief: "-"}, `{"text":"x"}{"text":"y"}`},
	} {
		if _, err := handoffOrchestrateCommand(tc.options, strings.NewReader(tc.brief)); err == nil {
			t.Fatal(name)
		}
	}
}
