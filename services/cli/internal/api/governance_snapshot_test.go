package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBlocklistRequiresCompleteGovernanceSnapshot(t *testing.T) {
	valid := `{"blocklist":"","set":false,"managed_devices_only":false,"device_escrow_enabled":false,"credential_strips":""}`
	var got Blocklist
	if err := json.Unmarshal([]byte(valid), &got); err != nil {
		t.Fatalf("explicit empty snapshot rejected: %v", err)
	}
	fields := []string{`"blocklist":""`, `"set":false`, `"managed_devices_only":false`, `"device_escrow_enabled":false`, `"credential_strips":""`}
	for _, field := range fields {
		t.Run("missing "+field, func(t *testing.T) {
			var m map[string]json.RawMessage
			if err := json.Unmarshal([]byte(valid), &m); err != nil {
				t.Fatal(err)
			}
			var pair map[string]json.RawMessage
			if err := json.Unmarshal([]byte("{"+field+"}"), &pair); err != nil {
				t.Fatal(err)
			}
			for k := range pair {
				delete(m, k)
			}
			data, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(data, &got); err == nil {
				t.Fatal("accepted missing field")
			}
		})
	}
	cases := []string{
		`{}`,
		strings.Replace(valid, `"set":false`, `"set":null`, 1),
		strings.Replace(valid, `"blocklist":""`, `"blocklist":false`, 1),
		strings.Replace(valid, `"set":false`, `"set":false,"set":true`, 1),
		`null`,
	}
	for _, body := range cases {
		if err := json.Unmarshal([]byte(body), &got); err == nil {
			t.Errorf("accepted invalid snapshot %s", body)
		}
	}
	extra := strings.TrimSuffix(valid, "}") + `,"future_field":{"value":1}}`
	if err := json.Unmarshal([]byte(extra), &got); err != nil {
		t.Fatalf("extra field rejected: %v", err)
	}
}

func TestMCPServerBlocklistReadsEntireResponse(t *testing.T) {
	valid := `{"blocklist":"","set":false,"managed_devices_only":false,"device_escrow_enabled":false,"credential_strips":""}`
	for _, tc := range []struct {
		name, body string
		wantErr    bool
	}{
		{"whitespace", valid + " \n", false},
		{"second value", valid + ` {}`, true},
		{"garbage", valid + ` x`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(tc.body)) }))
			defer srv.Close()
			_, err := NewClient(srv.URL, "").MCPServerBlocklist(context.Background())
			if (err != nil) != tc.wantErr {
				t.Fatalf("error = %v, want error %v", err, tc.wantErr)
			}
		})
	}
}
