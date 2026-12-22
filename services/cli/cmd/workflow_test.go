package cmd

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/api"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/workflowfile"
)

func TestVerifyWorkflowImport(t *testing.T) {
	for _, tc := range []struct {
		name       string
		definition string
		versions   string
		total      int
		wantError  string
	}{
		{"matching active version", `{"id":"a1","tenantId":"t1","name":"triage"}`, `[{"id":"v1","agentDefinitionId":"a1","Number":1,"isActive":true,"agentSettings":{"model":"m"}}]`, 1, ""},
		{"missing active version", `{"id":"a1","tenantId":"t1","name":"triage"}`, `[]`, 0, "0 active versions"},
		{"different saved spec", `{"id":"a1","tenantId":"t1","name":"triage"}`, `[{"id":"v1","agentDefinitionId":"a1","Number":1,"isActive":true,"agentSettings":{"model":"other"}}]`, 1, "differs from the imported file"},
		{"wrong stored identity", `{"id":"other","tenantId":"t1","name":"triage"}`, `[]`, 0, "different workflow identity"},
		{"inconsistent version total", `{"id":"a1","tenantId":"t1","name":"triage"}`, `[{"id":"v1","isActive":true}]`, 0, "returned 1 of 0 versions"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/agent-definitions/a1":
					fmt.Fprintf(w, `{"agentDefinition":%s}`, tc.definition)
				case "/v1/agent-definitions/a1/versions":
					fmt.Fprintf(w, `{"versions":%s,"total":%d}`, tc.versions, tc.total)
				default:
					t.Errorf("unexpected path %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			client := api.NewClient(server.URL, "token")
			definition := map[string]any{"id": "a1", "tenantId": "t1", "name": "triage"}
			expected := &workflowfile.Workflow{APIVersion: "telara.dev/v1", Kind: "Workflow", Metadata: map[string]any{"name": "triage"}, Spec: map[string]any{"agentSettings": map[string]any{"model": "m"}}}
			err := verifyWorkflowImport(context.Background(), client, definition, expected)
			if tc.wantError == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.wantError)
			}
		})
	}
}

func TestCreateWorkflowRequiresServerIdentity(t *testing.T) {
	for _, tc := range []struct {
		name      string
		response  string
		wantError bool
	}{
		{"created", `{"agentDefinition":{"id":"a1","name":"triage"}}`, false},
		{"missing identity", `{"agentDefinition":{"name":"triage"}}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				require.Equal(t, http.MethodPost, r.Method)
				require.Equal(t, "/v1/agent-definitions", r.URL.Path)
				fmt.Fprint(w, tc.response)
			}))
			defer server.Close()
			result, err := api.NewClient(server.URL, "token").CreateAgentDefinitionRecord(context.Background(), map[string]any{"name": "triage"})
			if tc.wantError {
				require.ErrorContains(t, err, "check the server before retrying")
				require.Nil(t, result)
			} else {
				require.NoError(t, err)
				require.Equal(t, "a1", result["id"])
			}
		})
	}
}
