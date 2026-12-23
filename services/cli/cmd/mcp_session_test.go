package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/api"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/config"
)

func sessionTestCmd(stdin string) (*cobra.Command, *bytes.Buffer) {
	cmd := &cobra.Command{Use: "session"}
	cmd.Flags().String("audience", "", "")
	cmd.Flags().Bool("github-actions", false, "")
	cmd.Flags().String("token-file", "", "")
	cmd.Flags().Bool("token-stdin", false, "")
	cmd.Flags().Bool("gcp-metadata", false, "")
	cmd.Flags().Bool("azure-identity", false, "")
	cmd.Flags().String("azure-client-id", "", "")
	cmd.Flags().String("spiffe-socket", "", "")
	cmd.Flags().String("renew-file", "", "")
	cmd.SetIn(strings.NewReader(stdin))
	out := &bytes.Buffer{}
	cmd.SetOut(out)
	cmd.SetErr(out)
	return cmd, out
}

func setSessionFlags(t *testing.T, cmd *cobra.Command, pairs ...string) {
	t.Helper()
	for i := 0; i+1 < len(pairs); i += 2 {
		requireNoErr(t, cmd.Flags().Set(pairs[i], pairs[i+1]))
	}
}

func requireNoErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("set flag: %v", err)
	}
}

func TestMCPSession_RequiresOneSource(t *testing.T) {
	cmd, _ := sessionTestCmd("")
	setSessionFlags(t, cmd, "audience", "telara:0123456789abcdef0123456789abcdef")
	if err := runMCPSession(cmd, nil); err == nil || !strings.Contains(err.Error(), "exactly one token source") {
		t.Fatalf("no source: err = %v", err)
	}

	cmd, _ = sessionTestCmd("tok")
	setSessionFlags(t, cmd,
		"audience", "telara:0123456789abcdef0123456789abcdef",
		"token-file", "some/path", "token-stdin", "true")
	if err := runMCPSession(cmd, nil); err == nil || !strings.Contains(err.Error(), "exactly one token source") {
		t.Fatalf("two sources: err = %v", err)
	}
}

func TestMCPSession_AudiencePrefix(t *testing.T) {
	cmd, _ := sessionTestCmd("")
	setSessionFlags(t, cmd, "audience", "someone-else", "token-file", "some/path")
	if err := runMCPSession(cmd, nil); err == nil || !strings.Contains(err.Error(), "--audience must start with telara:") {
		t.Fatalf("err = %v", err)
	}
}

func TestMCPSession_GitHubActionsRequest(t *testing.T) {
	var gotAuth, gotAudience string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotAudience = r.URL.Query().Get("audience")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"value":"gh-workload-token"}`))
	}))
	defer srv.Close()

	token, err := fetchGitHubActionsToken(context.Background(), srv.URL+"?api-version=2.0", "request-token", "telara:abc", srv.Client())
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if token != "gh-workload-token" {
		t.Fatalf("token = %q", token)
	}
	if gotAuth != "bearer request-token" {
		t.Fatalf("authorization = %q", gotAuth)
	}
	if gotAudience != "telara:abc" {
		t.Fatalf("audience query = %q", gotAudience)
	}
}

func TestMCPSession_GitHubActionsNeedsRunnerVars(t *testing.T) {
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "")
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "")
	cmd, _ := sessionTestCmd("")
	setSessionFlags(t, cmd, "audience", "telara:abc", "github-actions", "true")
	if err := runMCPSession(cmd, nil); err == nil || !strings.Contains(err.Error(), "id-token: write") {
		t.Fatalf("err = %v", err)
	}
}

func TestMCPSession_TokenFileTrimmed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("  padded-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	token, err := readWorkloadTokenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if token != "padded-token" {
		t.Fatalf("token = %q", token)
	}
}

func TestMCPSession_ExchangeEndToEnd(t *testing.T) {
	var gotAuth, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"session_token":"sess-1","expires_at":1796745600}`))
	}))
	defer srv.Close()

	previousPrefs := prefs
	prefs = &config.Prefs{APIURL: srv.URL}
	defer func() { prefs = previousPrefs }()

	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("workload-jwt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd, out := sessionTestCmd("")
	cmd.SetContext(context.Background())
	setSessionFlags(t, cmd, "audience", "telara:abc", "token-file", path)
	if err := runMCPSession(cmd, nil); err != nil {
		t.Fatalf("run: %v", err)
	}
	if gotPath != "/v1/mcp/session" {
		t.Fatalf("path = %q", gotPath)
	}
	if gotAuth != "Bearer workload-jwt" {
		t.Fatalf("authorization = %q", gotAuth)
	}
	var decoded struct {
		SessionToken string `json:"session_token"`
		ExpiresAt    int64  `json:"expires_at"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &decoded); err != nil {
		t.Fatalf("output %q: %v", out.String(), err)
	}
	if decoded.SessionToken != "sess-1" || decoded.ExpiresAt != 1796745600 {
		t.Fatalf("decoded = %+v", decoded)
	}
}

func TestMCPSession_MetadataIdentitySources(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/google" && r.Header.Get("Metadata-Flavor") == "Google" && r.URL.Query().Get("audience") == "telara:t1":
			fmt.Fprint(w, "google-jwt\n")
		case r.URL.Path == "/azure" && r.Header.Get("Metadata") == "true" && r.URL.Query().Get("resource") == "telara:t1" && r.URL.Query().Get("client_id") == "c1":
			fmt.Fprint(w, `{"access_token":"azure-jwt"}`)
		default:
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer server.Close()
	ctx := context.Background()

	token, err := fetchGCPIdentityToken(ctx, server.URL+"/google", "telara:t1", server.Client())
	require.NoError(t, err)
	assert.Equal(t, "google-jwt", token)

	token, err = fetchAzureIdentityToken(ctx, server.URL+"/azure", "telara:t1", "c1", server.Client())
	require.NoError(t, err)
	assert.Equal(t, "azure-jwt", token)

	_, err = fetchAzureIdentityToken(ctx, server.URL+"/azure", "telara:t1", "", server.Client())
	require.ErrorContains(t, err, "403")
}

func TestMCPSession_RenewalIsScheduledFromExpiry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.json")
	calls := 0
	var delays []time.Duration
	err := renewWorkloadSession(context.Background(), path, func(context.Context) (*api.MCPSession, error) {
		calls++
		return &api.MCPSession{SessionToken: "t", ExpiresAt: time.Now().Add(10 * time.Minute).Unix()}, nil
	}, func(_ context.Context, delay time.Duration) error {
		delays = append(delays, delay)
		if len(delays) == 2 {
			return context.Canceled
		}
		return nil
	})
	if err != nil || calls != 2 || delays[0] < 7*time.Minute || delays[0] > 8*time.Minute {
		t.Fatalf("err %v calls %d delays %v", err, calls, delays)
	}
	if _, err := renewDelay(time.Now().Add(time.Second).Unix(), time.Now()); err == nil {
		t.Fatal("a session about to expire was scheduled")
	}
}
