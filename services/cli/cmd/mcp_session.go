package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/api"
)

// telara mcp session exchanges a workload identity token for a short-lived
// MCP session (TENG-4313, plan Step 11). The token never appears in argv and
// nothing is stored: it comes from the GitHub Actions runner, a file
// (Kubernetes projected token, gcloud output), or stdin (GitLab CI).

var mcpSessionCmd = &cobra.Command{
	Use:   "session",
	Short: "Exchange a workload identity token for an MCP session",
	Long: `Exchange a workload identity token for a short-lived MCP session and print it as JSON.

One token source is required:

  --github-actions     request a token from the GitHub Actions runner
                       (the job needs permissions: id-token: write)
  --token-file PATH    read the token from a file (trimmed)
  --token-stdin        read the token from stdin

--audience is required and must start with telara: (the tenant audience a
workload trust shows, for example telara:<tenant_id>). Nothing is stored.`,
	Args: cobra.NoArgs,
	RunE: runMCPSession,
}

func init() {
	mcpSessionCmd.Flags().String("audience", "", "Workload audience to request, must start with telara:")
	mcpSessionCmd.Flags().Bool("github-actions", false, "Request the token from the GitHub Actions runner")
	mcpSessionCmd.Flags().String("token-file", "", "Read the workload token from this file")
	mcpSessionCmd.Flags().Bool("token-stdin", false, "Read the workload token from stdin")
}

func runMCPSession(cmd *cobra.Command, _ []string) error {
	// Stdout carries the session JSON; usage noise would corrupt it.
	cmd.SilenceUsage = true

	audience, _ := cmd.Flags().GetString("audience")
	githubActions, _ := cmd.Flags().GetBool("github-actions")
	tokenFile, _ := cmd.Flags().GetString("token-file")
	tokenStdin, _ := cmd.Flags().GetBool("token-stdin")

	if !strings.HasPrefix(audience, "telara:") {
		return errors.New("--audience must start with telara:")
	}
	sources := 0
	for _, chosen := range []bool{githubActions, tokenFile != "", tokenStdin} {
		if chosen {
			sources++
		}
	}
	if sources != 1 {
		return errors.New("exactly one token source is required: --github-actions, --token-file PATH, or --token-stdin")
	}

	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}

	var token string
	var err error
	switch {
	case githubActions:
		requestURL := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL")
		requestToken := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
		if requestURL == "" || requestToken == "" {
			return errors.New("--github-actions needs permissions: id-token: write in the workflow")
		}
		token, err = fetchGitHubActionsToken(ctx, requestURL, requestToken, audience, &http.Client{Timeout: 30 * time.Second})
	case tokenFile != "":
		token, err = readWorkloadTokenFile(tokenFile)
	case tokenStdin:
		token, err = readWorkloadTokenStdin(cmd.InOrStdin())
	}
	if err != nil {
		return err
	}
	if token == "" {
		return errors.New("workload token is empty")
	}

	session, err := api.NewClient(prefs.APIURL, token).ExchangeWorkloadToken(ctx)
	if err != nil {
		return err
	}
	out, err := json.Marshal(session)
	if err != nil {
		return fmt.Errorf("encode session: %w", err)
	}
	fmt.Fprintln(cmd.OutOrStdout(), string(out))
	return nil
}

func readWorkloadTokenFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read --token-file: %w", err)
	}
	return strings.TrimSpace(string(data)), nil
}

func readWorkloadTokenStdin(r io.Reader) (string, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return "", fmt.Errorf("read --token-stdin: %w", err)
	}
	return strings.TrimSpace(string(data)), nil
}

// fetchGitHubActionsToken asks the runner's OIDC endpoint for a token with
// the given audience. The request token is the runner's own credential; the
// reply's value is the workload JWT. Neither is ever printed.
func fetchGitHubActionsToken(ctx context.Context, requestURL, requestToken, audience string, client *http.Client) (string, error) {
	u, err := url.Parse(requestURL)
	if err != nil {
		return "", fmt.Errorf("parse token request URL: %w", err)
	}
	q := u.Query()
	q.Set("audience", audience)
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", fmt.Errorf("create token request: %w", err)
	}
	req.Header.Set("Authorization", "bearer "+requestToken)
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("request workload token: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", fmt.Errorf("read token response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("token request refused (%d)", resp.StatusCode)
	}
	var decoded struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal(body, &decoded); err != nil {
		return "", fmt.Errorf("decode token response: %w", err)
	}
	if decoded.Value == "" {
		return "", errors.New("token response carried no value")
	}
	return decoded.Value, nil
}
