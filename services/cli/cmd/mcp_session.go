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
// MCP session. The token never appears in argv and
// nothing is stored: it comes from the GitHub Actions runner, a file
// (Kubernetes projected token, gcloud output), or stdin (GitLab CI).

var mcpSessionCmd = &cobra.Command{
	Use:   "session",
	Short: "Exchange a workload identity token for an MCP session",
	Long: `Exchange a workload identity token for a short-lived MCP session and print it as JSON.

One token source is required:

  --github-actions     request a token from the GitHub Actions runner
                       (the job needs permissions: id-token: write)
  --gcp-metadata       request an identity token from the Google metadata server
  --azure-identity     request a managed identity token from the Azure metadata
                       service (add --azure-client-id for a user assigned one)
  --token-file PATH    read the token from a file (trimmed). This also covers
                       AWS and Azure web identity and Kubernetes projected tokens
  --token-stdin        read the token from stdin

--audience is required and must start with telara: (the tenant audience a
workload trust shows, for example telara:<tenant_id>). Nothing is stored.`,
	Args: cobra.NoArgs,
	RunE: runMCPSession,
}

func init() {
	mcpSessionCmd.Flags().String("audience", "", "Workload audience to request, must start with telara:")
	mcpSessionCmd.Flags().Bool("github-actions", false, "Request the token from the GitHub Actions runner")
	mcpSessionCmd.Flags().Bool("gcp-metadata", false, "Request the token from the Google metadata server")
	mcpSessionCmd.Flags().Bool("azure-identity", false, "Request a managed identity token from Azure")
	mcpSessionCmd.Flags().String("azure-client-id", "", "Client ID of a user assigned Azure managed identity")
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
	gcpMetadata, _ := cmd.Flags().GetBool("gcp-metadata")
	azureIdentity, _ := cmd.Flags().GetBool("azure-identity")
	azureClientID, _ := cmd.Flags().GetString("azure-client-id")

	if !strings.HasPrefix(audience, "telara:") {
		return errors.New("--audience must start with telara:")
	}
	sources := 0
	for _, chosen := range []bool{githubActions, gcpMetadata, azureIdentity, tokenFile != "", tokenStdin} {
		if chosen {
			sources++
		}
	}
	if sources != 1 {
		return errors.New("exactly one token source is required: --github-actions, --gcp-metadata, --azure-identity, --token-file PATH, or --token-stdin")
	}
	if azureClientID != "" && !azureIdentity {
		return errors.New("--azure-client-id needs --azure-identity")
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
	case gcpMetadata:
		token, err = fetchGCPIdentityToken(ctx, gcpMetadataURL, audience, &http.Client{Timeout: 30 * time.Second})
	case azureIdentity:
		token, err = fetchAzureIdentityToken(ctx, azureMetadataURL, audience, azureClientID, &http.Client{Timeout: 30 * time.Second})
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

var (
	gcpMetadataURL   = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity"
	azureMetadataURL = "http://169.254.169.254/metadata/identity/oauth2/token"
)

func fetchMetadataToken(ctx context.Context, source, requestURL string, query url.Values, header, value string, client *http.Client) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL+"?"+query.Encode(), nil)
	if err != nil {
		return nil, fmt.Errorf("create %s token request: %w", source, err)
	}
	req.Header.Set(header, value)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request %s workload token: %w", source, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20+1))
	if err != nil {
		return nil, fmt.Errorf("read %s token response: %w", source, err)
	}
	if len(body) > 1<<20 {
		return nil, fmt.Errorf("%s token response is too large", source)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s token request refused (%d)", source, resp.StatusCode)
	}
	return body, nil
}

func fetchGCPIdentityToken(ctx context.Context, requestURL, audience string, client *http.Client) (string, error) {
	body, err := fetchMetadataToken(ctx, "Google", requestURL,
		url.Values{"audience": {audience}, "format": {"full"}}, "Metadata-Flavor", "Google", client)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(body)), nil
}

func fetchAzureIdentityToken(ctx context.Context, requestURL, audience, clientID string, client *http.Client) (string, error) {
	query := url.Values{"api-version": {"2018-02-01"}, "resource": {audience}}
	if clientID != "" {
		query.Set("client_id", clientID)
	}
	body, err := fetchMetadataToken(ctx, "Azure", requestURL, query, "Metadata", "true", client)
	if err != nil {
		return "", err
	}
	var decoded struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &decoded); err != nil {
		return "", fmt.Errorf("decode Azure token response: %w", err)
	}
	if decoded.AccessToken == "" {
		return "", errors.New("the Azure token response carried no access token")
	}
	return decoded.AccessToken, nil
}
