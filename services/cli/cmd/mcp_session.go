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
	"github.com/spiffe/go-spiffe/v2/svid/jwtsvid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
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
  --spiffe-socket ADDR request a JWT-SVID from the SPIFFE Workload API

With --renew-file PATH the session is written to PATH (mode 0600) and renewed
before it expires until the command is stopped. A token from --token-stdin
cannot be read again and is not renewed.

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
	mcpSessionCmd.Flags().String("spiffe-socket", "", "SPIFFE Workload API address, for example unix:///run/spire/agent.sock")
	mcpSessionCmd.Flags().String("renew-file", "", "Keep the session in this file and renew it before it expires")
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
	spiffeSocket, _ := cmd.Flags().GetString("spiffe-socket")
	renewFile, _ := cmd.Flags().GetString("renew-file")

	if !strings.HasPrefix(audience, "telara:") {
		return errors.New("--audience must start with telara:")
	}
	sources := 0
	for _, chosen := range []bool{githubActions, gcpMetadata, azureIdentity, tokenFile != "", tokenStdin, spiffeSocket != ""} {
		if chosen {
			sources++
		}
	}
	if sources != 1 {
		return errors.New("exactly one token source is required: --github-actions, --gcp-metadata, --azure-identity, --spiffe-socket ADDR, --token-file PATH, or --token-stdin")
	}
	if renewFile != "" && tokenStdin {
		return errors.New("--renew-file cannot renew a --token-stdin token; use a source that can be read again")
	}
	if azureClientID != "" && !azureIdentity {
		return errors.New("--azure-client-id needs --azure-identity")
	}

	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}

	read := func(ctx context.Context) (token string, err error) {
		switch {
		case githubActions:
			requestURL := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL")
			requestToken := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
			if requestURL == "" || requestToken == "" {
				return "", errors.New("--github-actions needs permissions: id-token: write in the workflow")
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
		case spiffeSocket != "":
			token, err = fetchSPIFFEToken(ctx, spiffeSocket, audience)
		}
		if err == nil && token == "" {
			err = errors.New("workload token is empty")
		}
		return token, err
	}
	exchange := func(ctx context.Context) (*api.MCPSession, error) {
		token, err := read(ctx)
		if err != nil {
			return nil, err
		}
		return api.NewClient(prefs.APIURL, token).ExchangeWorkloadToken(ctx)
	}
	if renewFile != "" {
		return renewWorkloadSession(ctx, renewFile, exchange, waitFor)
	}

	session, err := exchange(ctx)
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

func renewDelay(expiresAt int64, now time.Time) (time.Duration, error) {
	left := time.Unix(expiresAt, 0).Sub(now)
	if left < time.Minute {
		return 0, fmt.Errorf("the session expires in under a minute and cannot be renewed in time")
	}
	return left * 4 / 5, nil
}

func waitFor(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func renewWorkloadSession(ctx context.Context, path string, exchange func(context.Context) (*api.MCPSession, error), wait func(context.Context, time.Duration) error) error {
	for {
		session, err := exchange(ctx)
		if err != nil {
			return err
		}
		out, err := json.Marshal(session)
		if err != nil {
			return fmt.Errorf("encode session: %w", err)
		}
		next := path + ".next"
		if err := os.WriteFile(next, out, 0o600); err != nil {
			return fmt.Errorf("write --renew-file: %w", err)
		}
		if err := os.Rename(next, path); err != nil {
			return fmt.Errorf("replace --renew-file: %w", err)
		}
		delay, err := renewDelay(session.ExpiresAt, time.Now())
		if err != nil {
			return err
		}
		if err := wait(ctx, delay); err != nil {
			return nil
		}
	}
}

func fetchSPIFFEToken(ctx context.Context, address, audience string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	svid, err := workloadapi.FetchJWTSVID(ctx, jwtsvid.Params{Audience: audience}, workloadapi.WithAddr(address))
	if err != nil {
		return "", fmt.Errorf("request SPIFFE workload token from %s: %w", address, err)
	}
	return svid.Marshal(), nil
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
