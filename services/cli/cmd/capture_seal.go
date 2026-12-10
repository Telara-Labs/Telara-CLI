package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/agent"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/api"
)

const sealHandleAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

type sealGrantRequest struct {
	Credential string
	Hosts      []string
	Models     []string
	TTL        string
	TTLSeconds int
	Client     string
}

// requestSealGrant asks the gateway for a handle. An empty API URL is not a grant.
var requestSealGrant = func(req sealGrantRequest) (string, error) {
	if strings.TrimSpace(sealAPIURL) == "" {
		return "", fmt.Errorf("capture seal grant is not configured")
	}
	if prefs == nil {
		return "", fmt.Errorf("not logged in — run: telara login")
	}
	client, err := receiverClient(true)
	if err != nil {
		return "", err
	}
	client.BaseURL = strings.TrimRight(sealAPIURL, "/")
	var out struct {
		Handle string `json:"handle"`
	}
	body := map[string]any{
		"credential": req.Credential, "hosts": req.Hosts, "models": req.Models, "ttl_seconds": req.TTLSeconds,
	}
	if err := client.PostProved(context.Background(), "/v1/cli/sealed-grants", body, &out); err != nil {
		var apiErr *api.APIError
		if errors.As(err, &apiErr) && apiErr.Message != "" {
			return "", fmt.Errorf("%s", apiErr.Message)
		}
		return "", err
	}
	if !sealHandleShape(out.Handle) {
		return "", fmt.Errorf("handle has the wrong shape")
	}
	return out.Handle, nil
}

// sealAPIURL is the gateway base. Empty means the command cannot ask for a grant.
var sealAPIURL string

var (
	sealCredential string
	sealHosts      []string
	sealModels     []string
	sealTTL        string
	sealClient     string
)

func init() {
	captureSealCmd.Flags().StringVar(&sealCredential, "credential", "", "organization model registration to seal")
	captureSealCmd.Flags().StringArrayVar(&sealHosts, "host", nil, "host the grant may call")
	captureSealCmd.Flags().StringArrayVar(&sealModels, "model", nil, "model the grant may call")
	captureSealCmd.Flags().StringVar(&sealTTL, "ttl", "", "requested grant lifetime")
	captureSealCmd.Flags().StringVar(&sealClient, "client", "claude-code", "client whose provider setting receives the handle")
	captureCmd.AddCommand(captureSealCmd)
}

var captureSealCmd = &cobra.Command{
	Use:   "seal",
	Short: "Put a sealed handle in an organization provider key setting",
	RunE: func(cmd *cobra.Command, args []string) error {
		handle, err := sealCapture(sealClient, sealCredential, sealHosts, sealModels, sealTTL)
		if err != nil {
			return err
		}
		fmt.Println(handle)
		return nil
	},
}

func sealCapture(clientName, credential string, hosts, models []string, ttl string) (string, error) {
	if strings.TrimSpace(credential) == "" {
		return "", fmt.Errorf("capture seal credential is empty")
	}
	writer := agent.WriterByName(clientName)
	if writer == nil {
		return "", fmt.Errorf("capture seal client %q is not a known client", clientName)
	}
	setter, ok := writer.(agent.ProviderKeyWriter)
	if !ok {
		return "", fmt.Errorf("%s uses a subscription login, which Telara cannot seal", writer.Name())
	}
	current, exists, err := setter.ReadProviderKey(agent.ScopeGlobal)
	if err != nil {
		return "", err
	}
	if exists && !strings.HasPrefix(current, "tsl_") {
		return "", fmt.Errorf("%s already has a provider key and was not changed", writer.Name())
	}
	seconds := 0
	if strings.TrimSpace(ttl) != "" {
		seconds, err = sealTTLSeconds(ttl)
		if err != nil {
			return "", err
		}
	}
	handle, err := requestSealGrant(sealGrantRequest{
		Credential: credential,
		Hosts:      hosts,
		Models:     models,
		TTL:        ttl,
		TTLSeconds: seconds,
		Client:     writer.Name(),
	})
	if err != nil {
		return "", err
	}
	if !sealHandleShape(handle) {
		return "", fmt.Errorf("handle has the wrong shape")
	}
	if _, err := setter.SetProviderKey(agent.ScopeGlobal, handle); err != nil {
		return "", err
	}
	return handle, nil
}

func sealTTLSeconds(ttl string) (int, error) {
	parsed, err := time.ParseDuration(ttl)
	if err != nil {
		return 0, fmt.Errorf("capture seal ttl must be 60 to 7776000")
	}
	seconds := int(parsed.Seconds())
	if seconds < 60 || seconds > 7776000 {
		return 0, fmt.Errorf("capture seal ttl must be 60 to 7776000")
	}
	return seconds, nil
}

func postSealGrant(apiURL string, req sealGrantRequest) (string, error) {
	if strings.TrimSpace(apiURL) == "" {
		return "", fmt.Errorf("capture seal grant is not configured")
	}
	body, err := json.Marshal(map[string]any{
		"credential":  req.Credential,
		"hosts":       req.Hosts,
		"models":      req.Models,
		"ttl_seconds": req.TTLSeconds,
	})
	if err != nil {
		return "", err
	}
	resp, err := http.Post(strings.TrimRight(apiURL, "/")+"/v1/cli/sealed-grants", "application/json", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var payload struct {
		Handle string `json:"handle"`
		Error  string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return "", fmt.Errorf("capture seal response is not valid JSON")
	}
	if resp.StatusCode != http.StatusOK {
		if payload.Error == "" {
			return "", fmt.Errorf("capture seal grant was refused")
		}
		return "", fmt.Errorf("%s", payload.Error)
	}
	return payload.Handle, nil
}

func sealHandleShape(handle string) bool {
	if !strings.HasPrefix(handle, "tsl_") || len(handle) != len("tsl_")+22+32 {
		return false
	}
	for _, r := range handle[len("tsl_"):] {
		if !strings.ContainsRune(sealHandleAlphabet, r) {
			return false
		}
	}
	return true
}
