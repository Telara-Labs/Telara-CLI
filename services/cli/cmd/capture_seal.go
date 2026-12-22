package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"text/tabwriter"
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

var sealGrantPost = func(path string, body, out any) error {
	if prefs == nil {
		return fmt.Errorf("not logged in — run: telara login")
	}
	cfg, err := captureLaptopConfig()
	if err != nil {
		return err
	}
	if strings.TrimSpace(cfg.APIURL) == "" {
		return fmt.Errorf("capture seal grant is not configured")
	}
	client, err := receiverClient(true)
	if err != nil {
		return err
	}
	client.BaseURL = strings.TrimRight(cfg.APIURL, "/")
	if err := client.PostProved(context.Background(), path, body, out); err != nil {
		var apiErr *api.APIError
		if errors.As(err, &apiErr) && apiErr.Message != "" {
			return fmt.Errorf("%s", apiErr.Message)
		}
		return err
	}
	return nil
}

var requestSealGrant = func(req sealGrantRequest) (string, error) {
	var out struct {
		Handle string `json:"handle"`
	}
	body := map[string]any{
		"credential": req.Credential, "hosts": req.Hosts, "models": req.Models, "ttl_seconds": req.TTLSeconds,
	}
	if err := sealGrantPost("/v1/cli/sealed-grants", body, &out); err != nil {
		return "", err
	}
	if !sealHandleShape(out.Handle) {
		return "", fmt.Errorf("handle has the wrong shape")
	}
	return out.Handle, nil
}

type sealGrantRow struct {
	ID                      string   `json:"id"`
	PersonDisplayName       string   `json:"person_display_name"`
	RegistrationDisplayName string   `json:"registration_display_name"`
	Hosts                   []string `json:"hosts"`
	DueAt                   string   `json:"due_at"`
	Revoked                 bool     `json:"revoked"`
}

func listSealGrants(out io.Writer) error {
	var response struct {
		Grants *[]sealGrantRow `json:"grants"`
	}
	if err := sealGrantPost("/v1/cli/sealed-grants/list", map[string]any{}, &response); err != nil {
		return err
	}
	if response.Grants == nil {
		return fmt.Errorf("the sealed grant list was not returned")
	}
	if len(*response.Grants) == 0 {
		fmt.Fprintln(out, "No sealed grants.")
		return nil
	}
	table := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(table, "ID\tSTATE\tMODEL REGISTRATION\tPERSON\tHOSTS\tEXPIRES")
	for _, grant := range *response.Grants {
		state := "active"
		if grant.Revoked {
			state = "revoked"
		}
		fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%s\n", grant.ID, state, grant.RegistrationDisplayName, grant.PersonDisplayName, strings.Join(grant.Hosts, ","), grant.DueAt)
	}
	return table.Flush()
}

func revokeSealGrant(out io.Writer, id string) error {
	if strings.TrimSpace(id) == "" {
		return fmt.Errorf("sealed grant id is empty")
	}
	var response struct {
		Status string `json:"status"`
	}
	if err := sealGrantPost("/v1/cli/sealed-grants/revoke", map[string]any{"id": id}, &response); err != nil {
		return err
	}
	if response.Status != "revoked" {
		return fmt.Errorf("the grant was not confirmed revoked")
	}
	fmt.Fprintln(out, "revoked")
	return nil
}

var captureSealListCmd = &cobra.Command{
	Use:   "list",
	Short: "List sealed grants",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		return listSealGrants(cmd.OutOrStdout())
	},
}

var captureSealRevokeCmd = &cobra.Command{
	Use:   "revoke <id>",
	Short: "Revoke a sealed grant",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return revokeSealGrant(cmd.OutOrStdout(), args[0])
	},
}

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
	captureSealCmd.AddCommand(captureSealListCmd, captureSealRevokeCmd)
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
