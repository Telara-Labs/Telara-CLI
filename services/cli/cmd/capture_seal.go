package cmd

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/agent"
)

const sealHandleAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

type sealGrantRequest struct {
	Credential string
	Hosts      []string
	Models     []string
	TTL        string
	Client     string
}

// requestSealGrant asks the gateway for a handle. The default is not a grant.
var requestSealGrant = func(sealGrantRequest) (string, error) {
	return "", fmt.Errorf("capture seal grant is not configured")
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
	handle, err := requestSealGrant(sealGrantRequest{
		Credential: credential,
		Hosts:      hosts,
		Models:     models,
		TTL:        ttl,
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
