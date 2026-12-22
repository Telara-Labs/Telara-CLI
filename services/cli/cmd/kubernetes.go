package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"

	"github.com/spf13/cobra"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/capture/listeners"
)

const execCredentialVersion = "client.authentication.k8s.io/v1"

var kubernetesHost string

var errResourceUnavailable = errors.New("resource unavailable")

type kubeLogin struct {
	Context  listeners.KubeExec `json:"context"`
	Previous string             `json:"previous"`
}

func kubeContextFor(r connectorResource, host, binary, caFile string) (listeners.KubeExec, error) {
	if r.Engine != "kubernetes" || r.Unsupported != "" {
		return listeners.KubeExec{}, fmt.Errorf("%w: %s is not a Kubernetes connection", errResourceUnavailable, r.Name)
	}
	connector, err := connectionHost(r, host)
	if err != nil {
		return listeners.KubeExec{}, fmt.Errorf("%w: %w", errResourceUnavailable, err)
	}
	k := listeners.KubeExec{
		Name:    "telara-" + localName(r.ConnectorName+"-"+r.Name),
		Server:  "https://" + net.JoinHostPort(connector, strconv.Itoa(r.Port)),
		CAFile:  caFile,
		Command: binary,
		Args:    []string{"kubernetes", "token"},
	}
	if r.Selector != "" && r.Selector != connector {
		k.ServerName = r.Selector
	}
	return k, nil
}

func execCredential(out io.Writer, token string) error {
	return json.NewEncoder(out).Encode(map[string]any{
		"apiVersion": execCredentialVersion, "kind": "ExecCredential",
		"status": map[string]string{"token": token},
	})
}

func kubeLoginPath(name string) (string, error) {
	dir, err := connectStateDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "kubernetes", name+".json"), nil
}

func loginKubernetes(kubeconfig, statePath string, k listeners.KubeExec) error {
	previous, err := listeners.LoginKubeContext(kubeconfig, k)
	if err != nil {
		return err
	}
	if previous == k.Name {
		if _, err := os.Stat(statePath); err == nil {
			return nil
		}
		previous = ""
	}
	raw, err := json.Marshal(kubeLogin{Context: k, Previous: previous})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		return err
	}
	return os.WriteFile(statePath, raw, 0o600)
}

func logoutKubernetes(kubeconfig, statePath string) error {
	raw, err := os.ReadFile(statePath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var login kubeLogin
	if err := json.Unmarshal(raw, &login); err != nil {
		return fmt.Errorf("%s cannot be read: %w", statePath, err)
	}
	if err := listeners.LogoutKubeContext(kubeconfig, login.Context, login.Previous); err != nil {
		return err
	}
	return os.Remove(statePath)
}

var kubernetesCmd = &cobra.Command{Use: "kubernetes", Short: "Use kubectl through a Telara connector"}

var kubernetesLoginCmd = &cobra.Command{
	Use:   "login <resource>",
	Short: "Add a kubectl context for a cluster and make it current",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		resources, _, err := dbResources(cmd.Context())
		if err != nil {
			return err
		}
		r, err := pickConnection(resources, args[0], connectConnector)
		if err != nil {
			return fmt.Errorf("%w: %w", errResourceUnavailable, err)
		}
		binary, err := os.Executable()
		if err != nil {
			return err
		}
		k, err := kubeContextFor(r, kubernetesHost, binary, caCertPath)
		if err != nil {
			return err
		}
		kubeconfig, err := kubeconfigPath()
		if err != nil {
			return err
		}
		state, err := kubeLoginPath(k.Name)
		if err != nil {
			return err
		}
		if err := loginKubernetes(kubeconfig, state, k); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Current context is %s. Remove it with: telara kubernetes logout %s\n", k.Name, args[0])
		return nil
	},
}

var kubernetesTokenCmd = &cobra.Command{
	Use:               "token",
	Short:             "Print the credential kubectl asks for",
	Args:              cobra.NoArgs,
	PersistentPostRun: func(*cobra.Command, []string) {},
	RunE: func(cmd *cobra.Command, _ []string) error {
		token, err := connectToken()
		if err != nil {
			return &verbatimError{err: err}
		}
		return execCredential(cmd.OutOrStdout(), token)
	},
}

var kubernetesLogoutCmd = &cobra.Command{
	Use:   "logout <resource>",
	Short: "Remove the context login added and restore the one before it",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		resources, _, err := dbResources(cmd.Context())
		if err != nil {
			return err
		}
		r, err := pickConnection(resources, args[0], connectConnector)
		if err != nil {
			return fmt.Errorf("%w: %w", errResourceUnavailable, err)
		}
		kubeconfig, err := kubeconfigPath()
		if err != nil {
			return err
		}
		state, err := kubeLoginPath("telara-" + localName(r.ConnectorName+"-"+r.Name))
		if err != nil {
			return err
		}
		return logoutKubernetes(kubeconfig, state)
	},
}

func init() {
	for _, c := range []*cobra.Command{kubernetesLoginCmd, kubernetesLogoutCmd} {
		c.Flags().StringVar(&connectConnector, "connector", "", "connector that serves the cluster")
	}
	kubernetesLoginCmd.Flags().StringVar(&kubernetesHost, "host", "", "connector hostname, when it has several")
	kubernetesCmd.AddCommand(kubernetesLoginCmd, kubernetesTokenCmd, kubernetesLogoutCmd)
	rootCmd.AddCommand(kubernetesCmd)
}
