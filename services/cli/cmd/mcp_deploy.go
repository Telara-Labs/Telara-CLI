package cmd

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/api"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/auth"
)

var mcpDeployCmd = &cobra.Command{
	Use:   "deploy",
	Short: "Host an MCP server image in your installation",
	Long: `Deploy a container image as a hosted MCP server. The image must be pinned by
digest. Secret values are read from stdin as NAME=value lines with
--secrets-stdin, so they never appear in shell history or the process list.`,
	Args: cobra.NoArgs,
	RunE: runMCPDeploy,
}

var mcpDeploymentCmd = &cobra.Command{
	Use:   "deployment <deployment-id>",
	Short: "Show the state of a hosted MCP deployment",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		client, err := signedInClient()
		if err != nil {
			return err
		}
		d, err := client.GetHostedMCPDeployment(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		printHostedDeployment(cmd.OutOrStdout(), d)
		return nil
	},
}

func init() {
	flags := mcpDeployCmd.Flags()
	flags.String("name", "", "Name of a new server")
	flags.String("server", "", "Id of an existing hosted server to release a new version of")
	flags.String("image", "", "Image reference pinned by digest")
	flags.String("manifest", "telara-mcp.yaml", "Manifest file")
	flags.Bool("secrets-stdin", false, "Read NAME=value secret lines from stdin")
	mcpCmd.AddCommand(mcpDeployCmd, mcpDeploymentCmd)
}

func signedInClient() (*api.Client, error) {
	token, err := auth.LoadToken(prefs.APIURL)
	if err != nil {
		return nil, fmt.Errorf("not logged in — run: telara login")
	}
	return api.NewClient(prefs.APIURL, token), nil
}

func readSecretLines(in io.Reader) (map[string]string, error) {
	secrets := map[string]string{}
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		name, value, found := strings.Cut(line, "=")
		if !found || strings.TrimSpace(name) == "" {
			return nil, fmt.Errorf("every secret line must be NAME=value")
		}
		if _, repeated := secrets[strings.TrimSpace(name)]; repeated {
			return nil, fmt.Errorf("secret %s is given twice", strings.TrimSpace(name))
		}
		secrets[strings.TrimSpace(name)] = value
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read secrets: %w", err)
	}
	return secrets, nil
}

func runMCPDeploy(cmd *cobra.Command, _ []string) error {
	name, _ := cmd.Flags().GetString("name")
	server, _ := cmd.Flags().GetString("server")
	image, _ := cmd.Flags().GetString("image")
	manifestPath, _ := cmd.Flags().GetString("manifest")
	if image == "" || (name == "") == (server == "") {
		return fmt.Errorf("give --image and exactly one of --name or --server")
	}
	manifest, err := os.ReadFile(manifestPath)
	if err != nil {
		return fmt.Errorf("read manifest: %w", err)
	}
	request := api.HostedDeployRequest{ServerID: server, Name: name, Image: image, Manifest: string(manifest)}
	if server == "" {
		request.ScopeType = "tenant"
	}
	if fromStdin, _ := cmd.Flags().GetBool("secrets-stdin"); fromStdin {
		if request.Secrets, err = readSecretLines(cmd.InOrStdin()); err != nil {
			return err
		}
	}
	client, err := signedInClient()
	if err != nil {
		return err
	}
	d, err := client.DeployHostedMCPServer(cmd.Context(), request)
	if err != nil {
		return err
	}
	printHostedDeployment(cmd.OutOrStdout(), d)
	return nil
}

func printHostedDeployment(out io.Writer, d *api.HostedDeployment) {
	fmt.Fprintf(out, "Server %s\nDeployment %s\nVersion %d\nState %s\n", d.ServerID, d.ID, d.Version, d.State)
	if d.Failure != "" {
		fmt.Fprintln(out, d.Failure)
	}
	if d.LogTail != "" {
		fmt.Fprintln(out, d.LogTail)
	}
	if d.State == "queued" || d.State == "applying" {
		fmt.Fprintf(out, "Check it with: telara mcp deployment %s\n", d.ID)
	}
}
