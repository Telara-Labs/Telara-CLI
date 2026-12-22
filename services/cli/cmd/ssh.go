package cmd

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/auth"
	"golang.org/x/crypto/ssh"
)

const (
	sshPreambleTag    = "TELARA-SSH/1"
	sshMaxAnswer      = 16 << 10
	sshConnectTimeout = 15 * time.Second
)

var (
	sshConnector  string
	sshHostCAFile string
	sshHosts      []string
	sshOutputDir  string
	sshBinary     string
	sshPort       int
)

var sshCmd = &cobra.Command{
	Use:   "ssh",
	Short: "Use your normal SSH client through a Telara connector",
}

var sshProxyCmd = &cobra.Command{
	Use:               "proxy --connector host:port <host> <port>",
	Short:             "Carry one SSH connection to the connector (used as OpenSSH ProxyCommand)",
	Args:              cobra.ExactArgs(2),
	PersistentPostRun: func(*cobra.Command, []string) {},
	RunE: func(cmd *cobra.Command, args []string) error {
		token, err := sshToken()
		if err == nil {
			err = proxySSH(cmd.Context(), sshConnector, net.JoinHostPort(args[0], args[1]), token, caCertPath, cmd.InOrStdin(), cmd.OutOrStdout())
		}
		if err != nil {
			return &verbatimError{err: err}
		}
		return nil
	},
}

var sshConfigCmd = &cobra.Command{
	Use:   "config [resource]",
	Short: "Set up your ssh client for one host, or write the files an administrator distributes to managed devices",
	Long: "With a resource, adds that host to your own ssh configuration as a Telara-owned include; scp, sftp, rsync and editors that use OpenSSH then work with the same host name.\n" +
		"Without one, writes the ssh_config and known_hosts for managed devices and needs --connector, --host-ca and --hosts.",
	Args: cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if len(args) == 1 {
			return sshConfigResource(cmd, args[0])
		}
		if sshConnector == "" || sshHostCAFile == "" || len(sshHosts) == 0 {
			return errors.New("--connector, --host-ca and --hosts are needed without a resource")
		}
		ca, err := os.ReadFile(sshHostCAFile)
		if err != nil {
			return fmt.Errorf("read the host CA public key: %w", err)
		}
		config, known, err := managedSSHFiles(sshBinary, sshConnector, caCertPath, sshOutputDir, sshHosts, sshPort, ca)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(sshOutputDir, 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(sshOutputDir, "known_hosts"), []byte(known), 0o644); err != nil {
			return err
		}
		path := filepath.Join(sshOutputDir, "ssh_config")
		if err := os.WriteFile(path, []byte(config), 0o644); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Wrote %s. Deploy the directory to the same path on each device and add \"Include %s\" to /etc/ssh/ssh_config.\n", path, path)
		return nil
	},
}

func sshConfigResource(cmd *cobra.Command, name string) error {
	resources, _, err := dbResources(cmd.Context())
	if err != nil {
		return err
	}
	r, err := pickConnection(resources, name, connectConnector)
	if err != nil {
		return err
	}
	if kindOf(r) != kindSSH || r.Unsupported != "" {
		return fmt.Errorf("%s is not an SSH connection", r.Name)
	}
	if err := runConnect(cmd, r.Name, r.ConnectorName, nil); err != nil {
		return sshConfigError(err)
	}
	return nil
}

func sshConfigError(err error) error {
	if strings.Contains(err.Error(), "not overwritten") {
		return fmt.Errorf("ssh configuration conflict: %w", err)
	}
	return err
}

func sshToken() (string, error) {
	if key, err := auth.LoadMCPKey(prefs.APIURL); err == nil {
		return key, nil
	}
	token, err := auth.LoadToken(prefs.APIURL)
	if err != nil {
		return "", errors.New("not signed in; run: telara login")
	}
	return token, nil
}

func proxySSH(ctx context.Context, connector, target, token, caFile string, in io.Reader, out io.Writer) error {
	host, _, err := net.SplitHostPort(connector)
	if err != nil {
		return fmt.Errorf("--connector must be host:port: %w", err)
	}
	if strings.ContainsAny(token+target, " \r\n") {
		return errors.New("the token or target contains whitespace")
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return fmt.Errorf("read the connector CA: %w", err)
		}
		config.RootCAs = x509.NewCertPool()
		if !config.RootCAs.AppendCertsFromPEM(pem) {
			return fmt.Errorf("%s holds no certificate", caFile)
		}
	}
	dialer := &tls.Dialer{NetDialer: &net.Dialer{Timeout: sshConnectTimeout}, Config: config}
	raw, err := dialer.DialContext(ctx, "tcp", connector)
	if err != nil {
		return fmt.Errorf("the Telara connector is unavailable, refusing to connect directly: %w", err)
	}
	conn := raw.(*tls.Conn)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(sshConnectTimeout))
	if _, err := fmt.Fprintf(conn, "%s %s %s\n", sshPreambleTag, token, target); err != nil {
		return fmt.Errorf("the Telara connector closed the connection: %w", err)
	}
	reader := bufio.NewReaderSize(conn, sshMaxAnswer)
	answer, err := reader.ReadSlice('\n')
	if err != nil {
		return fmt.Errorf("the Telara connector did not answer: %w", err)
	}
	if reply := strings.TrimSpace(string(answer)); reply != "OK" {
		return fmt.Errorf("the Telara connector refused: %s", strings.TrimPrefix(reply, "ERR "))
	}
	_ = conn.SetDeadline(time.Time{})
	go func() {
		_, _ = io.Copy(conn, in)
		_ = conn.CloseWrite()
	}()
	_, err = io.Copy(out, reader)
	return err
}

func sshConfigValue(name, value string) error {
	if value == "" || strings.ContainsAny(value, " \t\r\n\"'#%") {
		return fmt.Errorf("%s %q must be set and contain no spaces or quotes", name, value)
	}
	return nil
}

func managedSSHFiles(binary, connector, caFile, dir string, hosts []string, port int, hostCA []byte) (config, known string, err error) {
	key, _, _, _, err := ssh.ParseAuthorizedKey(hostCA)
	if err != nil {
		return "", "", fmt.Errorf("the host CA public key cannot be read: %w", err)
	}
	values := map[string]string{"--binary": binary, "--connector": connector, "--out": dir}
	if caFile != "" {
		values["--ca-cert"] = caFile
	}
	for name, value := range values {
		if err := sshConfigValue(name, value); err != nil {
			return "", "", err
		}
	}
	if len(hosts) == 0 {
		return "", "", errors.New("--hosts needs at least one host pattern")
	}
	if port < 1 || port > 65535 {
		return "", "", fmt.Errorf("invalid port %d", port)
	}
	var names []string
	for _, h := range hosts {
		if err := sshConfigValue("host pattern", h); err != nil {
			return "", "", err
		}
		if strings.ContainsAny(h, ",!") {
			return "", "", fmt.Errorf("host pattern %q cannot contain a comma or negation", h)
		}
		if port != 22 {
			h = "[" + h + "]:" + strconv.Itoa(port)
		}
		names = append(names, h)
	}
	command := binary + " ssh proxy --connector " + connector
	if caFile != "" {
		command += " --ca-cert " + caFile
	}
	knownHosts := filepath.Join(dir, "known_hosts")
	config = "Host " + strings.Join(hosts, " ") + "\n" +
		"    Port " + strconv.Itoa(port) + "\n" +
		"    ProxyCommand " + command + " %h %p\n" +
		"    UserKnownHostsFile " + knownHosts + "\n" +
		"    GlobalKnownHostsFile " + knownHosts + "\n" +
		"    StrictHostKeyChecking yes\n" +
		"    UpdateHostKeys no\n" +
		"    PubkeyAuthentication no\n" +
		"    ForwardAgent no\n" +
		"    ForwardX11 no\n" +
		"    ControlMaster no\n"
	known = "@cert-authority " + strings.Join(names, ",") + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))) + "\n"
	return config, known, nil
}

func init() {
	sshProxyCmd.Flags().StringVar(&sshConnector, "connector", "", "connector SSH listener, host:port")
	_ = sshProxyCmd.MarkFlagRequired("connector")
	sshConfigCmd.Flags().StringVar(&sshConnector, "connector", "", "connector SSH listener, host:port")
	sshConfigCmd.Flags().StringVar(&sshHostCAFile, "host-ca", "", "public key of the connector's SSH host CA")
	sshConfigCmd.Flags().StringSliceVar(&sshHosts, "hosts", nil, "host patterns that go through the connector")
	sshConfigCmd.Flags().StringVar(&sshOutputDir, "out", "/etc/telara/ssh", "directory the files are deployed to")
	sshConfigCmd.Flags().StringVar(&sshBinary, "binary", "/usr/local/bin/telara", "path of this CLI on managed devices")
	sshConfigCmd.Flags().IntVar(&sshPort, "port", 22, "SSH port of the hosts")
	sshConfigCmd.Flags().StringVar(&connectHost, "host", "", "connector hostname, when a resource's connector has several")
	sshConfigCmd.Flags().StringVar(&connectConnector, "resource-connector", "", "connector that serves the resource, when several do")
	sshCmd.AddCommand(sshProxyCmd, sshConfigCmd)
	rootCmd.AddCommand(sshCmd)
}
