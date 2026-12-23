package cmd

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/auth"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/capture/listeners"
)

var (
	connectPort      int
	connectConnector string
	connectHost      string
	connectDatabase  string
	connectLaunch    bool
	disconnectAll    bool
)

const connectControlTimeout = 5 * time.Second

type localKind int

const (
	kindNone localKind = iota
	kindDatabase
	kindHTTP
	kindSnowflake
	kindKubernetes
	kindSSH
)

func kindOf(r connectorResource) localKind {
	if _, _, ok := listeners.DatabaseDefaults(r.Engine); ok {
		return kindDatabase
	}
	switch r.Engine {
	case "http":
		if r.Technology == "snowflake" {
			return kindSnowflake
		}
		return kindHTTP
	case "kubernetes":
		return kindKubernetes
	case "ssh":
		return kindSSH
	}
	return kindNone
}

func connectable(engine string) bool { return kindOf(connectorResource{Engine: engine}) != kindNone }

func defaultPort(r connectorResource) int {
	switch kindOf(r) {
	case kindDatabase:
		port, _, _ := listeners.DatabaseDefaults(r.Engine)
		return port
	case kindSnowflake:
		return listeners.SnowflakePort
	case kindKubernetes:
		return listeners.KubePort
	}
	return listeners.HTTPPort
}

func splitAccount(argument string) (name, account string) {
	if i := strings.LastIndex(argument, "@"); i > 0 {
		return argument[:i], argument[i+1:]
	}
	return argument, ""
}

func listenerTarget(r connectorResource, account, host, database, caFile string, token func() (string, error)) (listeners.Target, error) {
	if r.Unsupported != "" {
		return listeners.Target{}, fmt.Errorf("%s connections take no native client: %s", r.Technology, r.Unsupported)
	}
	if kindOf(r) == kindNone {
		return listeners.Target{}, fmt.Errorf("telara connect does not open %s connections", r.Technology)
	}
	host, err := connectionHost(r, host)
	if err != nil {
		return listeners.Target{}, err
	}
	target := listeners.Target{Address: net.JoinHostPort(host, strconv.Itoa(r.Port)), ServerName: host,
		CAFile: caFile, Account: account, Token: token}
	switch r.Engine {
	case "postgres", "mysql":
		if r.Selector != "" && database != "" && database != r.Selector {
			return listeners.Target{}, fmt.Errorf("this connection is addressed as database %q", r.Selector)
		}
		target.Selector = r.Selector
		if target.Selector == "" {
			target.Selector = database
		}
	default:
		if r.Selector != "" && !strings.HasPrefix(r.Selector, "*.") && strings.Contains(r.Selector, ".") {
			target.ServerName = r.Selector
		}
	}
	return target, nil
}

type connectionState struct {
	Connection string `json:"connection"`
	Local      string `json:"local"`
	Control    string `json:"control"`
	Secret     string `json:"secret"`
}

func connectStateDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".telara", "connect"), nil
}

func localName(connection string) string {
	return "telara-" + strings.Map(func(c rune) rune {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' {
			return c
		}
		return '-'
	}, connection)
}

func stopConnection(s connectionState, verb string) bool {
	conn, err := net.DialTimeout("tcp", s.Control, connectControlTimeout)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(connectControlTimeout))
	if _, err := fmt.Fprintf(conn, "%s %s\n", verb, s.Secret); err != nil {
		return false
	}
	answer, err := bufio.NewReader(conn).ReadString('\n')
	return err == nil && answer == "ok\n"
}

func claimConnection(dir, name, local string, stop func()) (release func(), err error) {
	path := filepath.Join(dir, name+".json")
	if raw, err := os.ReadFile(path); err == nil {
		var old connectionState
		if json.Unmarshal(raw, &old) == nil && stopConnection(old, "ping") {
			return nil, fmt.Errorf("%s is already connected on %s; run telara disconnect first", old.Connection, old.Local)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	secret := make([]byte, 16)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	state := connectionState{Connection: strings.TrimPrefix(name, "telara-"), Local: local, Control: ln.Addr().String(), Secret: hex.EncodeToString(secret)}
	raw, err := json.Marshal(state)
	if err == nil {
		err = os.MkdirAll(dir, 0o700)
	}
	if err == nil {
		err = os.WriteFile(path, raw, 0o600)
	}
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(connectControlTimeout))
				line, err := bufio.NewReader(io.LimitReader(conn, 256)).ReadString('\n')
				verb, got, _ := strings.Cut(strings.TrimSpace(line), " ")
				if err != nil || got != state.Secret {
					return
				}
				_, _ = io.WriteString(conn, "ok\n")
				if verb == "stop" {
					stop()
				}
			}()
		}
	}()
	return func() {
		_ = ln.Close()
		_ = os.Remove(path)
	}, nil
}

func disconnect(out io.Writer, dir, name string) error {
	pattern := "*.json"
	if name != "" {
		pattern = localName(name) + ".json"
	}
	paths, err := filepath.Glob(filepath.Join(dir, pattern))
	if err != nil {
		return err
	}
	if name != "" && len(paths) == 0 {
		return fmt.Errorf("%q is not connected", name)
	}
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var s connectionState
		if err := json.Unmarshal(raw, &s); err != nil {
			return fmt.Errorf("%s cannot be read: %w", path, err)
		}
		if stopConnection(s, "stop") {
			fmt.Fprintf(out, "Disconnected %s (%s)\n", s.Connection, s.Local)
			continue
		}
		if err := cleanLocalFiles(strings.TrimSuffix(filepath.Base(path), ".json"), s.Local); err != nil {
			return err
		}
		if err := os.Remove(path); err != nil {
			return err
		}
		fmt.Fprintf(out, "Removed the local settings of %s\n", s.Connection)
	}
	return nil
}

func kubeconfigPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".kube", "config"), nil
}

func cleanLocalFiles(name, local string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	kube, err := kubeconfigPath()
	if err != nil {
		return err
	}
	var kubeErr error
	if _, err := os.Stat(kube); err == nil {
		kubeErr = listeners.RemoveKubeContext(kube, name, "http://"+local)
	}
	return errors.Join(kubeErr, listeners.RemoveSSHHost(filepath.Join(home, ".ssh"), name))
}

func launchCommand(ctx context.Context, r connectorResource, local, database string, args []string) (*exec.Cmd, error) {
	host, port, err := net.SplitHostPort(local)
	if err != nil {
		return nil, err
	}
	builtInPostgres := len(args) == 0 && r.Engine == "postgres"
	if len(args) == 0 {
		switch r.Engine {
		case "postgres":
			conninfo := "host=" + host + " port=" + port + " user=telara sslmode=disable"
			if database != "" {
				conninfo += " " + postgresDatabaseOption(database)
			}
			args = []string{"psql", conninfo}
		case "mysql":
			args = []string{"mysql", "--host={host}", "--port={port}", "--user=telara", "--protocol=TCP", "--ssl-mode=DISABLED"}
			if database != "" {
				args = append(args, database)
			}
		case "mongodb":
			args = []string{"mongosh", "mongodb://{host}:{port}/?directConnection=true"}
		default:
			return nil, fmt.Errorf("--launch needs the client command after --, for example: telara connect %s --launch -- curl {url}", r.Name)
		}
	}
	filled := args
	if !builtInPostgres {
		fill := strings.NewReplacer("{host}", host, "{port}", port, "{url}", "http://"+local)
		filled = make([]string, len(args))
		for i, a := range args {
			filled[i] = fill.Replace(a)
		}
	}
	if _, err := exec.LookPath(filled[0]); err != nil {
		return nil, fmt.Errorf("%s is not installed or not on PATH", filled[0])
	}
	cmd := exec.CommandContext(ctx, filled[0], filled[1:]...)
	if builtInPostgres {
		cmd.Env = stripPostgresRoutingEnvironment(os.Environ())
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd, nil
}

func connectToken() (string, error) {
	token, err := auth.LoadToken(prefs.APIURL)
	if err != nil {
		return "", errors.New("not signed in; run: telara login")
	}
	return token, nil
}

func connectSSH(cmd *cobra.Command, r connectorResource, name, host string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	connectorHost, err := connectionHost(r, host)
	if err != nil {
		return err
	}
	if r.Selector == "" || strings.ContainsAny(r.Selector, "*?") {
		return fmt.Errorf("connection %s does not name one SSH host", r.Name)
	}
	target := r.Selector
	if h, _, err := net.SplitHostPort(target); err == nil {
		target = h
	}
	binary, err := os.Executable()
	if err != nil {
		return err
	}
	address := net.JoinHostPort(connectorHost, strconv.Itoa(r.Port))
	command := binary + " ssh proxy --connector " + address
	if caCertPath != "" {
		command += " --ca-cert " + caCertPath
	}
	for _, v := range []string{binary, address, caCertPath} {
		if v != "" {
			if err := sshConfigValue("path", v); err != nil {
				return err
			}
		}
	}
	if err := listeners.AddSSHHost(filepath.Join(home, ".ssh"), listeners.SSHEntry{Name: name, Hosts: []string{target}, ProxyCommand: command}); err != nil {
		return err
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Added %s to your ssh configuration. Run: ssh <user>@%s\nRemove it with: telara disconnect %s\n", target, target, r.Name)
	return nil
}

func runConnect(cmd *cobra.Command, argument, connector string, clientArgs []string) error {
	resources, _, err := dbResources(cmd.Context())
	if err != nil {
		return err
	}
	name, account := splitAccount(argument)
	r, err := pickConnection(resources, name, connector)
	if err != nil {
		return err
	}
	return runSelectedConnection(cmd, r, account, clientArgs)
}

func runSelectedConnection(cmd *cobra.Command, r connectorResource, account string, clientArgs []string) error {
	dir, err := connectStateDir()
	if err != nil {
		return err
	}
	state := localName(r.Name)
	ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if kindOf(r) == kindSSH {
		if account != "" || connectLaunch {
			return errors.New("ssh chooses the account with the user name, and is started with ssh itself")
		}
		if err := connectSSH(cmd, r, state, connectHost); err != nil {
			return err
		}
		raw, err := json.Marshal(connectionState{Connection: r.Name, Local: "ssh"})
		if err != nil {
			return err
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dir, state+".json"), raw, 0o600)
	}

	target, err := listenerTarget(r, account, connectHost, connectDatabase, caCertPath, connectToken)
	if err != nil {
		return err
	}
	port := connectPort
	if port == 0 {
		port = defaultPort(r)
	}
	ln, err := listeners.Listen(port)
	if err != nil {
		return err
	}
	defer ln.Close()
	local := ln.Addr().String()
	release, err := claimConnection(dir, state, local, cancel)
	if err != nil {
		return err
	}
	defer release()
	report := func(err error) { fmt.Fprintf(cmd.ErrOrStderr(), "%s: %v\n", r.Name, err) }

	var serve func() error
	switch kindOf(r) {
	case kindDatabase:
		serve = func() error { return listeners.ServeDatabase(ctx, ln, r.Engine, target, report) }
	case kindKubernetes:
		kube, err := kubeconfigPath()
		if err != nil {
			return err
		}
		if err := listeners.AddKubeContext(kube, state, "http://"+local); err != nil {
			return err
		}
		defer func() {
			if err := listeners.RemoveKubeContext(kube, state, "http://"+local); err != nil {
				report(err)
			}
		}()
		fmt.Fprintf(cmd.OutOrStdout(), "Added kubeconfig context %s. Run: kubectl --context %s get pods\n", state, state)
		serve = func() error { return listeners.ServeKubernetes(ctx, ln, target, report) }
	default:
		if kindOf(r) == kindSnowflake {
			settings, err := listeners.SnowflakeClientSettings(local)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Configure the Snowflake client with:\n%s", settings)
		}
		serve = func() error { return listeners.ServeHTTP(ctx, ln, target, report) }
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Connected %s on %s. Press Ctrl-C or run telara disconnect %s to stop.\n", r.Name, local, r.Name)
	if !connectLaunch {
		return serve()
	}
	child, err := launchCommand(ctx, r, local, target.Selector, clientArgs)
	if err != nil {
		return err
	}
	served := make(chan error, 1)
	go func() { served <- serve() }()
	runErr := child.Run()
	cancel()
	if err := <-served; err != nil {
		return err
	}
	if runErr != nil {
		return fmt.Errorf("the client ended with an error: %w", runErr)
	}
	return nil
}

var connectCmd = &cobra.Command{
	Use:   "connect <connection>[@account] [-- client command]",
	Short: "Open a local port, context or host that reaches a resource as you",
	Args: func(cmd *cobra.Command, args []string) error {
		before := args
		if at := cmd.ArgsLenAtDash(); at >= 0 {
			before = args[:at]
		}
		if len(before) != 1 {
			return errors.New("name one connection; see telara resources")
		}
		return nil
	},
	RunE: func(cmd *cobra.Command, args []string) error {
		var client []string
		if at := cmd.ArgsLenAtDash(); at >= 0 {
			client = slices.Clone(args[at:])
		}
		return runConnect(cmd, args[0], connectConnector, client)
	},
}

var disconnectCmd = &cobra.Command{
	Use:   "disconnect [connection]",
	Short: "Stop a connection opened with telara connect",
	Args:  cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if (len(args) == 0) == !disconnectAll {
			return errors.New("name one connection, or pass --all")
		}
		dir, err := connectStateDir()
		if err != nil {
			return err
		}
		name := ""
		if len(args) == 1 {
			name = args[0]
		}
		return disconnect(cmd.OutOrStdout(), dir, name)
	},
}

func init() {
	connectCmd.Flags().IntVar(&connectPort, "port", 0, "local port (default depends on the resource)")
	connectCmd.Flags().StringVar(&connectConnector, "connector", "", "connector that serves the connection")
	connectCmd.Flags().StringVar(&connectHost, "host", "", "connector hostname to connect to")
	connectCmd.Flags().StringVar(&connectDatabase, "database", "", "database name, when the connection serves any")
	connectCmd.Flags().BoolVar(&connectLaunch, "launch", false, "start the client and stop when it exits")
	disconnectCmd.Flags().BoolVar(&disconnectAll, "all", false, "stop every connection")
	rootCmd.AddCommand(connectCmd, disconnectCmd)
}
