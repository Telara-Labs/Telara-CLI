package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/api"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/auth"
)

const dbUser = "telara"

var (
	dbConnectorName string
	dbHost          string
	dbDatabase      string
)

type connectorResource struct {
	ConnectorID   string            `json:"connector_id"`
	ConnectorName string            `json:"connector_name"`
	ResourceID    string            `json:"resource_id"`
	Name          string            `json:"name"`
	Connection    string            `json:"connection"`
	Technology    string            `json:"technology"`
	Engine        string            `json:"engine"`
	Port          int               `json:"port"`
	Selector      string            `json:"selector"`
	Hosts         []string          `json:"hosts"`
	Classes       map[string]string `json:"classes"`
	Unsupported   string            `json:"unsupported"`
	Region        string            `json:"region"`
}

var databaseClients = map[string]string{"postgres": "psql", "mysql": "mysql"}

func listConnectorResources(ctx context.Context, apiURL, token string) ([]connectorResource, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(apiURL, "/")+"/v1/connector/resources", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	client := &http.Client{Timeout: 30 * time.Second, Transport: api.NewTransport()}
	res, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("list connections: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		var refusal struct {
			Message string `json:"message"`
		}
		_ = json.NewDecoder(res.Body).Decode(&refusal)
		return nil, fmt.Errorf("list connections: Telara answered %d %s", res.StatusCode, refusal.Message)
	}
	var out struct {
		Resources *[]connectorResource `json:"resources"`
	}
	decoder := json.NewDecoder(res.Body)
	if err := decoder.Decode(&out); err != nil {
		return nil, fmt.Errorf("list connections: the answer is incomplete: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, errors.New("list connections: the answer contains trailing data")
	}
	if out.Resources == nil {
		return nil, errors.New("list connections: the answer is incomplete: resources missing")
	}
	return *out.Resources, nil
}

func pickConnection(resources []connectorResource, name, connector string) (connectorResource, error) {
	var found []connectorResource
	for _, r := range resources {
		if (r.Name == name || r.Connection == name) && (connector == "" || r.ConnectorName == connector) {
			found = append(found, r)
		}
	}
	switch len(found) {
	case 0:
		return connectorResource{}, fmt.Errorf("no connection named %q is open to you; see telara db list", name)
	case 1:
		return found[0], nil
	}
	where := make([]string, len(found))
	for i, r := range found {
		where[i] = r.ConnectorName + "/" + r.Name
	}
	return connectorResource{}, fmt.Errorf("%q names %d connections (%s); add --connector or use the resource name", name, len(found), strings.Join(where, ", "))
}

type dbEndpoint struct {
	Host, Database, User, Binary string
	Port                         int
}

func connectionHost(r connectorResource, host string) (string, error) {
	if host != "" {
		return host, nil
	}
	switch len(r.Hosts) {
	case 1:
		return r.Hosts[0], nil
	case 0:
		return "", fmt.Errorf("connector %s has no registered hostname; pass --host", r.ConnectorName)
	}
	return "", fmt.Errorf("connector %s has several hostnames (%s); pass --host", r.ConnectorName, strings.Join(r.Hosts, ", "))
}

func endpointOf(r connectorResource, host, database string) (dbEndpoint, error) {
	binary, ok := databaseClients[r.Engine]
	if !ok {
		return dbEndpoint{}, fmt.Errorf("telara db does not open %s connections", r.Technology)
	}
	if r.Unsupported != "" {
		return dbEndpoint{}, fmt.Errorf("%s connections take no native client: %s", r.Technology, r.Unsupported)
	}
	host, err := connectionHost(r, host)
	if err != nil {
		return dbEndpoint{}, err
	}
	if r.Selector != "" {
		if database != "" && database != r.Selector {
			return dbEndpoint{}, fmt.Errorf("this connection is addressed as database %q", r.Selector)
		}
		database = r.Selector
	}
	if database == "" {
		return dbEndpoint{}, errors.New("this connection serves any database; pass --database")
	}
	return dbEndpoint{Host: host, Database: database, User: dbUser, Binary: binary, Port: r.Port}, nil
}

func postgresDatabaseOption(name string) string {
	return "dbname='" + strings.NewReplacer(`\`, `\\`, "'", `\'`).Replace(name) + "'"
}

func stripPostgresRoutingEnvironment(environ []string) []string {
	return slices.DeleteFunc(environ, func(entry string) bool {
		name, _, _ := strings.Cut(entry, "=")
		switch strings.ToUpper(name) {
		case "PGHOSTADDR", "PGSERVICE", "PGSERVICEFILE":
			return true
		default:
			return false
		}
	})
}

func clientCommand(ctx context.Context, e dbEndpoint, engine, token, caFile string, environ []string) *exec.Cmd {
	port := strconv.Itoa(e.Port)
	environ = slices.Clone(environ)
	var args, extra []string
	switch engine {
	case "postgres":
		if caFile == "" {
			caFile = "system"
		}
		args = []string{"-h", e.Host, "-p", port, "-U", e.User, "-d", postgresDatabaseOption(e.Database)}
		extra = []string{"PGPASSWORD=" + token, "PGSSLMODE=verify-full", "PGSSLROOTCERT=" + caFile, "PGPASSFILE=" + os.DevNull, "PGAPPNAME=telara"}
		environ = stripPostgresRoutingEnvironment(environ)
	case "mysql":
		args = []string{"--host=" + e.Host, "--port=" + port, "--user=" + e.User, "--protocol=TCP", "--ssl-mode=VERIFY_IDENTITY", "--enable-cleartext-plugin"}
		if caFile != "" {
			args = append(args, "--ssl-ca="+caFile)
		}
		args = append(args, e.Database)
		extra = []string{"MYSQL_PWD=" + token, "MYSQL_HISTFILE=" + os.DevNull}
	}
	cmd := exec.CommandContext(ctx, e.Binary, args...)
	cmd.Env = append(environ, extra...)
	return cmd
}

var dbCmd = &cobra.Command{
	Use:   "db",
	Short: "Open the databases you may use with your own client, through a Telara connector",
}

func dbResources(ctx context.Context) ([]connectorResource, string, error) {
	token, err := auth.LoadToken(prefs.APIURL)
	if err != nil {
		return nil, "", errors.New("not signed in; run: telara login")
	}
	resources, err := listConnectorResources(ctx, prefs.APIURL, token)
	return resources, token, err
}

func writeConnections(out io.Writer, resources []connectorResource) error {
	w := tabwriter.NewWriter(out, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "CONNECTION\tTYPE\tCONNECTOR\tREAD\tWRITE\tSCHEMA\tADMIN")
	for _, r := range resources {
		if r.Unsupported != "" {
			fmt.Fprintf(w, "%s\t%s\t%s\tno native client: %s\n", r.Name, r.Technology, r.ConnectorName, r.Unsupported)
			continue
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.Name, r.Technology, r.ConnectorName,
			r.Classes["read"], r.Classes["write"], r.Classes["schema"], r.Classes["admin"])
	}
	return w.Flush()
}

var dbListCmd = &cobra.Command{
	Use:   "list",
	Short: "List the connections your policy opens",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		resources, _, err := dbResources(cmd.Context())
		if err != nil {
			return err
		}
		return writeConnections(cmd.OutOrStdout(), resources)
	},
}

func dbEndpointFor(ctx context.Context, name string) (connectorResource, dbEndpoint, string, error) {
	resources, token, err := dbResources(ctx)
	if err != nil {
		return connectorResource{}, dbEndpoint{}, "", err
	}
	r, err := pickConnection(resources, name, dbConnectorName)
	if err != nil {
		return r, dbEndpoint{}, "", err
	}
	e, err := endpointOf(r, dbHost, dbDatabase)
	return r, e, token, err
}

var dbConnectCmd = &cobra.Command{
	Use:   "connect <connection>",
	Short: "Start psql or mysql against a connection",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		r, e, token, err := dbEndpointFor(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		if _, err := exec.LookPath(e.Binary); err != nil {
			return fmt.Errorf("%s is not installed or not on PATH", e.Binary)
		}
		child := clientCommand(cmd.Context(), e, r.Engine, token, caCertPath, os.Environ())
		child.Stdin, child.Stdout, child.Stderr = os.Stdin, os.Stdout, os.Stderr
		return child.Run()
	},
}

var dbURLCmd = &cobra.Command{
	Use:   "url <connection>",
	Short: "Print where your own database client connects",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		_, e, _, err := dbEndpointFor(cmd.Context(), args[0])
		if err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "host: %s\nport: %d\ndatabase: %s\nuser: %s\naddress: %s\n",
			e.Host, e.Port, e.Database, e.User, net.JoinHostPort(e.Host, strconv.Itoa(e.Port)))
		return nil
	},
}

func init() {
	for _, c := range []*cobra.Command{dbConnectCmd, dbURLCmd} {
		c.Flags().StringVar(&dbConnectorName, "connector", "", "connector that serves the connection")
		c.Flags().StringVar(&dbHost, "host", "", "connector hostname to connect to")
		c.Flags().StringVar(&dbDatabase, "database", "", "database name, when the connection serves any")
	}
	dbCmd.AddCommand(dbListCmd, dbConnectCmd, dbURLCmd)
	rootCmd.AddCommand(dbCmd)
}
