package cmd

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Telara-Labs/vibrations"
	"github.com/spf13/cobra"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/config"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/mcpstdio"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/version"
)

var coordinationCmd = &cobra.Command{
	Use:   "coordination",
	Short: "Presence, claims and channels between agents on this machine",
}

func newCoordinationServeCmd() *cobra.Command {
	var reach, team, workspace, session, dir, endpoint, keyFile string
	var hosted bool
	c := &cobra.Command{
		Use:   "serve",
		Short: "Serve the coordination tools to an MCP client over stdio",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			level := coordination.Reach(reach)
			switch level {
			case coordination.ReachOwn, coordination.ReachTeam, coordination.ReachWorkspace:
			default:
				return fmt.Errorf("reach must be own, team or workspace, not %q", reach)
			}
			if dir == "" {
				base, err := config.ConfigDir()
				if err != nil {
					return err
				}
				dir = coordinationDir(filepath.Join(base, "coordination"))
			}
			if session == "" {
				b := make([]byte, 6)
				if _, err := rand.Read(b); err != nil {
					return err
				}
				session = hex.EncodeToString(b)
			}
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return err
			}
			sealer, err := coordination.LoadKeySealer(filepath.Join(dir, "workspace.key"))
			if err != nil {
				return err
			}
			opts := coordination.Options{
				Path:          filepath.Join(dir, "coordination.db"),
				Policy:        coordination.FixedPolicy{Level: level},
				Sealer:        sealer,
				HotAfterClose: coordination.LocalHotAfterClose,
			}
			if hosted {
				if endpoint == "" {
					endpoint = streamableDefaultMCPURL()
				}
				key, err := resolveMCPKey(cmd)
				if err != nil {
					return err
				}
				shim, err := mcpstdio.New(endpoint, key, version.Version)
				if err != nil {
					return err
				}
				shim.HTTP = mcpstdio.DefaultHTTPClient()
				uplink := newHostedUplink(cmd.Context(), shim)
				defer uplink.Close()
				opts.Uplink, opts.Remote = uplink, uplink
			}
			svc, err := coordination.Open(opts)
			if err != nil {
				return err
			}
			defer svc.Close()
			srv := &coordination.Server{
				Service: svc,
				Auth:    coordinationAuth{LocalAuth: coordination.LocalAuth{Workspace: workspace, Session: session}, team: team},
				Name:    "telara-coordination",
				Version: "0.1.0",
			}
			return srv.Serve(cmd.Context(), cmd.InOrStdin(), cmd.OutOrStdout())
		},
	}
	c.Flags().StringVar(&reach, "reach", "own", "who this session sees, own, team or workspace")
	c.Flags().StringVar(&team, "team", "", "team name of this session")
	c.Flags().StringVar(&workspace, "workspace", "local", "workspace name")
	c.Flags().StringVar(&session, "session", "", "session id, generated when empty")
	c.Flags().StringVar(&dir, "dir", "", "data directory")
	c.Flags().BoolVar(&hosted, "hosted", false, "also reach sessions on other machines through the Telara gateway")
	c.Flags().StringVar(&endpoint, "endpoint", "", "gateway MCP URL used with --hosted")
	c.Flags().StringVar(&keyFile, "key-file", "", "file holding the MCP key used with --hosted")
	return c
}

func coordinationDir(own string) string {
	home, err := os.UserConfigDir()
	if err != nil {
		return own
	}
	standalone := filepath.Join(home, "vibrations")
	if _, err := os.Stat(filepath.Join(own, "coordination.db")); err == nil {
		return own
	}
	if _, err := os.Stat(filepath.Join(standalone, "coordination.db")); err == nil {
		return standalone
	}
	return own
}

type coordinationAuth struct {
	coordination.LocalAuth
	team string
}

func (a coordinationAuth) Identify(ctx context.Context, meta map[string]string) (coordination.Identity, error) {
	id, err := a.LocalAuth.Identify(ctx, meta)
	id.Team = a.team
	return id, err
}

func init() {
	coordinationCmd.AddCommand(newCoordinationServeCmd())
	rootCmd.AddCommand(coordinationCmd)
}
