package cmd

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestGcloudConfigure_TokenFileAndOverride(t *testing.T) {
	gcloud, telara := t.TempDir(), t.TempDir()
	r := connectorResource{Engine: "http", Technology: "bigquery"}
	name, err := writeGcloudConfiguration(gcloud, telara, r, "Warehouse", "https://c.test:443", "tok", "/ca.pem")
	if err != nil || name != "telara-warehouse" {
		t.Fatal(name, err)
	}
	config, err := os.ReadFile(filepath.Join(gcloud, "configurations", "config_"+name))
	if err != nil || !strings.Contains(string(config), "bigquery = https://c.test:443/bigquery/v2/") || strings.Contains(string(config), "tok\n") {
		t.Fatal(string(config), err)
	}
	info, err := os.Stat(filepath.Join(telara, "gcloud", name+".token"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal(info, err)
	}
	if _, err := writeGcloudConfiguration(gcloud, telara, connectorResource{Technology: "s3"}, "files", "https://c", "tok", ""); err == nil {
		t.Fatal("an unserved technology was configured")
	}
}

func TestBigQueryCommand_TokenOnlyInEnvironment(t *testing.T) {
	cmd := &cobra.Command{}
	cmd.SetContext(context.Background())
	child := bigqueryCommand(cmd, "https://c.test:443", "tok", "/ca.pem", []string{"query", "select 1"}, []string{"PATH=/bin"})
	if strings.Contains(strings.Join(child.Args, " "), "tok") || !slices.Contains(child.Env, "CLOUDSDK_AUTH_ACCESS_TOKEN=tok") || !slices.Contains(child.Args, "--api=https://c.test:443") {
		t.Fatal(child.Args, child.Env)
	}
}
