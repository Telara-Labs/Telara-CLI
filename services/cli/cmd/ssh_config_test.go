package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/capture/listeners"
)

func TestSSHConfig(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config")
	own := "Host mine\n    User ada\n"
	if err := os.WriteFile(configPath, []byte(own), 0o600); err != nil {
		t.Fatal(err)
	}
	entry := listeners.SSHEntry{Name: "build", Hosts: []string{"build.internal"}, ProxyCommand: "telara ssh proxy --connector edge:22"}
	for range 2 {
		if err := listeners.AddSSHHost(dir, entry); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(got), "Include telara/*.conf") != 1 || !strings.HasSuffix(string(got), own) {
		t.Fatal(string(got))
	}
	err = listeners.AddSSHHost(dir, listeners.SSHEntry{Name: "other", Hosts: []string{"mine"}, ProxyCommand: "x"})
	if err == nil || !strings.HasPrefix(sshConfigError(err).Error(), "ssh configuration conflict") {
		t.Fatal(err)
	}
}
