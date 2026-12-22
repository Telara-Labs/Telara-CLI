package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/capture/listeners"
)

func TestConnectTargets(t *testing.T) {
	token := func() (string, error) { return testDBToken, nil }
	orders := connectorResource{Name: "orders", Engine: "postgres", Technology: "postgresql", Port: 5432,
		Selector: "app@orders", Hosts: []string{"pg.acme.test"}}
	name, account := splitAccount("orders@readonly")
	if name != "orders" || account != "readonly" {
		t.Fatalf("split %q %q", name, account)
	}
	got, err := listenerTarget(orders, account, "", "", "", token)
	if err != nil {
		t.Fatal(err)
	}
	if got.Address != "pg.acme.test:5432" || got.Selector != "app@orders" || got.Account != "readonly" {
		t.Fatalf("target %+v", got)
	}
	if _, err := listenerTarget(orders, "", "", "other", "", token); err == nil {
		t.Fatal("another database must be refused")
	}
	_, err = listenerTarget(connectorResource{Name: "c", Engine: "redis", Technology: "redis", Hosts: []string{"h"}}, "", "", "", "", token)
	if err == nil || !strings.Contains(err.Error(), "redis") {
		t.Fatalf("an unsupported technology must be refused by name, got %v", err)
	}
	if defaultPort(orders) != listeners.PostgresPort {
		t.Fatal("postgres default port")
	}
}

func TestDisconnectStopsRunningListener(t *testing.T) {
	dir := t.TempDir()
	stopped := make(chan struct{})
	release, err := claimConnection(dir, localName("orders"), "127.0.0.1:6432", func() { close(stopped) })
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if _, err := claimConnection(dir, localName("orders"), "127.0.0.1:6433", func() {}); err == nil {
		t.Fatal("a second connection of the same name must be refused")
	}
	var out strings.Builder
	if err := disconnect(&out, dir, "orders"); err != nil {
		t.Fatal(err)
	}
	<-stopped
	if err := disconnect(&out, dir, "absent"); err == nil {
		t.Fatal("disconnecting what is not connected must fail")
	}
}

func TestSSHConfigIncludeReversible(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "config")
	original := "Host bastion\n    User ops\n"
	if err := os.WriteFile(config, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	entry := listeners.SSHEntry{Name: "telara-web", Hosts: []string{"web.internal"}, ProxyCommand: "telara ssh proxy --connector c:22"}
	if err := listeners.AddSSHHost(dir, entry); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(config)
	if !strings.HasPrefix(string(got), "Include telara/*.conf\n") || !strings.HasSuffix(string(got), original) {
		t.Fatalf("config %q", got)
	}
	if err := listeners.AddSSHHost(dir, listeners.SSHEntry{Name: "telara-b", Hosts: []string{"bastion"}, ProxyCommand: "x"}); err == nil {
		t.Fatal("a configured host must not be overridden")
	}
	if err := listeners.RemoveSSHHost(dir, "telara-web"); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(config); string(got) != original {
		t.Fatalf("config not restored: %q", got)
	}
}

func TestKubeconfigMerge(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config")
	original := "apiVersion: v1\nkind: Config\ncurrent-context: prod\nclusters:\n    - name: prod\n      cluster:\n        server: https://prod\nusers: []\ncontexts:\n    - name: prod\n      context:\n        cluster: prod\n        user: prod\n"
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := listeners.AddKubeContext(path, "telara-k", "http://127.0.0.1:16443"); err != nil {
		t.Fatal(err)
	}
	merged, _ := os.ReadFile(path)
	for _, want := range []string{"current-context: prod", "server: https://prod", "name: telara-k", "http://127.0.0.1:16443"} {
		if !strings.Contains(string(merged), want) {
			t.Fatalf("missing %q in %s", want, merged)
		}
	}
	if err := listeners.AddKubeContext(path, "prod", "http://127.0.0.1:1"); err == nil {
		t.Fatal("an existing entry must not be overwritten")
	}
	if err := listeners.RemoveKubeContext(path, "telara-k", "http://127.0.0.1:16443"); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); strings.Contains(string(got), "telara-k") || !strings.Contains(string(got), "server: https://prod") {
		t.Fatalf("not restored: %s", got)
	}
}
