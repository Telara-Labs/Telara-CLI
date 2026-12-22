package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKubernetesConfig(t *testing.T) {
	dir := t.TempDir()
	config, state := filepath.Join(dir, "config"), filepath.Join(dir, "state", "k.json")
	existing := "apiVersion: v1\nkind: Config\ncurrent-context: mine\nclusters:\n- name: mine\n  cluster: {server: https://mine.example}\nusers:\n- name: mine\n  user: {}\ncontexts:\n- name: mine\n  context: {cluster: mine, user: mine}\n"
	if err := os.WriteFile(config, []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}
	read := func() string {
		raw, err := os.ReadFile(config)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	r := connectorResource{Engine: "kubernetes", Name: "prod", ConnectorName: "edge", Hosts: []string{"edge.example"}, Port: 6443, Selector: "api.cluster.internal"}
	k, err := kubeContextFor(r, "", "/usr/local/bin/telara", "")
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := loginKubernetes(config, state, k); err != nil {
			t.Fatal(err)
		}
	}
	got := read()
	for _, want := range []string{"tls-server-name: api.cluster.internal", "https://edge.example:6443", "current-context: " + k.Name, "client.authentication.k8s.io/v1", "https://mine.example"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in\n%s", want, got)
		}
	}
	if strings.Count(got, "name: "+k.Name) != 3 || strings.Contains(got, "token:") {
		t.Fatal(got)
	}

	other := k
	other.Server = "https://elsewhere.example:6443"
	if err := loginKubernetes(config, state, other); err == nil || !strings.Contains(err.Error(), "configuration conflict") {
		t.Fatal("a different entry was overwritten", err)
	}

	if err := logoutKubernetes(config, state); err != nil {
		t.Fatal(err)
	}
	got = read()
	if strings.Contains(got, k.Name) || !strings.Contains(got, "current-context: mine") || !strings.Contains(got, "https://mine.example") {
		t.Fatal(got)
	}

	var out bytes.Buffer
	if err := execCredential(&out, "tok"); err != nil || !strings.Contains(out.String(), `"kind":"ExecCredential"`) {
		t.Fatal(out.String(), err)
	}
	if _, err := kubeContextFor(connectorResource{Engine: "postgres", Name: "db"}, "", "telara", ""); err == nil || !strings.Contains(err.Error(), "resource unavailable") {
		t.Fatal(err)
	}
}
