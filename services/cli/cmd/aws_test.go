package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAwsConfigure_Idempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(path, []byte("[default]\nregion = eu-west-1\n\n[profile telara-files]\nregion = old\n\n[profile other]\noutput = json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := connectorResource{Engine: "http", Technology: "s3", Region: "us-east-1", ConnectorName: "edge"}
	var first []byte
	for i := range 2 {
		if _, err := writeAWSProfile(path, "/usr/local/bin/telara", r, "files", "https://c.test:443", ""); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = got
			continue
		}
		if string(got) != string(first) {
			t.Fatalf("a second run changed the file\n%s", got)
		}
	}
	text := string(first)
	for _, want := range []string{"[default]\nregion = eu-west-1", "[profile other]\noutput = json", "endpoint_url = https://c.test:443",
		`credential_process = "/usr/local/bin/telara" aws credentials files --connector "edge"`, "region = us-east-1"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
	if strings.Contains(text, "region = old") || strings.Count(text, "[profile telara-files]") != 1 {
		t.Fatal(text)
	}
	if _, err := writeAWSProfile(path, "telara", connectorResource{Engine: "postgres"}, "db", "https://c", ""); err == nil {
		t.Fatal("a database connection got an AWS profile")
	}
}
