package cmd

import (
	"testing"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/auth"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/config"
)

// TestCaptureLaptopConfig_WiresAPIURLAndStoredKey proves the real command
// construction hands the configured API URL and the stored MCP key to the
// proxy, instead of leaving them unset. A missing key stays empty and is
// not an error, so the proxy still listens.
func TestCaptureLaptopConfig_WiresAPIURLAndStoredKey(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	previous := prefs
	defer func() { prefs = previous }()
	prefs = &config.Prefs{APIURL: "https://capture-wiring.example.test"}

	cfg, err := captureLaptopConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.APIURL != "https://capture-wiring.example.test" {
		t.Fatalf("API URL %q", cfg.APIURL)
	}
	if cfg.MCPKey != "" {
		t.Fatalf("missing key became %q", cfg.MCPKey)
	}
	if cfg.InstallationKey == "" {
		t.Fatal("installation key was not wired")
	}
	if cfg.ReportUpload == nil {
		t.Fatal("report upload was not wired")
	}

	if err := auth.SaveMCPKey(cfg.APIURL, "stored-key-123"); err != nil {
		t.Fatal(err)
	}
	cfg, err = captureLaptopConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MCPKey != "stored-key-123" {
		t.Fatalf("MCP key %q", cfg.MCPKey)
	}
}

func TestCaptureRunConfigHasTerminatorAndRoots(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cfg, err := captureLaptopConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Intercept == nil || cfg.TrustRoots == nil {
		t.Fatal("the run command must start with the terminator and trust roots")
	}
}
