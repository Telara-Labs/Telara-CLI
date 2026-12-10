package capture

import (
	"os"
	"strings"
	"testing"
)

func TestCodesign_SignedIdentity(t *testing.T) {
	got := identityFromCodesign("Identifier=com.anthropic.claude\nTeamIdentifier=TEAM123\n", "sha256:abc")
	if got.ProcessIdentity != "TEAM123:com.anthropic.claude" || got.Strength != "signed" || got.ProcessKind != "signed" {
		t.Fatalf("%+v", got)
	}
}

func TestCodesign_UnsignedUsesHash(t *testing.T) {
	got := identityFromCodesign("code object is not signed at all\n", "sha256:abc")
	if got.ProcessIdentity != "sha256:abc" || got.ProcessKind != "unsigned" || got.Strength != "path_hash" {
		t.Fatalf("%+v", got)
	}
}

func TestCodesign_MissingFieldsKeepTheHash(t *testing.T) {
	got := identityFromCodesign("Identifier=only.one\n", "sha256:abc")
	if got.ProcessIdentity != "sha256:abc" || got.Strength != StrengthUnknown {
		t.Fatalf("%+v", got)
	}
}

func TestCodesign_ParserDoesNotExec(t *testing.T) {
	body, err := os.ReadFile("attribute_sign.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "exec.Command") || strings.Contains(string(body), "\"os/exec\"") {
		t.Fatal("the signature parser must not run a command")
	}
}
