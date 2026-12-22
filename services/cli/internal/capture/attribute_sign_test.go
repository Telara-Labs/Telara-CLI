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

func TestCodesign_PlatformAndAdHocBinaries(t *testing.T) {
	platform := identityFromCodesign("Identifier=com.apple.curl\nAuthority=Software Signing\nTeamIdentifier=not set\n", "sha256:abc")
	if platform.ProcessIdentity != "apple:com.apple.curl" || platform.Strength != "signed" {
		t.Fatalf("%+v", platform)
	}
	for _, text := range []string{
		"Identifier=a.out\nSignature=adhoc\nTeamIdentifier=not set\n",
		"Identifier=a.out\nTeamIdentifier=not set\n",
	} {
		got := identityFromCodesign(text, "sha256:abc")
		if got.ProcessIdentity != "sha256:abc" || got.ProcessKind != "unsigned" {
			t.Fatalf("%+v", got)
		}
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
