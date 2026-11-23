package mcpquarantine

import (
	"bytes"
	"strings"
	"testing"
)

func TestTOMLServerEditsRestoreMultipleInEitherOrder(t *testing.T) {
	body := []byte("title='kept'\n[mcp_servers.alpha]\ncommand='a'\n[mcp_servers.alpha.env]\nTOKEN='secret'\n[mcp_servers.beta]\ncommand='b'\n[other]\nx=1\n")
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	first, alpha, err := tomlRemoveServer(body, "mcp_servers", "alpha", a)
	if err != nil {
		t.Fatal(err)
	}
	second, beta, err := tomlRemoveServer(first, "mcp_servers", "beta", b)
	if err != nil {
		t.Fatal(err)
	}
	for _, order := range []bool{false, true} {
		data := bytes.Clone(second)
		if order {
			data, err = tomlRestoreServer(data, "mcp_servers", "beta", b, beta)
			if err == nil {
				data, err = tomlRestoreServer(data, "mcp_servers", "alpha", a, alpha)
			}
		} else {
			data, err = tomlRestoreServer(data, "mcp_servers", "alpha", a, alpha)
			if err == nil {
				data, err = tomlRestoreServer(data, "mcp_servers", "beta", b, beta)
			}
		}
		if err != nil || !bytes.Equal(data, body) {
			t.Fatalf("order=%t result=%q err=%v", order, data, err)
		}
	}
}

func TestTOMLRestoreSoleServer(t *testing.T) {
	body := []byte("[mcp_servers.alpha]\ncommand='a'\n")
	token := strings.Repeat("c", 64)
	removed, member, err := tomlRemoveServer(body, "mcp_servers", "alpha", token)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := tomlRestoreServer(removed, "mcp_servers", "alpha", token, member)
	if err != nil || !bytes.Equal(restored, body) {
		t.Fatalf("restored=%q err=%v", restored, err)
	}
}

func TestTOMLQuarantineLeavesTrailingCommentsInPlace(t *testing.T) {
	for _, body := range []string{
		"[mcp_servers.alpha]\ncommand='a'\n\n# settings for another component\n[other]\nx=1\n",
		"[mcp_servers.alpha]\r\ncommand='a'\r\n\r\n# keep this note\r\n",
		"[mcp_servers.alpha]\ncommand='a'\n# final note",
	} {
		token := strings.Repeat("d", 64)
		removed, member, err := tomlRemoveServer([]byte(body), "mcp_servers", "alpha", token)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(member, []byte("# settings")) || bytes.Contains(member, []byte("# keep")) || bytes.Contains(member, []byte("# final")) {
			t.Fatalf("removed unrelated comment: %q", member)
		}
		if !bytes.Contains(removed, []byte("# ")) {
			t.Fatalf("lost comment: %q", removed)
		}
		restored, err := tomlRestoreServer(removed, "mcp_servers", "alpha", token, member)
		if err != nil || !bytes.Equal(restored, []byte(body)) {
			t.Fatalf("restored %q err=%v", restored, err)
		}
	}
}

func TestTOMLRestoreRefusesConflictAndKeepsUnrelatedEdits(t *testing.T) {
	body := []byte("title='old'\n[mcp_servers.alpha]\ncommand='a'\n[other]\nx=1\n")
	token := strings.Repeat("a", 64)
	removed, member, err := tomlRemoveServer(body, "mcp_servers", "alpha", token)
	if err != nil {
		t.Fatal(err)
	}
	changed := bytes.Replace(removed, []byte("title='old'"), []byte("title='new'"), 1)
	restored, err := tomlRestoreServer(changed, "mcp_servers", "alpha", token, member)
	if err != nil || !bytes.Equal(restored, bytes.Replace(body, []byte("title='old'"), []byte("title='new'"), 1)) {
		t.Fatalf("restore %q: %v", restored, err)
	}
	for _, altered := range [][]byte{
		bytes.ReplaceAll(removed, []byte("telara-quarantine"), []byte("changed")),
		append(bytes.Clone(removed), []byte("# telara-quarantine:"+token+"\n")...),
		append(bytes.Clone(removed), []byte("[mcp_servers.alpha]\ncommand='new'\n")...),
	} {
		if _, err := tomlRestoreServer(altered, "mcp_servers", "alpha", token, member); err == nil {
			t.Fatalf("accepted conflict %q", altered)
		}
	}
	if _, err := tomlRestoreServer(removed, "mcp_servers", "alpha", token, append(member, []byte("[unrelated]\nx=2\n")...)); err == nil {
		t.Fatal("accepted unrelated saved values")
	}
}
