package clicontext

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TENG-4300 PL-54.
func TestResolvePriorityFlagThenEnvThenPrefs(t *testing.T) {
	t.Setenv("TELARA_CONTEXT", "")
	if got := Resolve("", ""); got != "" {
		t.Fatalf("nothing set must be empty, got %q", got)
	}
	if got := Resolve("", "prefs"); got != "prefs" {
		t.Fatal(got)
	}
	t.Setenv("TELARA_CONTEXT", "env")
	if got := Resolve("", "prefs"); got != "env" {
		t.Fatal(got)
	}
	if got := Resolve("flag", "prefs"); got != "flag" {
		t.Fatal(got)
	}
}

func newStore(t *testing.T) (*Store, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "nested", "cfg")
	s, err := NewStoreAt(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s, dir
}

func TestStoreCreatesPrivateDirectoryAndListsEmptyWhenNoFile(t *testing.T) {
	s, dir := newStore(t)
	st, err := os.Stat(dir)
	if err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("dir %v %v", st, err)
	}
	got, err := s.List()
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("missing file must be an empty non-nil list, got %v %v", got, err)
	}
}

func TestSaveUpsertsByNameAndNeverPersistsTheRawKey(t *testing.T) {
	s, dir := newStore(t)
	if err := s.Save(Context{Name: "a", ConfigID: "c1", RawKey: "SECRET-RAW-KEY", APIKeyPrefix: "tk_ab"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(Context{Name: "b", ConfigID: "c2"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(Context{Name: "a", ConfigID: "c9"}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "contexts.json"))
	if strings.Contains(string(raw), "SECRET-RAW-KEY") || strings.Contains(string(raw), "raw_key") {
		t.Fatalf("raw key reached disk: %s", raw)
	}
	got, _ := s.List()
	if len(got) != 2 || got[0].Name != "a" || got[0].ConfigID != "c9" || got[1].Name != "b" {
		t.Fatalf("upsert order/contents: %+v", got)
	}
	st, _ := os.Stat(filepath.Join(dir, "contexts.json"))
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("contexts file mode %v", st.Mode().Perm())
	}
	if _, err := os.Stat(filepath.Join(dir, "contexts.json.tmp")); !os.IsNotExist(err) {
		t.Fatal("temp file left behind")
	}
}

func TestGetAndDeleteRefuseUnknownNames(t *testing.T) {
	s, _ := newStore(t)
	_ = s.Save(Context{Name: "a"})
	if c, err := s.Get("a"); err != nil || c.Name != "a" {
		t.Fatal(err)
	}
	if _, err := s.Get("zzz"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatal(err)
	}
	if err := s.Delete("zzz"); err == nil {
		t.Fatal("deleting an unknown context must fail, not report success")
	}
	if err := s.Delete("a"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.List(); len(got) != 0 {
		t.Fatalf("%v", got)
	}
}

func TestCorruptContextsFileIsAnErrorNotAnEmptyList(t *testing.T) {
	s, dir := newStore(t)
	_ = os.WriteFile(filepath.Join(dir, "contexts.json"), []byte("{not json"), 0o600)
	if _, err := s.List(); err == nil || !strings.Contains(err.Error(), "parse contexts file") {
		t.Fatalf("a corrupt file must not read as empty: %v", err)
	}
	if err := s.Save(Context{Name: "x"}); err == nil {
		t.Fatal("saving over a corrupt file must refuse rather than overwrite it")
	}
	if err := s.Delete("x"); err == nil {
		t.Fatal("delete over a corrupt file must fail")
	}
}

func TestSetActiveRequiresAnExistingContextAndKeepsOtherPrefs(t *testing.T) {
	s, dir := newStore(t)
	if err := s.SetActive("ghost"); err == nil {
		t.Fatal("activating an unknown context must fail")
	}
	if _, err := os.Stat(filepath.Join(dir, "config.json")); !os.IsNotExist(err) {
		t.Fatal("a refused activation must not create config.json")
	}
	_ = s.Save(Context{Name: "a"})
	_ = os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"theme":"dark"}`), 0o600)
	if err := s.SetActive("a"); err != nil {
		t.Fatal(err)
	}
	var prefs map[string]any
	raw, _ := os.ReadFile(filepath.Join(dir, "config.json"))
	_ = json.Unmarshal(raw, &prefs)
	if prefs["active_context"] != "a" || prefs["theme"] != "dark" {
		t.Fatalf("%v", prefs)
	}
	_ = os.WriteFile(filepath.Join(dir, "config.json"), []byte("garbage"), 0o600)
	if err := s.SetActive("a"); err == nil || !strings.Contains(err.Error(), "parse prefs file") {
		t.Fatalf("corrupt prefs must be refused: %v", err)
	}
}
