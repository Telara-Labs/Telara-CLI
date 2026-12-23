package cmd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/api"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/skillshare"
)

// TENG-2760. `telara scan` quarantines the exact bytes an administrator withdrew, and
// `telara skill install` used to put them straight back into the load path. These drive
// the real install code and the real WriteSkill into temporary target directories, with a
// fake registry that returns a chosen withdrawn list. They read no environment value and
// touch no real home directory. The full install, withdraw, scan, reinstall sequence runs
// in the isolated container fixture, not here.

type fakeDenied struct {
	list []skillshare.DeniedSkill
	err  error
}

func (f fakeDenied) ListDeniedSkills(context.Context) ([]skillshare.DeniedSkill, error) {
	return f.list, f.err
}

const admissionBody = "---\nname: pgv2-admission\ndescription: synthetic withdrawn skill\n---\n\nSynthetic harmless marker.\n"

func admissionDetail(body string) *api.SharedSkillDetail {
	d := &api.SharedSkillDetail{Body: body}
	d.Name = "pgv2-admission"
	d.ContentHash = skillshare.ContentHash(body)
	return d
}

func skillFile(dir string) string { return filepath.Join(dir, "pgv2-admission", "SKILL.md") }

func TestInstallRefusesTheExactBytesAnAdministratorWithdrew(t *testing.T) {
	dir := t.TempDir()
	detail := admissionDetail(admissionBody)
	denied := fakeDenied{list: []skillshare.DeniedSkill{{ContentHash: detail.ContentHash, Reason: "synthetic removal"}}}

	for _, force := range []bool{false, true} {
		err := installSharedSkill(context.Background(), denied, detail, []installTarget{{client: "claude-code", dir: dir}}, force, false)
		var refused *skillshare.ErrInstallDenied
		if !errors.As(err, &refused) {
			t.Fatalf("force=%t: want a refusal for withdrawn bytes, got %v", force, err)
		}
		if _, statErr := os.Stat(skillFile(dir)); !os.IsNotExist(statErr) {
			t.Fatalf("force=%t: nothing may be written for withdrawn bytes", force)
		}
	}
}

func TestInstallDryRunDoesNotPromiseAWithdrawnInstall(t *testing.T) {
	dir := t.TempDir()
	detail := admissionDetail(admissionBody)
	denied := fakeDenied{list: []skillshare.DeniedSkill{{ContentHash: detail.ContentHash}}}
	if err := installSharedSkill(context.Background(), denied, detail, []installTarget{{client: "claude-code", dir: dir}}, false, true); err == nil {
		t.Fatal("a dry run of withdrawn bytes must be refused too")
	}
}

func TestInstallFailsClosedWhenTheWithdrawnListCannotBeRead(t *testing.T) {
	dir := t.TempDir()
	detail := admissionDetail(admissionBody)
	err := installSharedSkill(context.Background(), fakeDenied{err: errors.New("connection refused")}, detail, []installTarget{{client: "claude-code", dir: dir}}, true, false)
	if err == nil || !strings.Contains(err.Error(), "nothing was installed") {
		t.Fatalf("an unreadable withdrawn list must stop the install and say so: %v", err)
	}
	if _, statErr := os.Stat(skillFile(dir)); !os.IsNotExist(statErr) {
		t.Fatal("nothing may be written when the withdrawn list cannot be confirmed")
	}
}

func TestInstallStillInstallsWhatWasNeverWithdrawnAndWhatWasLifted(t *testing.T) {
	detail := admissionDetail(admissionBody)
	for name, list := range map[string][]skillshare.DeniedSkill{
		"never withdrawn":                        nil,
		"another skill's bytes were withdrawn":   {{ContentHash: skillshare.ContentHash("something else")}},
		"the withdrawal was lifted (not listed)": {},
		"the same name but different bytes":      {{ContentHash: skillshare.ContentHash(admissionBody + "x"), SkillName: "pgv2-admission"}},
	} {
		dir := t.TempDir()
		if err := installSharedSkill(context.Background(), fakeDenied{list: list}, detail, []installTarget{{client: "claude-code", dir: dir}}, false, false); err != nil {
			t.Fatalf("%s: install must work: %v", name, err)
		}
		got, err := os.ReadFile(skillFile(dir))
		if err != nil || string(got) != admissionBody {
			t.Fatalf("%s: the installed bytes must be exact: %v", name, err)
		}
	}
}

type fakeBundles struct {
	fakeDenied
	bundles []api.BundleSummary
	details map[string]*api.SharedSkillDetail
}

func (f fakeBundles) ListBundles(context.Context) ([]api.BundleSummary, error) { return f.bundles, nil }

func (f fakeBundles) ExportBundle(context.Context, string) ([]api.BundleFile, error) { return nil, nil }

func (f fakeBundles) GetSharedSkill(_ context.Context, id string) (*api.SharedSkillDetail, error) {
	detail, found := f.details[id]
	if !found {
		return nil, errors.New("not found")
	}
	return detail, nil
}

func TestBundleSkillsInstallsOnlyACompleteBundle(t *testing.T) {
	body := "# Synthetic\n"
	hash := skillshare.ContentHash(body)
	named := &api.SharedSkillDetail{}
	named.Name = "synthetic"
	registry := fakeBundles{details: map[string]*api.SharedSkillDetail{"s1": named}}
	export := func(manifest string, extra ...api.BundleFile) []api.BundleFile {
		return append([]api.BundleFile{{Path: "bundle.json", Content: []byte(manifest)}, {Path: "skills/s1/SKILL.md", Content: []byte(body)}}, extra...)
	}
	complete := `{"name":"b","version":1,"items":[{"type":"skill","ref":"s1","hash":"` + hash + `"},{"type":"connector","ref":"c"}],"folders":{"skill:s1":"skills/s1"}}`

	_, skills, _, err := bundleSkills(context.Background(), registry, export(complete))
	if err != nil || len(skills) != 1 || skills[0].Name != "synthetic" || skills[0].ContentHash != hash {
		t.Fatalf("complete bundle: skills=%v err=%v", skills, err)
	}
	for name, files := range map[string][]api.BundleFile{
		"hidden item":   export(`{"hidden_item_count":1}`),
		"withheld item": export(`{"withheld":{"skill:s1":"revoked"}}`),
		"primitive":     export(`{"items":[{"type":"primitive","ref":"s1"}]}`),
		"wrong hash":    export(strings.Replace(complete, hash, "sha256:0", 1)),
		"unlisted file": export(complete, api.BundleFile{Path: "skills/other/SKILL.md", Content: []byte("x")}),
		"no manifest":   {{Path: "skills/s1/SKILL.md", Content: []byte(body)}},
	} {
		if _, skills, _, err := bundleSkills(context.Background(), registry, files); err == nil || len(skills) != 0 {
			t.Fatalf("%s: skills=%v err=%v", name, skills, err)
		}
	}
}

func TestBundleSkillsKeepTheExportedExecutableFlag(t *testing.T) {
	body := "# Synthetic\n"
	hash := skillshare.ContentHash(body)
	named := &api.SharedSkillDetail{TreeHash: "sha256:released"}
	named.Name = "synthetic"
	named.Files = []skillshare.File{{Path: "SKILL.md", Content: []byte(body)}, {Path: "run.sh", Content: []byte("x"), Executable: true}}
	registry := fakeBundles{details: map[string]*api.SharedSkillDetail{"s1": named}}
	manifest := []byte(`{"name":"b","version":1,"items":[{"type":"skill","ref":"s1","hash":"` + hash + `"}],"folders":{"skill:s1":"skills/s1"}}`)
	for _, executable := range []bool{true, false} {
		_, skills, released, err := bundleSkills(context.Background(), registry, []api.BundleFile{
			{Path: "bundle.json", Content: manifest},
			{Path: "skills/s1/SKILL.md", Content: []byte(body)},
			{Path: "skills/s1/run.sh", Content: []byte("x"), Executable: executable},
		})
		if err != nil || len(skills) != 1 || len(skills[0].Files) != 2 {
			t.Fatalf("executable=%v: skills=%v err=%v", executable, skills, err)
		}
		for _, file := range skills[0].Files {
			if file.Path == "run.sh" && file.Executable != executable {
				t.Fatalf("executable=%v: run.sh installed with %v", executable, file.Executable)
			}
		}
		if len(released) != 1 || released[0].hash != "sha256:released" {
			t.Fatalf("executable=%v: released tree hash was not kept for the deny check: %v", executable, released)
		}
	}
}

func TestResolveBundleIDRefusesAnAbsentOrAmbiguousName(t *testing.T) {
	registry := fakeBundles{bundles: []api.BundleSummary{
		{ID: "one", Name: "a", ReleasedVersion: 1},
		{ID: "two", Name: "b", ReleasedVersion: 1},
		{ID: "three", Name: "b", ReleasedVersion: 2},
		{ID: "four", Name: "c", ReleasedVersion: 1, Revoked: true},
	}}
	if id, err := resolveBundleID(context.Background(), registry, "a"); err != nil || id != "one" {
		t.Fatalf("id=%q err=%v", id, err)
	}
	for _, name := range []string{"b", "c", "d"} {
		if _, err := resolveBundleID(context.Background(), registry, name); err == nil {
			t.Fatalf("%s resolved", name)
		}
	}
}
