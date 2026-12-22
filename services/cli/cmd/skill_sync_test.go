package cmd

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/api"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/skillshare"
)

type fakeAssignments struct {
	assigned []api.SkillAssignment
	skills   map[string]*api.SharedSkillDetail
	states   []api.SkillAssignmentState
}

func (f *fakeAssignments) ListMySkillAssignments(context.Context) ([]api.SkillAssignment, error) {
	return f.assigned, nil
}

func (f *fakeAssignments) GetSharedSkill(_ context.Context, id string) (*api.SharedSkillDetail, error) {
	return f.skills[id], nil
}

func (f *fakeAssignments) ListDeniedSkills(context.Context) ([]skillshare.DeniedSkill, error) {
	return nil, nil
}

func (f *fakeAssignments) ReportSkillAssignmentStates(_ context.Context, _ string, states []api.SkillAssignmentState) error {
	f.states = states
	return nil
}

func TestSkillSyncInstallsUpdatesAndRemovesWithoutLosingLocalEdits(t *testing.T) {
	home, root := t.TempDir(), t.TempDir()
	targets := []installTarget{{client: "claude-code", dir: root}}
	registry := &fakeAssignments{skills: map[string]*api.SharedSkillDetail{}}
	release := func(id, name, body string) {
		detail := &api.SharedSkillDetail{}
		detail.Name, detail.Body, detail.ContentHash = name, body, skillshare.ContentHash(body)
		registry.skills[id] = detail
		registry.assigned = []api.SkillAssignment{{ItemType: "skill", ItemID: id, Name: name, ContentHash: detail.ContentHash}}
	}
	path := filepath.Join(root, "deploy", "SKILL.md")

	release("one", "deploy", "first version\n")
	require.NoError(t, syncAssignedSkills(t.Context(), registry, home, targets))
	require.Equal(t, "delivered", registry.states[0].State)

	release("one", "deploy", "second version\n")
	require.NoError(t, syncAssignedSkills(t.Context(), registry, home, targets))
	body, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "second version\n", string(body))

	require.NoError(t, os.WriteFile(path, []byte("my edit\n"), 0o600))
	release("one", "deploy", "third version\n")
	require.Error(t, syncAssignedSkills(t.Context(), registry, home, targets))
	require.Equal(t, "conflict", registry.states[0].State)

	registry.assigned = nil
	require.NoError(t, syncAssignedSkills(t.Context(), registry, home, targets))
	require.FileExists(t, path)

	release("two", "review", "review steps\n")
	require.NoError(t, syncAssignedSkills(t.Context(), registry, home, targets))
	registry.assigned = nil
	require.NoError(t, syncAssignedSkills(t.Context(), registry, home, targets))
	require.NoDirExists(t, filepath.Join(root, "review"))
}
