//go:build acceptancev2

package skillshare

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

const crossMountFixtureBody = "synthetic C29 cross-mount quarantine fixture\n"

func TestQuarantineSkillDirAcrossProjectAndHomeMountsReportsEXDEV(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the isolated-container filesystem contract is Linux-specific")
	}

	const projectRoot = "/workspace/.claude/skills"
	const homeDir = "/root"
	const skillName = "c29-cross-mount-fixture"
	from := filepath.Join(projectRoot, skillName)
	loadPath := filepath.Join(from, "SKILL.md")
	quarantineRoot := QuarantineRoot(homeDir)
	telaraHome := filepath.Join(homeDir, ".telara")

	if _, err := os.Lstat(telaraHome); !os.IsNotExist(err) {
		t.Fatalf("isolated home fixture path must begin absent, got stat error %v", err)
	}
	if _, err := os.Lstat(from); !os.IsNotExist(err) {
		t.Fatalf("exact synthetic project skill path must begin absent, got stat error %v", err)
	}
	t.Cleanup(func() {
		entries, readErr := os.ReadDir(quarantineRoot)
		if readErr == nil {
			for _, entry := range entries {
				if !entry.IsDir() || !strings.HasPrefix(entry.Name(), skillName+"-") {
					continue
				}
				qdir := filepath.Join(quarantineRoot, entry.Name())
				movedPath := filepath.Join(qdir, "SKILL.md")
				raw, fileErr := os.ReadFile(movedPath)
				if fileErr == nil && ContentHash(string(raw)) == ContentHash(crossMountFixtureBody) {
					if _, statErr := os.Lstat(loadPath); os.IsNotExist(statErr) {
						if mkdirErr := os.MkdirAll(from, 0o700); mkdirErr == nil {
							if writeErr := os.WriteFile(loadPath, raw, 0o600); writeErr != nil {
								t.Errorf("restore exact synthetic source fixture: %v", writeErr)
							}
						} else {
							t.Errorf("recreate exact synthetic source directory: %v", mkdirErr)
						}
					}
				}
				if removeErr := os.RemoveAll(qdir); removeErr != nil {
					t.Errorf("remove exact synthetic quarantine artifact: %v", removeErr)
				}
			}
		} else if !os.IsNotExist(readErr) {
			t.Errorf("inspect exact synthetic quarantine root during cleanup: %v", readErr)
		}
		if err := os.RemoveAll(from); err != nil {
			t.Errorf("remove exact synthetic source fixture: %v", err)
		}
		if err := os.RemoveAll(telaraHome); err != nil && !os.IsNotExist(err) {
			t.Errorf("remove isolated synthetic Telara home: %v", err)
		}
	})

	if err := os.MkdirAll(projectRoot, 0o700); err != nil {
		t.Fatalf("create exact project mount fixture: %v", err)
	}
	if err := os.MkdirAll(from, 0o700); err != nil {
		t.Fatalf("create exact synthetic skill directory: %v", err)
	}
	if err := os.WriteFile(loadPath, []byte(crossMountFixtureBody), 0o600); err != nil {
		t.Fatalf("write synthetic skill fixture: %v", err)
	}

	rootInfo, err := os.Stat(projectRoot)
	if err != nil {
		t.Fatalf("stat project mount: %v", err)
	}
	homeInfo, err := os.Stat(homeDir)
	if err != nil {
		t.Fatalf("stat normal home mount: %v", err)
	}
	rootStat, ok := rootInfo.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("project mount did not expose Linux device metadata")
	}
	homeStat, ok := homeInfo.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("normal home mount did not expose Linux device metadata")
	}
	if rootStat.Dev == homeStat.Dev {
		t.Fatalf("fixture mounts are not distinct filesystems: project_dev=%d home_dev=%d", rootStat.Dev, homeStat.Dev)
	}

	entry := DeniedSkill{ContentHash: ContentHash(crossMountFixtureBody), SkillName: skillName}
	action, quarantineErr := quarantineSkillDir(homeDir, projectRoot, from, entry)
	if !errors.Is(quarantineErr, syscall.EXDEV) {
		t.Fatalf("expected cross-device rename EXDEV, got action_present=%t error=%v", action != nil, quarantineErr)
	}
	if action != nil {
		t.Fatalf("cross-device rename failure must not report an action: %+v", action)
	}

	installed, err := os.ReadFile(loadPath)
	if err != nil {
		t.Fatalf("source skill must remain after failed cross-device move: %v", err)
	}
	if ContentHash(string(installed)) != entry.ContentHash {
		t.Fatalf("source skill hash changed after failed cross-device move")
	}
	entries, err := os.ReadDir(quarantineRoot)
	if err != nil {
		t.Fatalf("quarantine root created before rename must be inspectable: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("failed rename must not leave quarantine artifacts, found %d entries", len(entries))
	}
	t.Logf("C29_CROSS_MOUNT_PROBE errno=EXDEV source_preserved=true source_hash=%s destination_entries=0 project_device=%d home_device=%d body_logged=false", entry.ContentHash, rootStat.Dev, homeStat.Dev)
}
