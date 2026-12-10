package capture

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// UpdatesSentence is the capture status line for updates. This build has no
// updater. The pinned version is shown beside it and is not enforced.
const UpdatesSentence = "updates, brew upgrade telara"

// StatusSnapshot is what capture status reads. It is not the profile the
// proxy enforces.
type StatusSnapshot struct {
	PinnedVersion string   `json:"pinned_version"`
	Closed        []string `json:"closed,omitempty"`
}

// StatusPath is ~/.telara/capture/status.json.
func StatusPath() (string, error) {
	state, err := StatePath()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(state), "status.json"), nil
}

func (p *Proxy) writePinnedVersion(version string) error {
	if p == nil || p.StatusPath == "" {
		return nil
	}
	snap, err := ReadStatus(p.StatusPath)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	snap.PinnedVersion = version
	return writeStatusSnapshot(p.StatusPath, snap)
}

func (p *Proxy) decideOffline(class string, mode FailMode) offlineDecision {
	p.mu.Lock()
	was := p.queue.closed[class]
	decision := p.queue.decide(class, mode, false)
	newly := p.queue.closed[class] && !was
	p.mu.Unlock()
	if newly {
		_ = recordClosedClass(p.StatusPath, class)
	}
	return decision
}

func clearClosedClasses(path string) error {
	if path == "" {
		return nil
	}
	snap, err := ReadStatus(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(snap.Closed) == 0 {
		return nil
	}
	snap.Closed = nil
	return writeStatusSnapshot(path, snap)
}

func recordClosedClass(path, class string) error {
	if path == "" || class == "" {
		return nil
	}
	snap, err := ReadStatus(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	for _, have := range snap.Closed {
		if have == class {
			return nil
		}
	}
	snap.Closed = append(snap.Closed, class)
	return writeStatusSnapshot(path, snap)
}

// ReadStatus reads the snapshot. A missing file is os.ErrNotExist.
func ReadStatus(path string) (StatusSnapshot, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return StatusSnapshot{}, err
	}
	var snap StatusSnapshot
	if err := json.Unmarshal(body, &snap); err != nil {
		return StatusSnapshot{}, fmt.Errorf("capture status is not valid JSON")
	}
	return snap, nil
}

func writeStatusSnapshot(path string, snap StatusSnapshot) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	body, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

// StatusSentences is the status text for a snapshot. An empty pin is shown
// as not set. Nothing in these sentences refuses a version.
func StatusSentences(snap StatusSnapshot) []string {
	pin := strings.TrimSpace(snap.PinnedVersion)
	if pin == "" {
		pin = "pinned version is not set"
	} else {
		pin = "pinned version " + pin
	}
	lines := []string{UpdatesSentence, pin}
	for _, class := range snap.Closed {
		lines = append(lines, class+" is closed, bypass queue is full")
	}
	return lines
}
