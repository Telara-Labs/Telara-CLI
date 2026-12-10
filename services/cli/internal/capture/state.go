package capture

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// State is the local capture record. It names the port clients already have.
// A later start reuses that port and does not move it.
type State struct {
	Port      int       `json:"port"`
	PID       int       `json:"pid"`
	StartedAt time.Time `json:"started_at"`
	Version   string    `json:"version"`
	// LastSeen is the last moment this process knew the proxy was listening.
	// Status compares it with now. A zero time is absence.
	LastSeen time.Time `json:"last_seen,omitempty"`
}

// StatePath is ~/.telara/capture/state.json. The file mode is 0600.
func StatePath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".telara", "capture", "state.json"), nil
}

func writeStateFile(path string, s State) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	body, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

func readStateFile(path string) (State, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return State{}, err
	}
	var s State
	if err := json.Unmarshal(body, &s); err != nil {
		return State{}, fmt.Errorf("capture state is not valid JSON")
	}
	return s, nil
}

// RecordLastSeen writes the time the proxy was known to be listening. The
// port already in the file stays. A missing state file is not created.
func RecordLastSeen(at time.Time) error {
	path, err := StatePath()
	if err != nil {
		return err
	}
	st, err := readStateFile(path)
	if err != nil {
		return err
	}
	st.LastSeen = at.UTC()
	return writeStateFile(path, st)
}
