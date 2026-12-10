package capture

import (
	"os"
	"testing"
	"time"
)

func TestRecordLastSeen_KeepsThePort(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	path, err := StatePath()
	if err != nil {
		t.Fatal(err)
	}
	if err := writeStateFile(path, State{Port: 18437}); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	if err := RecordLastSeen(at); err != nil {
		t.Fatal(err)
	}
	st, err := readStateFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Port != 18437 || !st.LastSeen.Equal(at) {
		t.Fatalf("%+v", st)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", info.Mode().Perm())
	}
}
