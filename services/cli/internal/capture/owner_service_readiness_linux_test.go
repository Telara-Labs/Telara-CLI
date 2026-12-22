package capture

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSingleProtectedServicePIDRefusesPartialOrAmbiguousLists(t *testing.T) {
	if pid, err := singleProtectedServicePID("123\n"); err != nil || pid != 123 {
		t.Fatalf("pid %d: %v", pid, err)
	}
	for _, raw := range []string{"", "0\n", "-1\n", "01\n", "1\n2\n", "1\n1\n", "1 bad\n"} {
		if _, err := singleProtectedServicePID(raw); err == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
}

func TestProtectedServicePIDReadRefusesOversize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cgroup.procs")
	if err := os.WriteFile(path, []byte(strings.Repeat("1", maxProtectedCgroupBytes+1)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readSingleProtectedServicePID(path); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("read error = %v", err)
	}
}
