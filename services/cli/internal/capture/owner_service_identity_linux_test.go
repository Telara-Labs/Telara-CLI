package capture

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProtectedCaptureCommandAcceptsOnlyBoundSandboxProfile(t *testing.T) {
	prefix := protectedCaptureBinary + "\x00capture\x00run\x00"
	for _, tc := range []struct {
		args           string
		sandbox, valid bool
	}{
		{prefix, false, true},
		{prefix + "--config-file\x00/etc/telara/capture-sandbox-1234.json\x00", true, true},
		{prefix + "--config-file\x00/etc/telara/capture-sandbox-1235.json\x00", false, false},
		{prefix + "--config-file\x00/tmp/profile.json\x00", false, false},
		{prefix + "--config-file\x00/etc/telara/capture-sandbox-1234.json\x00--other\x00", false, false},
	} {
		sandbox, valid := protectedCaptureCommand(tc.args, 1234)
		if sandbox != tc.sandbox || valid != tc.valid {
			t.Fatalf("args %q got sandbox %v valid %v", tc.args, sandbox, valid)
		}
	}
}

func TestProtectedCaptureCgroupRequiresExactHostUnit(t *testing.T) {
	if err := protectedCaptureCgroup("0::/system.slice/telara-capture-user@1000.service\n", 1000); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		"", "0::/user.slice/user-1000.slice/telara-capture-user@1000.service\n",
		"0::/system.slice/telara-capture-user@1001.service\n",
		"0::/system.slice/telara-capture-user@1000.service/child\n",
		"0::/system.slice/telara-capture-user@1000.service\n0::/other\n",
	} {
		if err := protectedCaptureCgroup(raw, 1000); err == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
}

func TestProtectedCaptureRequiresStrictPtracePolicy(t *testing.T) {
	for _, raw := range []string{"2", "2\n", "3", "3\n"} {
		if !protectedPtraceScope(raw) {
			t.Fatalf("refused %q", raw)
		}
	}
	for _, raw := range []string{"", "0\n", "1\n", " 2", "2\n\n", "4\n", "invalid"} {
		if protectedPtraceScope(raw) {
			t.Fatalf("accepted %q", raw)
		}
	}
}

func TestProtectedCaptureStatusRequiresMatchingUIDAndRestrictions(t *testing.T) {
	valid := "Uid:\t1000\t1000\t1000\t1000\nNoNewPrivs:\t1\nCapEff:\t0\nCapPrm:\t0\nCapInh:\t0\nCapAmb:\t0\nTracerPid:\t0\n"
	if err := protectedCaptureStatus(valid, 1000); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{
		"", strings.Replace(valid, "1000\t1000\t1000\t1000", "1000\t1000\t1000\t0", 1),
		strings.Replace(valid, "NoNewPrivs:\t1", "NoNewPrivs:\t0", 1),
		strings.Replace(valid, "CapEff:\t0", "CapEff:\t20", 1),
		strings.Replace(valid, "CapPrm:\t0", "CapPrm:\t20", 1),
		strings.Replace(valid, "TracerPid:\t0", "TracerPid:\t8", 1), valid + "TracerPid:\t0\n",
	} {
		if err := protectedCaptureStatus(status, 1000); err == nil {
			t.Fatalf("accepted %q", status)
		}
	}
}

func TestProtectedCaptureRejectsSymlinkAndWritablePath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "unit")
	if err := os.WriteFile(path, []byte("unit"), 0666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	if err := protectedRootOwnedPath(path); err == nil {
		t.Fatal("accepted writable path")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if err := protectedRootOwnedPath(link); err == nil {
		t.Fatal("accepted symlink")
	}
}
