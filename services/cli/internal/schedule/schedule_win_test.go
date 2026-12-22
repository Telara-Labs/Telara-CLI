package schedule

import (
	"errors"
	"strings"
	"testing"
)

func TestTaskXMLHasLogonAndDaily(t *testing.T) {
	body := scanTaskXML(`C:\Program Files\Telara & Co\telara.exe`)
	for _, want := range []string{"<LogonTrigger>", "<DaysInterval>1</DaysInterval>", `Telara &amp; Co`, "scan --quiet"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in %s", want, body)
		}
	}
	if receiver := receiverTaskXML("telara.exe"); !strings.Contains(receiver, "<RestartOnFailure>") || !strings.Contains(receiver, "receiver run") {
		t.Error(receiver)
	}
}

func TestSchtasksFailureSurfaced(t *testing.T) {
	oldOS, oldRun := goos, runCommand
	t.Cleanup(func() { goos, runCommand = oldOS, oldRun })
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", t.TempDir())
	goos = "windows"
	runCommand = func(string, ...string) ([]byte, error) {
		return []byte("ERROR: Access is denied."), errors.New("exit status 1")
	}
	_, err := Install()
	if err == nil || !strings.Contains(err.Error(), "Could not create the scheduled task: ERROR: Access is denied.") {
		t.Fatalf("got %v", err)
	}
}
