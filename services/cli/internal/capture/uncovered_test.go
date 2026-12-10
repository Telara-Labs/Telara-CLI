package capture

import (
	"strings"
	"testing"
	"time"
)

func TestFailOpen_AbsenceRaisesAlert(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	alert, sentence := AbsenceAlert(now.Add(-119*time.Second), now)
	if alert != "" || sentence != "" {
		t.Fatalf("119s raised %q %q", alert, sentence)
	}
	alert, sentence = AbsenceAlert(now.Add(-CaptureSilentAfter), now)
	if alert != CaptureSilentAlert || sentence != CaptureFailOpenSentence {
		t.Fatalf("120s got %q %q", alert, sentence)
	}
	if strings.Contains(sentence, "cannot go direct") {
		t.Fatal(sentence)
	}
	alert, sentence = AbsenceAlert(time.Time{}, now)
	if alert != CaptureSilentAlert {
		t.Fatal(alert)
	}
	alert, sentence = AbsenceAlert(now.Add(time.Second), now)
	if alert != "" {
		t.Fatal(alert)
	}
}

func TestRawGitPush_IsNamedUncovered(t *testing.T) {
	if RawGitPushUncovered != "a raw git push that the proxy cannot see is not covered" {
		t.Fatal(RawGitPushUncovered)
	}
}
