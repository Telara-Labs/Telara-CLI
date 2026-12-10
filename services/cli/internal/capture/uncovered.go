package capture

import "time"

// RawGitPushUncovered names a push the local proxy never sees. A catalog
// action or a later intercept is what can govern it. Phase 1 does not.
const RawGitPushUncovered = "a raw git push that the proxy cannot see is not covered"

// OtherUserUncovered names a second account on this host whose traffic never
// reaches this user's proxy. The proxy does not see that traffic, so it is
// not covered. Nothing is built to intercept it.
const OtherUserUncovered = "a second user on this host that the proxy does not see is not covered"

// CaptureSilentAfter is how long the proxy can be unseen before the alert.
// A zero last-seen time is already absence. The alert does not claim that
// traffic cannot go direct.
const CaptureSilentAfter = 120 * time.Second

const CaptureSilentAlert = "capture_silent"

const CaptureFailOpenSentence = "fail closed at the proxy, observed bypass at the OS level"

// AbsenceAlert reports capture_silent when the proxy has not been seen for
// CaptureSilentAfter. A running proxy is not an alert. The sentence is the
// observation, not a promise that direct traffic is blocked.
func AbsenceAlert(lastSeen, now time.Time) (string, string) {
	if !lastSeen.IsZero() && now.Sub(lastSeen) < CaptureSilentAfter {
		return "", ""
	}
	return CaptureSilentAlert, CaptureFailOpenSentence
}
