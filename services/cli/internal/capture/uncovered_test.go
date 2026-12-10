package capture

import "testing"

func TestRawGitPush_IsNamedUncovered(t *testing.T) {
	if RawGitPushUncovered != "a raw git push that the proxy cannot see is not covered" {
		t.Fatal(RawGitPushUncovered)
	}
}
