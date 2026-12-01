package cli_test

import (
	"flag"
	"testing"

	"gitlab.com/telara-labs/telara-utilities/go/pollguard"
)

// TENG-4094 C4. A poller needs a `poll-exception: (a-f) reason, backed by <event or due row>`
// comment, and the unnamed count in pollguard-baseline.json may only go down.
// Rule, counting method and regeneration are in telara-utilities/go/pollguard/README.md.
//
// Every poller in this module is named. Device authorization (internal/auth/device.go) is (a)
// by RFC 8628, the terminal spinner (internal/display/ui.go) is (c), the runner heartbeats
// and lease renewal (internal/handoffrunner/runner.go) are (c), and the fake Codex test
// double (internal/handoffrunner/fakecodex/main.go) is (d).
var updateBaseline = flag.Bool("update-baseline", false, "rewrite pollguard-baseline.json from the current scan")

func TestPollGuard(t *testing.T) {
	pollguard.Run(t, pollguard.Config{GoRoots: []string{"."}}, "pollguard-baseline.json", *updateBaseline)
}
