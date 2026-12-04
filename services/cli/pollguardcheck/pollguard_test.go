package pollguardcheck_test

import (
	"flag"
	"testing"

	"gitlab.com/telara-labs/telara-utilities/go/pollguard"
)

// TENG-4222: this test lives in its own module so the CLI module does not
// require the private telara-utilities pollguard module. The public GitHub
// release CI (go mod tidy, go build, go test in services/cli) cannot fetch it,
// and v0.1.60 failed there. Run it with `make pollguard` (also part of
// `make test`); it scans the whole CLI module from here.
//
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
	pollguard.Run(t, pollguard.Config{GoRoots: []string{".."}}, "../pollguard-baseline.json", *updateBaseline)
}
