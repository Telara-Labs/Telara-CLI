package version

import "testing"

// TENG-4300 PL-54. The linker overrides these with -X; the defaults must be
// the recognisable "not a release build" values.
func TestDefaultsMarkAnUnreleasedBuild(t *testing.T) {
	if Version != "dev" || Commit != "none" || Date != "unknown" {
		t.Fatalf("%q %q %q", Version, Commit, Date)
	}
}
