package capture

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/capture/ca"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/capture/tlsterm"
)

func TestRefusedEnrollReported(t *testing.T) {
	proxy := &Proxy{
		StatusPath: filepath.Join(t.TempDir(), "status.json"),
		Intercept: &tlsterm.Terminator{CA: func() (ca.Material, *x509.Certificate, crypto.Signer, error) {
			return ca.Material{}, nil, nil, errors.New("issuing CA is not enrolled")
		}},
		Profile: func() Profile { return Profile{Intercept: []string{"api.anthropic.com"}} },
	}
	schedule := &enrollmentSchedule{proxy: proxy, enroll: func(context.Context) error {
		return errors.New("interception is not enabled for this tenant")
	}}
	schedule.run(context.Background())
	defer schedule.stop()
	snap, err := ReadStatus(proxy.StatusPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(StatusSentences(snap), "\n"), "interception is not enabled for this tenant") {
		t.Fatalf("status %+v", snap)
	}
}
