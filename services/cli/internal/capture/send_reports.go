package capture

import (
	"fmt"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/discovery"
)

// SendReports builds the partial pages for the stored day and hands them to
// upload. A failed upload, or a report that cannot be built, leaves every
// observation in the store.
func (s *ObservedStore) SendReports(installationKey string, upload func([]discovery.DiscoveryReport) error) error {
	if s == nil {
		return fmt.Errorf("capture report upload is not configured")
	}
	if upload == nil {
		return fmt.Errorf("capture report upload is not configured")
	}
	obs, dropped, overflow := s.Snapshot()
	reports, err := BuildReports(discovery.CollectorIdentity{
		CollectorKind:   "capture_proxy",
		InstallationKey: installationKey,
	}, s.day, obs, dropped, overflow)
	if err != nil {
		return err
	}
	if err := upload(reports); err != nil {
		return err
	}
	return nil
}
