package capture

import (
	"context"
	"fmt"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/api"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/discovery"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/version"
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
		CollectorKind:    "capture_proxy",
		CollectorVersion: version.Version,
		InstallationKey:  installationKey,
	}, s.day, obs, dropped, overflow)
	if err != nil {
		return err
	}
	if err := upload(reports); err != nil {
		return err
	}
	return nil
}

// UploadReports posts every page to the gateway discovery route. A page that
// fails stops the rest and returns that page's error. The caller keeps the
// observations, and a later send posts the pages again.
func UploadReports(ctx context.Context, client *api.Client, reports []discovery.DiscoveryReport) error {
	if client == nil {
		return fmt.Errorf("capture report upload is not configured")
	}
	if len(reports) == 0 {
		return fmt.Errorf("capture report has no pages")
	}
	for i, report := range reports {
		if _, err := client.SubmitDiscoveryReport(ctx, report); err != nil {
			return fmt.Errorf("capture report page %d: %w", i+1, err)
		}
	}
	return nil
}
