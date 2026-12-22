package capture

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/api"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/auth"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/capture/ca"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/config"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/dpop"
)

const notEnrolledLine = "capture interception is off: this device is not enrolled"

func deviceEnroll(apiURL, installationKey string, key *dpop.Key) func(context.Context) error {
	return func(ctx context.Context) error {
		if key == nil {
			return errors.New("no device key, run: telara receiver install")
		}
		token, err := auth.LoadToken(apiURL)
		if errors.Is(err, auth.ErrNoToken) {
			var cred auth.DeviceCredential
			cred, err = auth.LoadDeviceCredential(apiURL)
			if errors.Is(err, auth.ErrNoToken) {
				cred, err = auth.LoadDeviceCredential(config.ScanSubmitEndpoint())
			}
			token = cred.Token
		}
		if err != nil {
			return fmt.Errorf("not logged in or device enrolled, run: telara login: %w", err)
		}
		client := api.NewClient(apiURL, token)
		client.Prover = key
		dir, err := deviceCADir()
		if err != nil {
			return err
		}
		_, err = ca.Enroll(ctx, dir, func(ctx context.Context, csrDER []byte) (ca.Issued, error) {
			answer, err := client.IssueCaptureDeviceCA(ctx, installationKey, csrDER)
			if err != nil {
				return ca.Issued{}, err
			}
			return ca.Issued{CertPEM: []byte(answer.CertPEM), RootSerial: answer.RootSerial, InterceptHosts: answer.InterceptHosts}, nil
		}, time.Now().UTC())
		if err != nil {
			return err
		}
		return hostEnrolled()
	}
}

// poll-exception: none, one timer for a deadline known from the certificate.
type enrollmentSchedule struct {
	proxy  *Proxy
	enroll func(context.Context) error

	timer *time.Timer
	due   <-chan time.Time
	retry time.Duration
}

func (s *enrollmentSchedule) stop() {
	if s.timer != nil {
		s.timer.Stop()
	}
	s.timer, s.due = nil, nil
}

func (s *enrollmentSchedule) arm(after time.Duration) {
	s.stop()
	s.timer = time.NewTimer(max(after, 0))
	s.due = s.timer.C
}

func (s *enrollmentSchedule) renewAt() time.Time {
	profile := s.proxy.profile()
	material, root, _, err := s.proxy.Intercept.CA()
	if err != nil || ca.Verify(material, root, profile.Intercept, s.proxy.now()) != nil {
		return time.Time{}
	}
	if profile.CASerial != "" && strings.TrimLeft(profile.CASerial, "0") != material.RootSerial {
		return time.Time{}
	}
	for _, pattern := range profile.Intercept {
		host := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(pattern)), "*.")
		if allowed, err := material.Permits(host); err != nil || !allowed {
			return time.Time{}
		}
	}
	return ca.RenewAt(material)
}

func (s *enrollmentSchedule) note(line string) {
	if err := s.proxy.writeCertificate(line); err != nil {
		writeProfileRefusal(s.proxy.Log, fmt.Errorf("record the certificate status: %w", err))
	}
}

func (s *enrollmentSchedule) noteIssued() {
	material, _, _, err := s.proxy.Intercept.CA()
	if err != nil {
		s.note("capture certificate unreadable: " + err.Error())
		return
	}
	s.note("capture certificate expires " + material.NotAfter.UTC().Format(time.RFC3339))
}

func (s *enrollmentSchedule) run(ctx context.Context) {
	s.stop()
	if s.proxy.Intercept == nil || s.proxy.Intercept.CA == nil || len(s.proxy.profile().Intercept) == 0 {
		return
	}
	if at := s.renewAt(); at.After(s.proxy.now()) {
		s.retry = 0
		s.noteIssued()
		s.arm(at.Sub(s.proxy.now()))
		return
	}
	if s.enroll == nil {
		s.note(notEnrolledLine + ": this run has no way to enroll")
		writeProfileRefusal(s.proxy.Log, fmt.Errorf("%s: this run has no way to enroll", notEnrolledLine))
		return
	}
	err := s.enroll(ctx)
	if err == nil {
		if at := s.renewAt(); at.After(s.proxy.now()) {
			s.retry = 0
			s.noteIssued()
			s.arm(at.Sub(s.proxy.now()))
			return
		}
		err = errors.New("the issued certificate does not serve the capture profile")
	}
	s.retry = ca.RenewalRetry(s.retry)
	s.note("capture certificate refused: " + err.Error())
	writeProfileRefusal(s.proxy.Log, fmt.Errorf("capture interception certificate was not renewed, next attempt in %s: %w", s.retry, err))
	if _, _, _, caErr := s.proxy.Intercept.CA(); caErr != nil {
		writeProfileRefusal(s.proxy.Log, errors.New(notEnrolledLine))
	}
	s.arm(s.retry)
}
