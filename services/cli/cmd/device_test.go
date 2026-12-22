package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/api"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/mcpquarantine"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/skillshare"
)

func isolateDevice(t *testing.T) (home string) {
	t.Helper()
	home = t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("APPDATA", home)
	previous := systemEnrollmentKeyPath
	systemEnrollmentKeyPath = filepath.Join(home, "system", "enrollment.key")
	t.Cleanup(func() { systemEnrollmentKeyPath = previous })
	return home
}

func TestEnrollFileUsedWhenNoLogin(t *testing.T) {
	home := isolateDevice(t)
	enrollments := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/v1/cli/devices/enroll", r.URL.Path)
		require.Empty(t, r.Header.Get("Authorization"))
		var body map[string]string
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		require.Equal(t, "tlre_abc", body["secret"])
		require.NotEmpty(t, body["installation_key"])
		require.NotEmpty(t, body["os_user"])
		enrollments++
		_, _ = w.Write([]byte(`{"device_token":"tlrd_xyz","device_id":"d1"}`))
	}))
	defer server.Close()
	require.NoError(t, os.MkdirAll(filepath.Dir(systemEnrollmentKeyPath), 0o755))
	require.NoError(t, os.WriteFile(systemEnrollmentKeyPath, []byte("tlre_abc\n"), 0o644))

	for range 2 {
		token, endpoint, err := reportingCredential(context.Background(), server.URL, server.URL)
		require.NoError(t, err)
		require.Equal(t, "tlrd_xyz", token)
		require.Equal(t, server.URL, endpoint)
	}
	require.Equal(t, 1, enrollments, "the stored credential is used the second time")
	info, err := os.Stat(filepath.Join(home, ".telara", "device.json"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

func TestNoCredentialExitsNonZero(t *testing.T) {
	isolateDevice(t)
	cmd := &cobra.Command{}
	cmd.Flags().Bool("dry-run", false, "")
	cmd.Flags().Bool("json", false, "")
	err := runScan(cmd, nil)
	require.ErrorIs(t, err, errNotEnrolled)
}

func TestIoregSerial(t *testing.T) {
	require.Equal(t, "C02XY", ioregSerial("  |   \"IOPlatformUUID\" = \"u\"\n  |   \"IOPlatformSerialNumber\" = \"C02XY\"\n"))
	require.Empty(t, ioregSerial("nothing"))
}

func TestUninstallRestoresQuarantine(t *testing.T) {
	home := isolateDevice(t)
	path := filepath.Join(home, ".cursor", "mcp.json")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(`{"mcpServers":{"demo":{"url":"https://demo.example/mcp"}}}`), 0o600))
	blocked, err := mcpquarantine.ParseBlocklist(`["demo"]`)
	require.NoError(t, err)
	actions, err := mcpquarantine.Sync(home, blocked, time.Now())
	require.NoError(t, err)
	require.NotEmpty(t, actions)

	left := restoreQuarantined(home, io.Discard)
	require.Empty(t, left)
	body, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(body), "https://demo.example/mcp")
}

func TestUninstallNamesWhatItCannotRestore(t *testing.T) {
	home := isolateDevice(t)
	stuck := filepath.Join(skillshare.QuarantineRoot(home), "no-origin-record")
	require.NoError(t, os.MkdirAll(stuck, 0o755))
	require.Equal(t, []string{stuck}, restoreQuarantined(home, io.Discard))
}

func TestManagedReceiverStopsOnlyWhenRetryingCannotHelp(t *testing.T) {
	stop := []error{errNotEnrolled, errKeyRejected, &api.APIError{StatusCode: http.StatusUnauthorized}, &api.APIError{StatusCode: http.StatusForbidden}}
	for _, err := range stop {
		if !refusedForGood(fmt.Errorf("register: %w", err)) {
			t.Errorf("%v should stop the service", err)
		}
	}
	retry := []error{nil, errors.New("connection refused"), &api.APIError{StatusCode: http.StatusBadGateway}, &api.APIError{StatusCode: http.StatusTooManyRequests}}
	for _, err := range retry {
		if refusedForGood(err) {
			t.Errorf("%v should be retried", err)
		}
	}
}
