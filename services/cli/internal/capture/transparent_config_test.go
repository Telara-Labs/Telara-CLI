package capture

import (
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOverlapRefused(t *testing.T) {
	assert.Error(t, TransparentSettings{SyntheticIPv4CIDR: "127.0.0.0/16"}.Validate(nil))
	assert.Error(t, TransparentSettings{SyntheticIPv4CIDR: "10.1.0.0/16"}.Validate([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}))
	assert.Error(t, TransparentSettings{SyntheticIPv4CIDR: "fd00::/48"}.Validate(nil))
	assert.NoError(t, TransparentSettings{SyntheticIPv4CIDR: "198.18.0.0/15", SyntheticIPv6CIDR: "fd00:7e1a::/48"}.Validate(nil))
}

func TestLockedToggle(t *testing.T) {
	no, yes := false, true
	managed := &TransparentSettings{AllowQUIC: &no}
	path := filepath.Join(t.TempDir(), "transparent.json")
	err := SetLocalTransparent(path, managed, TransparentSettings{AllowQUIC: &yes})
	assert.ErrorContains(t, err, "set by your organization")
	require.NoError(t, SetLocalTransparent(path, managed, TransparentSettings{Fail: FailOpenMode}))
	local, err := ReadLocalTransparent(path)
	require.NoError(t, err)
	effective := Effective(managed, local)
	assert.Equal(t, "managed", effective.Source["allow_quic"])
	assert.Equal(t, "local", effective.Source["fail"])
	assert.False(t, effective.AllowQUIC)
}

func TestFailClosedBlocksWhenServerGone(t *testing.T) {
	proxy, addr, dialed := rulesProxy(t, "/usr/bin/curl")
	rule := SnapshotRule{ID: "r", Status: "active", Priority: 1, Action: "intercept", ConnectCEL: `host == "api.example.com"`}
	require.NoError(t, proxy.ApplyRules(snapshotJSON(t, 1, rule)))
	proxy.Reachable = func() bool { return false }
	status, body := readConnect(t, addr, "api.example.com:443", "")
	assert.Equal(t, http.StatusForbidden, status)
	assert.Contains(t, body, "cannot reach Telara")
	assert.Zero(t, dialed.Load())
}

func TestManagedDeviceSettingsOverrideAndRefuse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "managed-transparent.json")
	trusted := func(os.FileInfo) error { return nil }
	write := func(body string) {
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	write(`{"fail":"closed","allow_quic":false}`)
	device, err := readDeviceTransparent(path, trusted, nil)
	if err != nil {
		t.Fatal(err)
	}
	quic := true
	got := Effective(OverlayTransparent(&TransparentSettings{Fail: FailOpenMode, AllowQUIC: &quic}, device), &TransparentSettings{Fail: FailOpenMode})
	if got.Fail != FailClosedMode || got.AllowQUIC || got.Source["fail"] != "managed" {
		t.Fatalf("device settings did not win: %+v", got)
	}

	write(`{"surprise":true}`)
	if _, err := readDeviceTransparent(path, trusted, nil); err == nil {
		t.Fatal("unknown key accepted")
	}
	if _, err := readDeviceTransparent(path, deviceFileTrusted, nil); err == nil && os.Getuid() != 0 {
		t.Fatal("a file owned by a user was accepted")
	}
	if missing, err := readDeviceTransparent(path+".absent", trusted, nil); err != nil || missing != nil {
		t.Fatalf("absent file: %v %v", missing, err)
	}
}

func TestWindowsPolicyValuesMapAndRefuse(t *testing.T) {
	got, err := transparentFromPolicyValues(map[string]any{"enforce": uint64(1), "fail": "open"})
	if err != nil || got.Enforce == nil || !*got.Enforce || got.Fail != "open" {
		t.Fatalf("got %+v err %v", got, err)
	}
	for name, values := range map[string]map[string]any{
		"unknown": {"other": "x"}, "type": {"enforce": "yes"}, "range": {"enforce": uint64(2)}, "word": {"fail": "maybe"},
	} {
		if _, err := transparentFromPolicyValues(values); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
