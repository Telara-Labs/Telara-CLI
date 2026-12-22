package capture

import (
	"net/http"
	"net/netip"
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
