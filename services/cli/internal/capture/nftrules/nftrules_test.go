package nftrules

import (
	"context"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const golden = `add table inet telara_capture
delete table inet telara_capture
table inet telara_capture {
	chain output {
		type nat hook output priority -100; policy accept;
		meta skuid 998 return
		ip daddr 127.0.0.0/8 return
		ip6 daddr ::1 return
		meta l4proto tcp redirect to :15001
	}
	chain prerouting {
		type nat hook prerouting priority -100; policy accept;
		iifname { "docker0", "br-*", "cni0", "podman0" } meta l4proto tcp redirect to :15001
	}
	chain quic {
		type filter hook output priority 0; policy accept;
		meta skuid 998 return
		meta mark 0x7e1a udp dport 443 reject
		udp dport 443 ct state new queue num 7443 bypass
	}
	chain quic_forward {
		type filter hook forward priority 0; policy accept;
		iifname { "docker0", "br-*", "cni0", "podman0" } meta mark 0x7e1a udp dport 443 reject
		iifname { "docker0", "br-*", "cni0", "podman0" } udp dport 443 ct state new queue num 7443 bypass
	}
}
`

func TestNftRender_Golden(t *testing.T) {
	got, err := Render(Config{ServiceUID: 998, Port: 15001})
	require.NoError(t, err)
	assert.Equal(t, golden, got)
	allowed, err := Render(Config{ServiceUID: 998, Port: 15001, AllowQUIC: true, InterceptLocalhost: true})
	require.NoError(t, err)
	assert.NotContains(t, allowed, "udp dport 443")
	assert.NotContains(t, allowed, "127.0.0.0/8")
	_, err = Render(Config{ServiceUID: -1, Port: 1})
	assert.Error(t, err)
}

func TestRefusedWithoutNetAdmin(t *testing.T) {
	saved := permitted
	t.Cleanup(func() { permitted = saved })
	permitted = func() (bool, error) { return false, nil }
	assert.ErrorIs(t, Apply(context.Background(), Config{ServiceUID: 1, Port: 2}), ErrNotPermitted)
	ok, err := parseCapEff("CapEff:\t0000000000001000\n")
	require.NoError(t, err)
	assert.True(t, ok)
}

func TestNftRulesApplyAndRemove(t *testing.T) {
	if ok, err := hasNetAdmin(); err != nil || !ok {
		t.Skip("needs Linux with CAP_NET_ADMIN")
	}
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	require.NoError(t, Apply(context.Background(), Config{ServiceUID: 0, Port: 15001}))
	require.NoError(t, Remove(context.Background()))
	require.NoError(t, Remove(context.Background()))
}
