package capture

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func privateProxy(t *testing.T, profile Profile) (*Proxy, string, *[]string) {
	t.Helper()
	proxy, addr, _ := rulesProxy(t, "/usr/bin/psql")
	proxy.PrivateTunnels = true
	proxy.Profile = func() Profile { return profile }
	proxy.Resolve = func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("10.1.2.3")}, nil }
	dial := proxy.Dial
	var targets []string
	proxy.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		targets = append(targets, address)
		return dial(ctx, network, address)
	}
	return proxy, addr, &targets
}

func TestForeignPeerRefused(t *testing.T) {
	profile := DefaultProfile()
	profile.MetadataOnlyHosts = []string{"db.internal"}
	proxy := &Proxy{
		ServiceUID:     501,
		PrivateTunnels: true,
		Peer:           func(net.Conn) (int, error) { return 999, nil },
		Profile:        func() Profile { return profile },
		Dial: func(context.Context, string, string) (net.Conn, error) {
			t.Error("a foreign peer reached a dial")
			return nil, net.ErrClosed
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := listenCapture(0)
	require.NoError(t, err)
	go proxy.Serve(ctx, ln)
	conn, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(2*time.Second)))
	_, _ = io.WriteString(conn, "CONNECT db.internal:5432 HTTP/1.1\r\nHost: db.internal:5432\r\n\r\n")
	reply, _ := io.ReadAll(conn)
	assert.False(t, strings.Contains(string(reply), " 200 "))
}

func TestUnnamedPrivateDestinationRefused(t *testing.T) {
	_, addr, targets := privateProxy(t, DefaultProfile())
	for _, target := range []string{"db.internal:5432", "db.internal:443", "10.1.2.3:22"} {
		status, _ := readConnect(t, addr, target, "")
		assert.Equal(t, http.StatusForbidden, status, target)
	}
	assert.Empty(t, *targets)
}

func TestNamedPrivateDestinationTunnelled(t *testing.T) {
	profile := DefaultProfile()
	profile.MetadataOnlyHosts = []string{"*.internal"}
	_, addr, targets := privateProxy(t, profile)
	status, reply := readConnect(t, addr, "db.internal:5432", "ping")
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, "ping", reply)
	assert.Equal(t, []string{"10.1.2.3:5432"}, *targets)

	for _, expression := range []string{`host == "db.internal"`, `ip.cidr("10.1.0.0/16")`} {
		proxy, ruled, _ := privateProxy(t, DefaultProfile())
		require.NoError(t, proxy.ApplyRules(snapshotJSON(t, 1, SnapshotRule{
			ID: "r", Status: "active", Priority: 1, Action: "tunnel", ConnectCEL: expression})))
		status, _ := readConnect(t, ruled, "db.internal:5432", "ping")
		assert.Equal(t, http.StatusOK, status, expression)
	}
}

func TestRuleThatNamesNoDestinationAuthorizesNone(t *testing.T) {
	proxy, addr, targets := privateProxy(t, DefaultProfile())
	require.NoError(t, proxy.ApplyRules(snapshotJSON(t, 1, SnapshotRule{
		ID: "r", Status: "active", Priority: 1, Action: "tunnel", ConnectCEL: `process == "psql"`})))
	status, _ := readConnect(t, addr, "db.internal:5432", "")
	assert.Equal(t, http.StatusForbidden, status)
	assert.Empty(t, *targets)
}
