package capture

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRedirectedConnectionIsNamedByItsServerName(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		_ = tls.Client(client, &tls.Config{ServerName: "Api.Example.com"}).Handshake()
	}()
	name, consumed := peekServerName(server)
	assert.Equal(t, "api.example.com", name)
	require.NotEmpty(t, consumed)
	assert.Equal(t, byte(0x16), consumed[0])
}

func TestRedirectedFlowTakesTheRules(t *testing.T) {
	proxy, _, dialed := rulesProxy(t, "/usr/bin/curl")
	require.NoError(t, proxy.ApplyRules(snapshotJSON(t, 1, SnapshotRule{ID: "r", Status: "active", Priority: 1,
		Action: "block", ConnectCEL: `host == "api.example.com"`})))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go proxy.ServeTransparent(ctx, ln, func(net.Conn) (net.IP, int, error) { return net.ParseIP("1.1.1.1"), 443, nil })
	conn, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	err = tls.Client(conn, &tls.Config{ServerName: "api.example.com"}).Handshake()
	assert.Error(t, err, "a blocked redirected flow is closed")
	assert.Zero(t, dialed.Load())

	plain, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	_ = plain.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = io.WriteString(plain, "plain bytes that are not TLS")
	require.NoError(t, err)
	_ = plain.(*net.TCPConn).CloseWrite()
	reply, err := io.ReadAll(plain)
	require.NoError(t, err)
	assert.Equal(t, "plain bytes that are not TLS", string(reply))
}
