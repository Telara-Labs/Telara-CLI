package capture

import (
	"errors"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func quicPacket() []byte {
	packet := make([]byte, 28)
	packet[0], packet[9] = 0x45, 17
	copy(packet[12:16], net.IPv4(192, 168, 1, 2).To4())
	copy(packet[16:20], net.IPv4(1, 1, 1, 1).To4())
	packet[20], packet[21], packet[22], packet[23] = 0xc0, 0x00, 0x01, 0xbb
	return packet
}

func ownedBy(identity string) quicOwner {
	return func(*net.UDPAddr) (recordedCaller, int, error) {
		return recordedCaller{ProcessIdentity: identity}, -1, nil
	}
}

func TestQUICRefusedOnlyForMatchedProcesses(t *testing.T) {
	proxy := &Proxy{Profile: DefaultProfile}
	assert.False(t, proxy.refusesQUIC(quicPacket(), ownedBy("/usr/bin/claude")))
	require.NoError(t, proxy.ApplyRules(snapshotJSON(t, 1, SnapshotRule{ID: "r", Status: "active", Priority: 1,
		Action: "intercept", ConnectCEL: `process == "claude" && host == "api.anthropic.com"`})))
	assert.True(t, proxy.refusesQUIC(quicPacket(), ownedBy("/usr/bin/claude")))
	assert.False(t, proxy.refusesQUIC(quicPacket(), ownedBy("/usr/bin/firefox")))
	unknown := func(*net.UDPAddr) (recordedCaller, int, error) { return recordedCaller{}, 0, errors.New("no socket") }
	assert.True(t, proxy.refusesQUIC(quicPacket(), unknown))
}

func TestDatagramEnds(t *testing.T) {
	source, destination, err := datagramEnds(quicPacket())
	require.NoError(t, err)
	assert.Equal(t, "192.168.1.2:49152", source.String())
	assert.Equal(t, "1.1.1.1:443", destination.String())
	_, _, err = datagramEnds([]byte{0x45})
	assert.Error(t, err)
}
