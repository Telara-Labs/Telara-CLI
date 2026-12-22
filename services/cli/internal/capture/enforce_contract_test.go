package capture

import (
	"net/http"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEveryUnclassifiedCaseHasAnOutcomeAndSentence(t *testing.T) {
	for _, c := range []UnclassifiedCase{CaseNoSNI, CaseIPLiteral, CaseIPv6Literal, CaseOtherUDP, CasePinnedCertificate, CaseECH, CaseServiceStopped} {
		t.Run(string(c), func(t *testing.T) {
			assert.NotEmpty(t, UnclassifiedSentence(c))
			assert.True(t, ContractOutcome(c, true, true).Refuse)
			assert.False(t, ContractOutcome(c, true, false).Refuse)
			assert.False(t, ContractOutcome(c, false, true).Refuse)
			path := filepath.Join(t.TempDir(), "status.json")
			p := &Proxy{StatusPath: path}
			p.noteUncovered(c)
			snap, err := ReadStatus(path)
			require.NoError(t, err)
			assert.Equal(t, []string{string(c)}, snap.Uncovered)
		})
	}
}

func TestIPLiteralTunnelIsRecorded(t *testing.T) {
	proxy, addr, _ := rulesProxy(t, "/usr/bin/curl")
	status, _ := readConnect(t, addr, "1.1.1.1:443", "ping")
	assert.Equal(t, http.StatusOK, status)
	events := proxy.Events()
	require.Len(t, events, 1)
	assert.Equal(t, string(CaseIPLiteral), events[0].Uncovered)
}

func TestIPLiteralUnderObserveIsNotRefused(t *testing.T) {
	proxy, addr, _ := rulesProxy(t, "/usr/bin/curl")
	require.NoError(t, proxy.ApplyRules(snapshotJSON(t, 1, SnapshotRule{ID: "r", Status: "active", Priority: 1,
		Action: "block", ConnectCEL: `host == "1.1.1.1"`})))
	off := false
	proxy.LocalTransparent = &TransparentSettings{Enforce: &off}
	status, _ := readConnect(t, addr, "1.1.1.1:443", "ping")
	assert.Equal(t, http.StatusOK, status)
	proxy.LocalTransparent = nil
	status, _ = readConnect(t, addr, "1.1.1.1:443", "")
	assert.Equal(t, http.StatusForbidden, status)
}
