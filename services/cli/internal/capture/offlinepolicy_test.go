package capture

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func signingRoot(t *testing.T) (*x509.Certificate, func([]byte) json.RawMessage) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	root, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return root, func(payload []byte) json.RawMessage {
		digest := sha256.Sum256(append([]byte(devicePolicyDomain), payload...))
		signature, err := key.Sign(rand.Reader, digest[:], crypto.SHA256)
		require.NoError(t, err)
		raw, err := json.Marshal(signedRules{Payload: payload, Signature: signature})
		require.NoError(t, err)
		return raw
	}
}

func TestTamperedRefused(t *testing.T) {
	root, sign := signingRoot(t)
	proxy := &Proxy{Profile: DefaultProfile, PolicyRoot: func() (*x509.Certificate, error) { return root, nil }}
	good := snapshotJSON(t, 1, blockCurl("r1", 1))
	assert.ErrorContains(t, proxy.ApplyRules(good), "not signed")

	var envelope signedRules
	require.NoError(t, json.Unmarshal(sign(good), &envelope))
	envelope.Payload = snapshotJSON(t, 2, blockCurl("other", 1))
	tampered, err := json.Marshal(envelope)
	require.NoError(t, err)
	assert.ErrorContains(t, proxy.ApplyRules(tampered), "signature")
	assert.Zero(t, proxy.AppliedRulesVersion())

	require.NoError(t, proxy.ApplyRules(sign(good)))
	assert.Equal(t, uint64(1), proxy.AppliedRulesVersion())
}

func TestOfflineBlockHolds(t *testing.T) {
	root, sign := signingRoot(t)
	file := filepath.Join(t.TempDir(), "rules.json")
	first := &Proxy{Profile: DefaultProfile, PolicyRoot: func() (*x509.Certificate, error) { return root, nil }}
	require.NoError(t, first.LoadRules(file))
	require.NoError(t, first.ApplyRules(sign(snapshotJSON(t, 1, blockCurl("r1", 1)))))

	proxy, addr, dialed := rulesProxy(t, "/usr/bin/curl")
	proxy.PolicyRoot = first.PolicyRoot
	proxy.Reachable = func() bool { return false }
	require.NoError(t, proxy.LoadRules(file))
	status, _ := readConnect(t, addr, "api.example.com:443", "")
	assert.Equal(t, http.StatusForbidden, status)
	assert.Zero(t, dialed.Load())
}

func TestExpiredBundleFailMode(t *testing.T) {
	for mode, want := range map[FailMode]int{FailClosed: http.StatusForbidden, FailOpen: http.StatusOK} {
		proxy, addr, _ := rulesProxy(t, "/usr/bin/curl")
		profile := DefaultProfile()
		profile.FailMode["other"] = mode
		proxy.Profile = func() Profile { return profile }
		rule := blockCurl("r1", 1)
		rule.Action = "intercept"
		raw, err := json.Marshal(RuleSnapshot{Version: 1, Rules: []SnapshotRule{rule}, ExpiresAt: 1})
		require.NoError(t, err)
		require.NoError(t, proxy.ApplyRules(raw))
		status, _ := readConnect(t, addr, "api.example.com:443", "ping")
		assert.Equal(t, want, status, mode)
	}
}

func TestExpiredBlocksHoldWhenFailingOpen(t *testing.T) {
	proxy, addr, _ := rulesProxy(t, "/usr/bin/curl")
	profile := DefaultProfile()
	profile.FailMode["other"] = FailOpen
	proxy.Profile = func() Profile { return profile }
	raw, err := json.Marshal(RuleSnapshot{Version: 1, Rules: []SnapshotRule{blockCurl("r1", 1)}, ExpiresAt: 1})
	require.NoError(t, err)
	require.NoError(t, proxy.ApplyRules(raw))
	status, _ := readConnect(t, addr, "api.example.com:443", "")
	assert.Equal(t, http.StatusForbidden, status)
}

func TestConnectorAddressesNeedOneSignedEntry(t *testing.T) {
	root, sign := signingRoot(t)
	entry := SnapshotConnector{Resource: "orders", ResourceID: "r", Hosts: []string{"c.example"}, Port: 5432, TunnelPort: 8444}
	apply := func(p *Proxy, signed bool, complete bool, entries ...SnapshotConnector) {
		raw, err := json.Marshal(RuleSnapshot{Version: 1, Connectors: entries, ConnectorsComplete: complete})
		require.NoError(t, err)
		if signed {
			raw = sign(raw)
		}
		require.NoError(t, p.ApplyRules(raw))
	}
	enrolled := func() *Proxy {
		return &Proxy{Profile: DefaultProfile, PolicyRoot: func() (*x509.Certificate, error) { return root, nil }}
	}
	p := enrolled()
	apply(p, true, true, entry)
	got, err := p.connectorFor("orders")
	require.NoError(t, err)
	assert.Equal(t, "r", got.ResourceID)
	_, err = p.connectorFor("other")
	assert.ErrorContains(t, err, "no connector serves other")

	p = enrolled()
	apply(p, true, true, entry, entry)
	_, err = p.connectorFor("orders")
	assert.ErrorContains(t, err, "must name one")

	p = enrolled()
	apply(p, true, false, entry)
	_, err = p.connectorFor("orders")
	assert.ErrorContains(t, err, "could not be read")

	p = &Proxy{Profile: DefaultProfile}
	apply(p, false, true, entry)
	_, err = p.connectorFor("orders")
	assert.ErrorContains(t, err, "signed rule set")
}

func TestUnreachableConnectorIsRefused(t *testing.T) {
	p := &Proxy{PersonToken: func() (string, error) { return "token", nil }, Dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("no route")
	}}
	_, _, _, err := p.openTunnel(context.Background(), SnapshotConnector{Connector: "c", Hosts: []string{"c.example"}, TunnelPort: 8444}, "db.internal", 5432)
	assert.ErrorContains(t, err, "cannot be reached")
}
