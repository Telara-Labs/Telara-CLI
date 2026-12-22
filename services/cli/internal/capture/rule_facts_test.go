package capture

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHostFactsReachRules(t *testing.T) {
	for _, expression := range []string{`is_llm_host`, `package_registry == "npm" && is_mirror_registry`, `end_user == "someone"`} {
		proxy, addr, dialed := rulesProxy(t, "/usr/bin/curl")
		profile := DefaultProfile()
		profile.KnownAIDestinations = []string{"api.example.com"}
		proxy.Profile = func() Profile { return profile }
		raw := []byte(`{"version":1,"rules":[{"id":"r","status":"active","priority":1,"action":"block","connect_cel":` +
			quoted(expression) + `}],"registries":[{"host":"api.example.com","ecosystem":"npm","mirror":true}]}`)
		require.NoError(t, proxy.ApplyRules(raw))
		status, _ := readConnect(t, addr, "api.example.com:443", "")
		assert.Equal(t, http.StatusForbidden, status, expression)
		assert.Zero(t, dialed.Load(), expression)
	}
}

func TestHelloAndRequestRulesApplyToTunnels(t *testing.T) {
	for _, rule := range []SnapshotRule{
		{ID: "h", Status: "active", Priority: 1, Action: "block", HelloCEL: `host == "api.example.com"`},
		{ID: "q", Status: "active", Priority: 1, Action: "block", RequestCEL: `host == "api.example.com"`},
	} {
		proxy, addr, dialed := rulesProxy(t, "/usr/bin/curl")
		require.NoError(t, proxy.ApplyRules(snapshotJSON(t, 1, rule)))
		status, body := readConnect(t, addr, "api.example.com:443", "")
		assert.Equal(t, http.StatusForbidden, status, rule.ID)
		assert.Contains(t, body, "network_rule_blocked")
		assert.Zero(t, dialed.Load())
		assert.Equal(t, rule.ID, proxy.Events()[0].Rule)
	}
}

func quoted(value string) string {
	raw, _ := json.Marshal(value)
	return string(raw)
}
