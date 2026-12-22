package workflowfile

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func records() (map[string]any, map[string]any) {
	definition := map[string]any{"id": "a1", "tenantId": "t1", "name": "triage", "tags": []any{"ops"}, "active": true}
	version := map[string]any{
		"id": "v1", "agentDefinitionId": "a1", "Number": float64(2), "isActive": true,
		"agentSettings": map[string]any{"model": "m"},
		"hitlGates":     []any{map[string]any{"id": "g1", "agentDefinitionId": "a1", "gateName": "approve"}},
		"workflowDefinition": map[string]any{
			"name": "triage", "entryNodeId": "n1",
			"nodes": []any{map[string]any{"id": "n1", "type": "WORKFLOW_NODE_TYPE_END"}},
		},
	}
	return definition, version
}

func TestRoundTrip_Lossless(t *testing.T) {
	definition, version := records()
	exported, err := FromServer(definition, version)
	require.NoError(t, err)
	raw, err := exported.Marshal()
	require.NoError(t, err)
	parsed, err := Parse(raw)
	require.NoError(t, err)
	assert.Equal(t, "triage", parsed.Name())
	same, err := SameSpec(exported.Spec, parsed.Spec)
	require.NoError(t, err)
	assert.True(t, same)
	same, err = SameSpec(map[string]any{"agentSettings": map[string]any{"model": "m"}, "phases": []any{}}, map[string]any{"agentSettings": map[string]any{"model": "m"}})
	require.NoError(t, err)
	assert.True(t, same)
}

func TestRoundTrip_UnknownFieldRefused(t *testing.T) {
	_, err := Parse([]byte("apiVersion: telara.dev/v1\nkind: Workflow\nmetadata: {name: a}\nspec:\n  workflowDefinition:\n    nodes:\n    - idd: n1\n"))
	require.ErrorContains(t, err, "unknown field spec.workflowDefinition.nodes[0].idd")
	_, err = Parse([]byte("apiVersion: telara.dev/v1\nkind: Workflow\nmetadata: {name: a, owner: x}\nspec: {}\n"))
	require.ErrorContains(t, err, "metadata.owner")

	definition, version := records()
	version["brandNew"] = "x"
	_, err = FromServer(definition, version)
	require.Error(t, err)
}

func TestSchemaMissingShapeRefused(t *testing.T) {
	err := check(map[string]any{"unrecognized": true}, nil, nil, "spec.workflowDefinition")
	require.ErrorContains(t, err, "workflow schema is incomplete at spec.workflowDefinition")
	err = check(map[string]any{"unrecognized": true}, &shape{Ref: "missing"}, map[string]*shape{}, "spec.workflowDefinition")
	require.ErrorContains(t, err, `workflow schema reference "missing" is missing`)
	err = check(nil, nil, nil, "spec.value")
	require.ErrorContains(t, err, "workflow schema is incomplete")
	err = check(nil, &shape{Ref: "missing"}, nil, "spec.value")
	require.ErrorContains(t, err, `workflow schema reference "missing" is missing`)
}
