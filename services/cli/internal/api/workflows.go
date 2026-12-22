package api

import (
	"context"
	"fmt"
	"net/url"
)

func (c *Client) AgentDefinitionRecords(ctx context.Context) ([]map[string]any, error) {
	var out struct {
		AgentDefinitions []map[string]any `json:"agentDefinitions"`
		Total            int              `json:"total"`
	}
	if err := c.do(ctx, "GET", "/v1/agent-definitions", nil, &out); err != nil {
		return nil, err
	}
	if len(out.AgentDefinitions) != out.Total {
		return nil, fmt.Errorf("the gateway returned %d of %d workflows", len(out.AgentDefinitions), out.Total)
	}
	return out.AgentDefinitions, nil
}

func (c *Client) ActiveAgentVersion(ctx context.Context, definitionID string) (map[string]any, error) {
	var out struct {
		Versions []map[string]any `json:"versions"`
		Total    int              `json:"total"`
	}
	if err := c.do(ctx, "GET", "/v1/agent-definitions/"+url.PathEscape(definitionID)+"/versions", nil, &out); err != nil {
		return nil, err
	}
	if out.Total != len(out.Versions) {
		return nil, fmt.Errorf("the gateway returned %d of %d versions", len(out.Versions), out.Total)
	}
	var active []map[string]any
	for _, version := range out.Versions {
		if on, _ := version["isActive"].(bool); on {
			active = append(active, version)
		}
	}
	if len(active) != 1 {
		return nil, fmt.Errorf("the workflow has %d active versions, expected one", len(active))
	}
	return active[0], nil
}

func (c *Client) CreateAgentDefinitionRecord(ctx context.Context, body map[string]any) (map[string]any, error) {
	var out struct {
		Definition map[string]any `json:"agentDefinition"`
	}
	if err := c.do(ctx, "POST", "/v1/agent-definitions", body, &out); err != nil {
		return nil, err
	}
	id, ok := out.Definition["id"].(string)
	if !ok || id == "" {
		return nil, fmt.Errorf("workflow creation returned no id; check the server before retrying")
	}
	return out.Definition, nil
}

func (c *Client) AgentDefinitionRecord(ctx context.Context, id string) (map[string]any, error) {
	if id == "" {
		return nil, fmt.Errorf("workflow id is missing")
	}
	var out struct {
		Definition map[string]any `json:"agentDefinition"`
	}
	if err := c.do(ctx, "GET", "/v1/agent-definitions/"+url.PathEscape(id), nil, &out); err != nil {
		return nil, err
	}
	if out.Definition["id"] != id {
		return nil, fmt.Errorf("the gateway returned a different workflow identity")
	}
	return out.Definition, nil
}

func (c *Client) PublishAgentVersion(ctx context.Context, definitionID string, body map[string]any) error {
	base := "/v1/agent-definitions/" + url.PathEscape(definitionID)
	if definition, ok := body["workflowDefinition"]; ok {
		var checked struct {
			Result struct {
				Valid  bool             `json:"valid"`
				Issues []map[string]any `json:"issues"`
			} `json:"result"`
		}
		request := map[string]any{"workflowDefinition": definition}
		if id, ok := body["mcpConfigId"]; ok {
			request["mcpConfigId"] = id
		}
		if err := c.do(ctx, "POST", base+"/workflow:validate", request, &checked); err != nil {
			return err
		}
		if !checked.Result.Valid {
			return fmt.Errorf("the workflow is not valid: %v", checked.Result.Issues)
		}
	}
	var created struct {
		Version map[string]any `json:"version"`
	}
	if err := c.do(ctx, "POST", base+"/versions", body, &created); err != nil {
		return err
	}
	number, ok := created.Version["Number"].(float64)
	if !ok {
		return fmt.Errorf("the gateway did not return the new version number")
	}
	return c.do(ctx, "POST", fmt.Sprintf("%s/versions/%d/activate", base, int(number)), map[string]any{}, nil)
}
