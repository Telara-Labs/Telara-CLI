package api

import (
	"context"
	"net/url"
)

type HostedDeployRequest struct {
	ServerID  string            `json:"server_id,omitempty"`
	Name      string            `json:"name,omitempty"`
	ScopeType string            `json:"scope_type,omitempty"`
	ScopeID   string            `json:"scope_id,omitempty"`
	Image     string            `json:"image"`
	Manifest  string            `json:"manifest"`
	Secrets   map[string]string `json:"secrets,omitempty"`
}

type HostedDeployment struct {
	ID       string `json:"id"`
	ServerID string `json:"serverId"`
	Version  int    `json:"version"`
	State    string `json:"state"`
	Failure  string `json:"failure"`
	LogTail  string `json:"logTail"`
}

func (c *Client) DeployHostedMCPServer(ctx context.Context, request HostedDeployRequest) (*HostedDeployment, error) {
	var out HostedDeployment
	if err := c.do(ctx, "POST", "/v1/mcp-servers/deployments", request, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) GetHostedMCPDeployment(ctx context.Context, id string) (*HostedDeployment, error) {
	var out HostedDeployment
	if err := c.do(ctx, "GET", "/v1/mcp-servers/deployments/"+url.PathEscape(id), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
