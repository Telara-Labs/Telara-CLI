package api

import (
	"context"
)

// WhoamiResponse is the payload returned by the /v1/cli/auth/validate endpoint.
type WhoamiResponse struct {
	UserID      string   `json:"user_id"`
	Email       string   `json:"email"`
	DisplayName string   `json:"display_name"`
	OrgName     string   `json:"org_name"`
	TenantID    string   `json:"tenant_id"`
	TokenPrefix string   `json:"token_prefix"`
	Scopes      []string `json:"scopes"`
}

// ValidateToken calls the API to verify the client's token and returns user details.
func (c *Client) ValidateToken(ctx context.Context) (*WhoamiResponse, error) {
	var resp WhoamiResponse
	if err := c.do(ctx, "POST", "/v1/cli/auth/validate", nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// RevokeToken instructs the API to revoke the client's current token.
func (c *Client) RevokeToken(ctx context.Context) error {
	return c.do(ctx, "DELETE", "/v1/cli/auth/token", nil, nil)
}

// MCPSession is the reply from POST /v1/mcp/session.
type MCPSession struct {
	SessionToken string `json:"session_token"`
	ExpiresAt    int64  `json:"expires_at"`
}

// ExchangeWorkloadToken posts the client's bearer (a workload JWT) to
// /v1/mcp/session and returns the minted session (TENG-4313).
func (c *Client) ExchangeWorkloadToken(ctx context.Context) (*MCPSession, error) {
	var out MCPSession
	if err := c.do(ctx, "POST", "/v1/mcp/session", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
