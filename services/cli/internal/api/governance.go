package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"time"
)

// Blocklist is what a scan needs to enforce MCP server blocks (TENG-3921).
type Blocklist struct {
	Value       string `json:"blocklist"`
	Set         bool   `json:"set"`
	ManagedOnly bool   `json:"managed_devices_only"`
	Escrow      bool   `json:"device_escrow_enabled"`
	// CredentialStrips is the oauth_credential_striplist setting, verbatim
	// (client ids and token fingerprints, never a token).
	CredentialStrips string `json:"credential_strips"`
}

// A governance snapshot cannot be acted on until the entire response is read.
func (*Blocklist) requireCompleteJSONResponse() {}

// UnmarshalJSON refuses an incomplete governance snapshot. Missing fields must
// not be mistaken for an instruction to restore quarantined entries.
func (b *Blocklist) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return fmt.Errorf("invalid MCP governance response: expected object")
	}
	fields := make(map[string]json.RawMessage)
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("invalid MCP governance response: %w", err)
		}
		key, ok := tok.(string)
		if !ok {
			return fmt.Errorf("invalid MCP governance response: expected field name")
		}
		if _, exists := fields[key]; exists {
			return fmt.Errorf("invalid MCP governance response: duplicate field %q", key)
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return fmt.Errorf("invalid MCP governance field %q: %w", key, err)
		}
		fields[key] = value
	}
	if _, err := dec.Token(); err != nil {
		return fmt.Errorf("invalid MCP governance response: %w", err)
	}
	var result Blocklist
	for _, field := range []struct {
		name string
		dst  interface{}
	}{
		{"blocklist", &result.Value}, {"set", &result.Set},
		{"managed_devices_only", &result.ManagedOnly}, {"device_escrow_enabled", &result.Escrow},
		{"credential_strips", &result.CredentialStrips},
	} {
		value, ok := fields[field.name]
		if !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fmt.Errorf("invalid MCP governance response: missing or null field %q", field.name)
		}
		if err := json.Unmarshal(value, field.dst); err != nil {
			return fmt.Errorf("invalid MCP governance field %q: %w", field.name, err)
		}
	}
	*b = result
	return nil
}

// MCPServerBlocklist reads GET /v1/cli/mcp-servers/blocked, which accepts the
// CLI token. The dashboard route /v1/governance/settings accepts only a user
// JWT and refuses a CLI token with 401, so a machine could never read the list
// from there. It also carries the tenant's managed-devices-only and device
// escrow settings.
func (c *Client) MCPServerBlocklist(ctx context.Context) (Blocklist, error) {
	var resp Blocklist
	err := c.do(ctx, "GET", "/v1/cli/mcp-servers/blocked", nil, &resp)
	return resp, err
}

// EscrowEntry is one MCP entry this device took offline, credentials emptied.
type EscrowEntry struct {
	EscrowID     string   `json:"escrow_id,omitempty"`
	Installation string   `json:"installation_key,omitempty"`
	Server       string   `json:"server"`
	EntryKey     string   `json:"entry_key"`
	ClientID     string   `json:"client_id"`
	ItemsKey     string   `json:"items_key"`
	EntryJSON    string   `json:"entry_json"`
	StrippedKeys []string `json:"stripped_keys"`
}

// PutEscrow keeps one stripped entry in Telara.
func (c *Client) PutEscrow(ctx context.Context, e EscrowEntry) error {
	return c.do(ctx, "POST", "/v1/cli/estate-escrow", e, nil)
}

// ListEscrow returns this person's open entries for one device.
func (c *Client) ListEscrow(ctx context.Context, installationKey string) ([]EscrowEntry, error) {
	var resp struct {
		Entries []EscrowEntry `json:"entries"`
	}
	err := c.do(ctx, "GET", "/v1/cli/estate-escrow?installation_key="+url.QueryEscape(installationKey), nil, &resp)
	return resp.Entries, err
}

// RetireCollector retires this device's endpoint collector (TENG-3917), so an
// uninstalled laptop is not reported as silent. The next scan reinstates it.
func (c *Client) RetireCollector(ctx context.Context, installationKey string) (bool, error) {
	var resp struct {
		Retired bool `json:"retired"`
	}
	err := c.do(ctx, "POST", "/v1/cli/ai-estate/collector/retire", map[string]string{"installation_key": installationKey}, &resp)
	return resp.Retired, err
}

// ReceiverWait is one answer of the device receiver's held wait (TENG-3921).
type ReceiverWait struct {
	Version        string          `json:"version"`
	Changed        bool            `json:"changed"`
	CaptureProfile json.RawMessage `json:"capture_profile"`
	NetworkRules   json.RawMessage `json:"network_rules"`
}

// RegisterEstateReceiver binds the client's DPoP key (Prover) to this device.
func (c *Client) RegisterEstateReceiver(ctx context.Context, installationKey string) error {
	return c.doProved(ctx, "POST", "/v1/cli/estate-receiver/register", map[string]string{"installation_key": installationKey}, nil)
}

// WaitEstateReceiver holds the receiver's outbound connection until what this
// device enforces differs from version, or the server's hold ends. It uses a
// client whose timeout outlasts the hold.
func (c *Client) WaitEstateReceiver(ctx context.Context, installationKey, version string) (*ReceiverWait, error) {
	long := *c
	hc := *c.HTTPClient
	hc.Timeout = 90 * time.Second
	long.HTTPClient = &hc
	var resp ReceiverWait
	path := "/v1/cli/estate-receiver/wait?installation_key=" + url.QueryEscape(installationKey) + "&version=" + url.QueryEscape(version)
	if c.AppliedRulesVersion != nil {
		path += "&rules_version=" + strconv.FormatUint(c.AppliedRulesVersion(), 10)
	}
	err := long.doProved(ctx, "GET", path, nil, &resp)
	return &resp, err
}

// MarkEscrowRestored closes an entry once it is back on the device.
func (c *Client) MarkEscrowRestored(ctx context.Context, id string) error {
	return c.do(ctx, "POST", "/v1/cli/estate-escrow/"+url.PathEscape(id)+"/restored", map[string]string{}, nil)
}

type CaptureDeviceCA struct {
	CertPEM        string    `json:"cert_pem"`
	RootSerial     string    `json:"root_serial"`
	Serial         string    `json:"serial"`
	NotAfter       time.Time `json:"not_after"`
	InterceptHosts []string  `json:"intercept_hosts"`
}

func (c *Client) IssueCaptureDeviceCA(ctx context.Context, installationKey string, csrDER []byte) (*CaptureDeviceCA, error) {
	var out CaptureDeviceCA
	err := c.doProved(ctx, "POST", "/v1/cli/capture-ca/issue", map[string]any{
		"installation_key": installationKey,
		"csr_der":          csrDER,
	}, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}
