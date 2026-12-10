package capture

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// SandboxConfig is the file a workload proxy reads at start. The profile is
// fixed until the next deploy. There is no device key and no receiver wait.
type SandboxConfig struct {
	APIURL     string `json:"api_url"`
	Listen     string `json:"listen"`
	Credential struct {
		Method    string `json:"method"`
		KeyFile   string `json:"key_file,omitempty"`
		TokenFile string `json:"token_file,omitempty"`
	} `json:"credential"`
	Profile    Profile `json:"-"`
	ListenPort int     `json:"-"`
}

// LoadSandboxConfig reads one config file. Unknown fields are refused. The
// key stays in the file. This function does not copy it into an environment
// variable and does not return the key bytes.
func LoadSandboxConfig(path string) (SandboxConfig, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return SandboxConfig{}, fmt.Errorf("sandbox config file: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var envelope struct {
		APIURL     string          `json:"api_url"`
		Listen     string          `json:"listen"`
		Credential json.RawMessage `json:"credential"`
		Profile    json.RawMessage `json:"profile"`
	}
	if err := dec.Decode(&envelope); err != nil {
		if field, ok := unknownJSONField(err); ok {
			return SandboxConfig{}, fmt.Errorf("config file has unknown field %q", field)
		}
		return SandboxConfig{}, fmt.Errorf("sandbox config file is not the documented JSON object: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != nil && !errors.Is(err, io.EOF) {
		return SandboxConfig{}, fmt.Errorf("sandbox config file is not the documented JSON object: %w", err)
	}
	listen := strings.TrimSpace(envelope.Listen)
	if listen == "" {
		listen = "127.0.0.1:18437"
	}
	host, portText, err := net.SplitHostPort(listen)
	if err != nil || host != "127.0.0.1" {
		return SandboxConfig{}, fmt.Errorf("listen %q must be a 127.0.0.1 address", listen)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return SandboxConfig{}, fmt.Errorf("listen %q must be a 127.0.0.1 address", listen)
	}
	var cred struct {
		Method    string `json:"method"`
		KeyFile   string `json:"key_file,omitempty"`
		TokenFile string `json:"token_file,omitempty"`
	}
	credDec := json.NewDecoder(bytes.NewReader(envelope.Credential))
	credDec.DisallowUnknownFields()
	if err := credDec.Decode(&cred); err != nil {
		if field, ok := unknownJSONField(err); ok {
			return SandboxConfig{}, fmt.Errorf("config file has unknown field %q", field)
		}
		return SandboxConfig{}, fmt.Errorf("sandbox config file is not the documented JSON object: %w", err)
	}
	switch cred.Method {
	case "service_key":
		if strings.TrimSpace(cred.KeyFile) == "" {
			return SandboxConfig{}, fmt.Errorf("credential.key_file is required for service_key")
		}
		if err := secretFileMode(cred.KeyFile, "key file"); err != nil {
			return SandboxConfig{}, err
		}
	case "oidc_workload":
		if strings.TrimSpace(cred.TokenFile) == "" {
			return SandboxConfig{}, fmt.Errorf("credential.token_file is required for oidc_workload")
		}
		if err := secretFileMode(cred.TokenFile, "token file"); err != nil {
			return SandboxConfig{}, err
		}
	default:
		return SandboxConfig{}, fmt.Errorf("credential.method %q is not service_key or oidc_workload", cred.Method)
	}
	if len(envelope.Profile) == 0 {
		return SandboxConfig{}, fmt.Errorf("sandbox profile is required")
	}
	profile, err := ParseProfile(envelope.Profile)
	if err != nil {
		return SandboxConfig{}, err
	}
	if strings.TrimSpace(envelope.APIURL) == "" {
		return SandboxConfig{}, fmt.Errorf("sandbox api_url is empty")
	}
	cfg := SandboxConfig{APIURL: strings.TrimSpace(envelope.APIURL), Listen: listen, Profile: profile, ListenPort: port}
	cfg.Credential.Method = cred.Method
	cfg.Credential.KeyFile = cred.KeyFile
	cfg.Credential.TokenFile = cred.TokenFile
	return cfg, nil
}

func unknownJSONField(err error) (string, bool) {
	const marker = "unknown field "
	msg := err.Error()
	i := strings.Index(msg, marker)
	if i < 0 {
		return "", false
	}
	field := msg[i+len(marker):]
	field = strings.Trim(field, "\" ")
	if cut := strings.IndexAny(field, "\" \n"); cut >= 0 {
		field = field[:cut]
	}
	if field == "" {
		return "", false
	}
	return field, true
}

func secretFileMode(path, name string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("credential %s cannot be read: %w", name, err)
	}
	if info.IsDir() {
		return fmt.Errorf("credential %s cannot be read: %s is a directory", name, path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s is readable by group or others (mode %04o); refusing to start", name, info.Mode().Perm())
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("credential %s cannot be read: %w", name, err)
	}
	if strings.TrimSpace(string(body)) == "" {
		return fmt.Errorf("credential %s is empty", name)
	}
	return nil
}

// RefreshDeadline is sixty seconds before the session expiry.
func RefreshDeadline(exp time.Time) (time.Time, error) {
	if exp.IsZero() {
		return time.Time{}, fmt.Errorf("sandbox token expiry is empty")
	}
	return exp.Add(-60 * time.Second), nil
}

// StartSession exchanges once. A refusal returns that error and arms no
// refresh. A success arms one timer at the refresh deadline.
// poll-exception: (e) the deadline is the token expiry, not a scan.
func StartSession(exp time.Time, exchange func() error) (*time.Timer, error) {
	if exchange == nil {
		return nil, fmt.Errorf("sandbox session exchange is not configured")
	}
	if err := exchange(); err != nil {
		return nil, err
	}
	deadline, err := RefreshDeadline(exp)
	if err != nil {
		return nil, err
	}
	wait := time.Until(deadline)
	if wait <= 0 {
		return nil, fmt.Errorf("sandbox refresh deadline has passed")
	}
	return time.AfterFunc(wait, func() { _ = exchange() }), nil
}

// SessionGrant is the minted session. The platform token is not kept.
type SessionGrant struct {
	Token     string
	ExpiresAt time.Time
}

// sandboxExchangePost is one bounded request.
// poll-exception: (d) a bounded wait inside one exchange.
var sandboxExchangePost = postSandboxExchange

func postSandboxExchange(ctx context.Context, endpoint, bearer string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16+1))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	if len(body) > 1<<16 {
		return resp.StatusCode, nil, fmt.Errorf("sandbox session exchange response is too large")
	}
	return resp.StatusCode, body, nil
}

// ExchangeWorkloadSession posts the platform token to /v1/mcp/session and
// returns the minted session. The platform token is not returned and is not
// put in an error.
func ExchangeWorkloadSession(ctx context.Context, apiURL, tokenFile string, post func(context.Context, string, string) (int, []byte, error)) (SessionGrant, error) {
	if strings.TrimSpace(apiURL) == "" || post == nil {
		return SessionGrant{}, fmt.Errorf("sandbox session exchange is not configured")
	}
	raw, err := os.ReadFile(tokenFile)
	if err != nil {
		return SessionGrant{}, fmt.Errorf("credential token file cannot be read: %w", err)
	}
	platform := strings.TrimSpace(string(raw))
	if platform == "" {
		return SessionGrant{}, fmt.Errorf("credential token file is empty")
	}
	status, body, err := post(ctx, strings.TrimRight(apiURL, "/")+"/v1/mcp/session", platform)
	if err != nil {
		return SessionGrant{}, fmt.Errorf("sandbox session exchange: %w", err)
	}
	if status != http.StatusOK {
		return SessionGrant{}, fmt.Errorf("sandbox session exchange refused (%d)", status)
	}
	var parsed struct {
		SessionToken string `json:"session_token"`
		ExpiresAt    int64  `json:"expires_at"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return SessionGrant{}, fmt.Errorf("sandbox session exchange response is not the documented JSON object")
	}
	if parsed.SessionToken == "" || strings.Contains(parsed.SessionToken, platform) {
		return SessionGrant{}, fmt.Errorf("sandbox session exchange returned no session")
	}
	if parsed.ExpiresAt <= 0 {
		return SessionGrant{}, fmt.Errorf("sandbox token expiry is empty")
	}
	return SessionGrant{Token: parsed.SessionToken, ExpiresAt: time.Unix(parsed.ExpiresAt, 0).UTC()}, nil
}

// RunSandbox listens with the profile from the file. It does not write the
// laptop state file, does not register a device, and does not wait on the
// receiver. A service key is read into the process and is not written to the
// environment. An oidc workload exchanges once before it listens.
func RunSandbox(ctx context.Context, cfg SandboxConfig) error {
	proxy, timer, err := prepareSandbox(ctx, cfg)
	if err != nil {
		return err
	}
	if timer != nil {
		defer timer.Stop()
	}
	ln, err := listenCapture(cfg.ListenPort)
	if err != nil {
		return err
	}
	defer ln.Close()
	return proxy.Serve(ctx, ln)
}

func prepareSandbox(ctx context.Context, cfg SandboxConfig) (*Proxy, *time.Timer, error) {
	proxy, err := sandboxProxy(cfg)
	if err != nil {
		return nil, nil, err
	}
	if cfg.Credential.Method != "oidc_workload" {
		return proxy, nil, nil
	}
	grant, err := ExchangeWorkloadSession(ctx, cfg.APIURL, cfg.Credential.TokenFile, sandboxExchangePost)
	if err != nil {
		return nil, nil, err
	}
	proxy.setSessionKey(grant.Token)
	deadline, err := RefreshDeadline(grant.ExpiresAt)
	if err != nil {
		return nil, nil, err
	}
	wait := time.Until(deadline)
	if wait <= 0 {
		return nil, nil, fmt.Errorf("sandbox refresh deadline has passed")
	}
	// poll-exception: (e) the deadline is the token expiry, not a scan.
	timer := time.AfterFunc(wait, func() {
		next, err := ExchangeWorkloadSession(context.Background(), cfg.APIURL, cfg.Credential.TokenFile, sandboxExchangePost)
		if err != nil {
			return
		}
		proxy.setSessionKey(next.Token)
	})
	return proxy, timer, nil
}

func sandboxProxy(cfg SandboxConfig) (*Proxy, error) {
	profile := cfg.Profile
	proxy := &Proxy{
		APIURL:     cfg.APIURL,
		Profile:    func() Profile { return profile },
		ServiceUID: os.Getuid(),
		Identify:   identifyAccepted,
	}
	if cfg.Credential.Method != "service_key" {
		return proxy, nil
	}
	body, err := os.ReadFile(cfg.Credential.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("credential key file cannot be read: %w", err)
	}
	key := strings.TrimSpace(string(body))
	if key == "" {
		return nil, fmt.Errorf("credential key file is empty")
	}
	proxy.MCPKey = key
	return proxy, nil
}
