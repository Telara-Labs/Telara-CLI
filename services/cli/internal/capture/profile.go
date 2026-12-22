package capture

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
)

// FailMode is how the capture client behaves when Telara cannot be reached.
type FailMode string

const (
	FailClosed FailMode = "fail_closed"
	FailOpen   FailMode = "fail_open"
)

// Profile is the device copy of the capture_profile governance setting.
// It has no rule fields. The integration-service parser accepts the same JSON
// and the same golden checksum.
type Profile struct {
	FailMode            map[string]FailMode  `json:"fail_mode"`
	MaxOfflineSeconds   int                  `json:"max_offline_seconds"`
	KnownAIDestinations []string             `json:"known_ai_destinations"`
	BlockedDestinations []string             `json:"blocked_destinations"`
	PinnedVersion       string               `json:"pinned_version"`
	Intercept           []string             `json:"intercept,omitempty"`
	MetadataOnlyHosts   []string             `json:"metadata_only_hosts,omitempty"`
	BlockQUIC           bool                 `json:"block_quic,omitempty"`
	PromptDryRun        bool                 `json:"prompt_dry_run,omitempty"`
	CASerial            string               `json:"ca_serial,omitempty"`
	TrustCheck          bool                 `json:"trust_check,omitempty"`
	SWG                 SWGConfig            `json:"swg,omitempty"`
	Transparent         *TransparentSettings `json:"transparent,omitempty"`
}

// SWGConfig says how this device meets an existing web gateway. An empty mode
// means none.
type SWGConfig struct {
	Mode          string `json:"mode,omitempty"`
	UpstreamProxy string `json:"upstream_proxy,omitempty"`
}

// DefaultProfile is what a tenant gets before anyone sets a profile.
func DefaultProfile() Profile {
	return Profile{
		FailMode:          map[string]FailMode{"llm": FailClosed, "mcp": FailClosed, "other": FailClosed},
		MaxOfflineSeconds: 600,
	}
}

// Mode returns the fail mode for a class. An unknown class is closed.
func (p Profile) Mode(class string) FailMode {
	if mode, ok := p.FailMode[class]; ok && mode != "" {
		return mode
	}
	return FailClosed
}

var captureHostPattern = regexp.MustCompile(`^(\*\.)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)

// ParseProfile reads the same JSON ParseCaptureProfile accepts. Unknown fields
// are refused. The CLI cannot import the integration module, so the checks are repeated.
func ParseProfile(raw []byte) (Profile, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var profile Profile
	if err := dec.Decode(&profile); err != nil {
		return Profile{}, fmt.Errorf("capture_profile is not the documented JSON object: %w", err)
	}
	if len(profile.FailMode) != 3 || profile.FailMode["llm"] == "" || profile.FailMode["mcp"] == "" || profile.FailMode["other"] == "" {
		return Profile{}, fmt.Errorf("capture_profile fail_mode must name llm, mcp and other")
	}
	for _, key := range []string{"llm", "mcp", "other"} {
		switch profile.FailMode[key] {
		case FailClosed, FailOpen:
		default:
			return Profile{}, fmt.Errorf("capture_profile fail_mode value %q is not fail_closed or fail_open", profile.FailMode[key])
		}
	}
	if profile.MaxOfflineSeconds < 30 || profile.MaxOfflineSeconds > 86400 {
		return Profile{}, fmt.Errorf("capture_profile max_offline_seconds must be 30 to 86400")
	}
	if len(profile.KnownAIDestinations) > 2048 {
		return Profile{}, fmt.Errorf("capture_profile known_ai_destinations has more than 2048 entries")
	}
	if len(profile.BlockedDestinations) > 2048 {
		return Profile{}, fmt.Errorf("capture_profile blocked_destinations has more than 2048 entries")
	}
	for _, pattern := range profile.KnownAIDestinations {
		if err := captureHost(pattern); err != nil {
			return Profile{}, err
		}
	}
	for _, pattern := range profile.BlockedDestinations {
		if err := captureHost(pattern); err != nil {
			return Profile{}, err
		}
		if telaraHost(pattern) {
			return Profile{}, fmt.Errorf("capture_profile blocked destination %q is a Telara host", pattern)
		}
	}
	if err := profile.validateIntercept(); err != nil {
		return Profile{}, err
	}
	return profile, nil
}

func (p Profile) validateIntercept() error {
	if len(p.Intercept) > 256 {
		return fmt.Errorf("capture_profile intercept has more than 256 entries")
	}
	if len(p.MetadataOnlyHosts) > 2048 {
		return fmt.Errorf("capture_profile metadata_only_hosts has more than 2048 entries")
	}
	meta := map[string]bool{}
	for _, pattern := range p.MetadataOnlyHosts {
		if err := captureHost(pattern); err != nil {
			return err
		}
		meta[pattern] = true
	}
	for _, pattern := range p.Intercept {
		if err := captureHost(pattern); err != nil {
			return err
		}
		if meta[pattern] {
			return fmt.Errorf("capture_profile intercept host %q is also in metadata_only_hosts", pattern)
		}
	}
	if p.CASerial != "" && !caSerialPattern.MatchString(p.CASerial) {
		return fmt.Errorf("capture_profile ca_serial %q is not lowercase hex", p.CASerial)
	}
	if p.Transparent != nil {
		if err := p.Transparent.Validate(nil); err != nil {
			return fmt.Errorf("capture_profile %w", err)
		}
	}
	return validateSWG(p.SWG)
}

var caSerialPattern = regexp.MustCompile(`^[0-9a-f]{1,40}$`)

func validateSWG(swg SWGConfig) error {
	switch swg.Mode {
	case "", "none", "chain", "bypass_only":
	default:
		return fmt.Errorf("capture_profile swg mode must be none, chain or bypass_only")
	}
	if swg.Mode == "chain" && !proxyHostPort(swg.UpstreamProxy) {
		return fmt.Errorf("capture_profile swg chain needs upstream_proxy host:port")
	}
	return nil
}

func proxyHostPort(value string) bool {
	host, port, err := net.SplitHostPort(value)
	if err != nil || host == "" || port == "" {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n > 0 && n < 65536 && captureHostPattern.MatchString(host)
}

// BlockDestination adds one host to blocked_destinations and validates the
// result with ParseProfile. A host that is already listed is unchanged. A
// refused host leaves the profile as it was. The settings PUT is not this
// function.
func BlockDestination(profile Profile, host string) (Profile, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return profile, fmt.Errorf("capture_profile host pattern %q is not a host or *.host", host)
	}
	for _, existing := range profile.BlockedDestinations {
		if existing == host {
			return profile, nil
		}
	}
	next := profile
	next.BlockedDestinations = append(append([]string{}, profile.BlockedDestinations...), host)
	raw, err := json.Marshal(next)
	if err != nil {
		return profile, err
	}
	parsed, err := ParseProfile(raw)
	if err != nil {
		return profile, err
	}
	return parsed, nil
}

// ApplyWaitProfile swaps in the profile from a receiver wait. An empty or null
// body keeps the current profile. A malformed body also keeps it, and the error
// says the profile was refused, so the caller does not apply a partial parse.
func ApplyWaitProfile(current Profile, raw json.RawMessage) (Profile, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return current, nil
	}
	next, err := ParseProfile(trimmed)
	if err != nil {
		return current, fmt.Errorf("capture profile refused: %w", err)
	}
	return next, nil
}

func captureHost(pattern string) error {
	if !captureHostPattern.MatchString(strings.ToLower(strings.TrimSpace(pattern))) || pattern != strings.ToLower(pattern) {
		return fmt.Errorf("capture_profile host pattern %q is not a host or *.host", pattern)
	}
	return nil
}

func telaraHost(pattern string) bool {
	base := strings.TrimPrefix(strings.ToLower(pattern), "*.")
	return base == "telara.dev" || strings.HasSuffix(base, ".telara.dev")
}

// CaptureProfileGolden is the same bytes the integration-service parser hashes.
func CaptureProfileGolden() []byte {
	return bytes.TrimSpace([]byte(`{"fail_mode":{"llm":"fail_closed","mcp":"fail_closed","other":"fail_closed"},"max_offline_seconds":600,"known_ai_destinations":["llm.corp.example.com"],"blocked_destinations":["api.moonshot.cn"],"pinned_version":""}`))
}
