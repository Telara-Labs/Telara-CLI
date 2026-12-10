package capture

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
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
	FailMode            map[string]FailMode `json:"fail_mode"`
	MaxOfflineSeconds   int                 `json:"max_offline_seconds"`
	KnownAIDestinations []string            `json:"known_ai_destinations"`
	BlockedDestinations []string            `json:"blocked_destinations"`
	PinnedVersion       string              `json:"pinned_version"`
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
	return profile, nil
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
