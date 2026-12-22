package capture

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type TransparentSettings struct {
	Enforce            *bool  `json:"enforce,omitempty"`
	Fail               string `json:"fail,omitempty"`
	AllowQUIC          *bool  `json:"allow_quic,omitempty"`
	InterceptLocalhost *bool  `json:"intercept_localhost,omitempty"`
	SyntheticIPv4CIDR  string `json:"synthetic_ipv4_cidr,omitempty"`
	SyntheticIPv6CIDR  string `json:"synthetic_ipv6_cidr,omitempty"`
	RuntimeCAEnv       string `json:"runtime_ca_env,omitempty"`
}

type EffectiveTransparent struct {
	Enforce            bool
	Fail               string
	AllowQUIC          bool
	InterceptLocalhost bool
	SyntheticIPv4CIDR  string
	SyntheticIPv6CIDR  string
	RuntimeCAEnv       string
	Source             map[string]string
}

const (
	FailOpenMode   = "open"
	FailClosedMode = "closed"

	RuntimeCANone   = "none"
	RuntimeCAAgents = "agents_only"
	RuntimeCAAll    = "all"
)

var reservedRanges = []string{"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "::1/128", "fe80::/10", "ff00::/8"}

func (s TransparentSettings) Validate(inUse []netip.Prefix) error {
	switch s.Fail {
	case "", FailOpenMode, FailClosedMode:
	default:
		return fmt.Errorf("transparent fail must be open or closed")
	}
	switch s.RuntimeCAEnv {
	case "", RuntimeCANone, RuntimeCAAgents, RuntimeCAAll:
	default:
		return fmt.Errorf("transparent runtime_ca_env must be none, agents_only or all")
	}
	taken := append([]netip.Prefix{}, inUse...)
	for _, raw := range reservedRanges {
		taken = append(taken, netip.MustParsePrefix(raw))
	}
	for _, field := range []struct {
		name, value string
		four        bool
	}{{"synthetic_ipv4_cidr", s.SyntheticIPv4CIDR, true}, {"synthetic_ipv6_cidr", s.SyntheticIPv6CIDR, false}} {
		if field.value == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(field.value)
		if err != nil || prefix.Addr().Is4() != field.four {
			return fmt.Errorf("transparent %s is not a range of that family", field.name)
		}
		for _, other := range taken {
			if prefix.Overlaps(other) {
				return fmt.Errorf("transparent %s %s overlaps %s", field.name, prefix, other)
			}
		}
	}
	return nil
}

func InterfaceRanges() ([]netip.Prefix, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, addr := range addrs {
		prefix, err := netip.ParsePrefix(addr.String())
		if err != nil {
			return nil, fmt.Errorf("interface address %s: %w", addr, err)
		}
		out = append(out, prefix.Masked())
	}
	return out, nil
}

func Effective(managed, local *TransparentSettings) EffectiveTransparent {
	out := EffectiveTransparent{Enforce: true, Fail: FailClosedMode, RuntimeCAEnv: RuntimeCAAgents,
		SyntheticIPv4CIDR: "198.18.0.0/15", SyntheticIPv6CIDR: "fd00:7e1a::/48", Source: map[string]string{}}
	for _, name := range []string{"enforce", "fail", "allow_quic", "intercept_localhost", "synthetic_ipv4_cidr", "synthetic_ipv6_cidr", "runtime_ca_env"} {
		out.Source[name] = "default"
	}
	apply := func(s *TransparentSettings, source string) {
		if s == nil {
			return
		}
		flag := func(name string, value *bool, target *bool) {
			if value != nil {
				*target, out.Source[name] = *value, source
			}
		}
		text := func(name, value string, target *string) {
			if value != "" {
				*target, out.Source[name] = value, source
			}
		}
		flag("enforce", s.Enforce, &out.Enforce)
		flag("allow_quic", s.AllowQUIC, &out.AllowQUIC)
		flag("intercept_localhost", s.InterceptLocalhost, &out.InterceptLocalhost)
		text("fail", s.Fail, &out.Fail)
		text("synthetic_ipv4_cidr", s.SyntheticIPv4CIDR, &out.SyntheticIPv4CIDR)
		text("synthetic_ipv6_cidr", s.SyntheticIPv6CIDR, &out.SyntheticIPv6CIDR)
		text("runtime_ca_env", s.RuntimeCAEnv, &out.RuntimeCAEnv)
	}
	apply(local, "local")
	apply(managed, "managed")
	return out
}

func TransparentPath() (string, error) {
	state, err := StatePath()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(state), "transparent.json"), nil
}

func ReadLocalTransparent(path string) (*TransparentSettings, error) {
	body, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s TransparentSettings
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("%s is not the documented JSON object: %w", path, err)
	}
	return &s, s.Validate(nil)
}

func SetLocalTransparent(path string, managed *TransparentSettings, next TransparentSettings) error {
	inUse, err := InterfaceRanges()
	if err != nil {
		return err
	}
	if err := next.Validate(inUse); err != nil {
		return err
	}
	current := Effective(managed, nil)
	proposed := Effective(nil, &next)
	for name, source := range proposed.Source {
		if source == "local" && current.Source[name] == "managed" {
			return fmt.Errorf("%s is set by your organization and cannot be changed on this device", name)
		}
	}
	body, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, body, 0o600)
}

func (e EffectiveTransparent) Sentences() []string {
	values := map[string]string{
		"enforce": fmt.Sprint(e.Enforce), "fail": e.Fail, "allow_quic": fmt.Sprint(e.AllowQUIC),
		"intercept_localhost": fmt.Sprint(e.InterceptLocalhost), "synthetic_ipv4_cidr": e.SyntheticIPv4CIDR,
		"synthetic_ipv6_cidr": e.SyntheticIPv6CIDR, "runtime_ca_env": e.RuntimeCAEnv,
	}
	var out []string
	for name, value := range values {
		out = append(out, fmt.Sprintf("%s %s (%s)", name, value, e.Source[name]))
	}
	sort.Strings(out)
	return out
}
