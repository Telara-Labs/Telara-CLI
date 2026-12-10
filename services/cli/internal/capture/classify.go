package capture

import (
	"fmt"
	"net"
	"strings"
)

// HostSet matches catalog-known AI hosts. An unknown host does not match.
// An IP literal never matches, including when a pattern names that IP.
type HostSet struct {
	exact    map[string]bool
	suffixes []string
}

// NewHostSet accepts exact hosts and *.suffix patterns. The match is case
// folded and a trailing dot is ignored.
func NewHostSet(patterns []string) (*HostSet, error) {
	set := &HostSet{exact: map[string]bool{}}
	for _, pattern := range patterns {
		pattern = normalizeHost(pattern)
		if pattern == "" {
			return nil, fmt.Errorf("known host pattern is empty")
		}
		if strings.HasPrefix(pattern, "*.") {
			suffix := strings.TrimPrefix(pattern, "*.")
			if suffix == "" || strings.Contains(suffix, "*") || net.ParseIP(suffix) != nil {
				return nil, fmt.Errorf("known host pattern %q is not a host or *.host", pattern)
			}
			set.suffixes = append(set.suffixes, suffix)
			continue
		}
		if strings.Contains(pattern, "*") || net.ParseIP(pattern) != nil {
			return nil, fmt.Errorf("known host pattern %q is not a host or *.host", pattern)
		}
		set.exact[pattern] = true
	}
	return set, nil
}

// Match reports whether host is a known AI destination. An IP literal is
// never a match.
func (h *HostSet) Match(host string) bool {
	if h == nil {
		return false
	}
	host = normalizeHost(host)
	if host == "" || net.ParseIP(host) != nil {
		return false
	}
	if h.exact[host] {
		return true
	}
	for _, suffix := range h.suffixes {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

func normalizeHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	return strings.TrimSuffix(host, ".")
}
