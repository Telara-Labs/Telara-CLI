package capture

import (
	"fmt"
	"net"
	"strings"
	"time"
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

const (
	// SightKnown is a catalog-known AI host. It is the only host that is recorded.
	SightKnown = "known"
	// SightUnseen is a host the device cannot call AI. It is not a clean estate.
	SightUnseen = "unseen"
)

// SightResult is the classification of one destination. First is set only
// when a known host was stored for the first time.
type SightResult struct {
	Sight string
	First bool
	Pair  Pair
}

// NoteKnown records a connection only when the host is in the known set and
// the process identity is present. An unknown host is unseen and is not
// written. A nil set, a nil store, or a missing process is an error, because
// those are not evidence that the estate is clean.
func NoteKnown(set *HostSet, store *ObservedStore, pair Pair, bytes int64, blocked bool, now time.Time) (SightResult, error) {
	if set == nil {
		return SightResult{}, fmt.Errorf("capture classification is not configured")
	}
	if !set.Match(pair.Host) {
		return SightResult{Sight: SightUnseen}, nil
	}
	if store == nil {
		return SightResult{}, fmt.Errorf("capture observation store is not configured")
	}
	if pair.ProcessIdentity == "" {
		return SightResult{}, fmt.Errorf("capture observation has no process identity")
	}
	first, err := store.Record(pair, bytes, blocked, now)
	if err != nil {
		return SightResult{}, err
	}
	return SightResult{Sight: SightKnown, First: first, Pair: pair}, nil
}

func normalizeHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	return strings.TrimSuffix(host, ".")
}
