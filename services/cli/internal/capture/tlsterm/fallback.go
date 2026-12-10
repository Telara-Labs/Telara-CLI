package tlsterm

import (
	"fmt"
	"time"
)

const (
	fallbackWindow = 10 * time.Minute
	fallbackFor    = 24 * time.Hour
	fallbackAt     = 3
)

// PinnedEvent is the metadata recorded when a pair stops being intercepted.
// It has no body, prompt, or certificate.
type PinnedEvent struct {
	Class   string
	Process string
	Host    string
	At      time.Time
}

// Fallback counts handshake failures for one process at one host. The third
// failure inside ten minutes stops interception of that pair for 24 hours.
type Fallback struct {
	failures map[string][]time.Time
	until    map[string]time.Time
	Events   []PinnedEvent
}

// HandshakeFailed records one failure. It returns whether the pair is now in
// fallback.
func (f *Fallback) HandshakeFailed(process, host string, at time.Time) bool {
	if f.failures == nil {
		f.failures = map[string][]time.Time{}
		f.until = map[string]time.Time{}
	}
	key := process + "\n" + host
	if until, ok := f.until[key]; ok && at.Before(until) {
		return true
	}
	var kept []time.Time
	for _, earlier := range f.failures[key] {
		if at.Sub(earlier) <= fallbackWindow {
			kept = append(kept, earlier)
		}
	}
	kept = append(kept, at)
	f.failures[key] = kept
	if len(kept) >= fallbackAt {
		f.until[key] = at.Add(fallbackFor)
		f.failures[key] = nil
		f.Events = append(f.Events, PinnedEvent{Class: "pinned_or_untrusting", Process: process, Host: host, At: at})
		return true
	}
	return false
}

// IsFallback reports whether interception is off for the pair at that time.
func (f *Fallback) IsFallback(process, host string, at time.Time) bool {
	if f == nil || f.until == nil {
		return false
	}
	until, ok := f.until[process+"\n"+host]
	return ok && at.Before(until)
}

// String keeps the event class stable for the test.
func (e PinnedEvent) String() string {
	return fmt.Sprintf("%s %s %s", e.Class, e.Process, e.Host)
}
