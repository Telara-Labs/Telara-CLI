package capture

import "time"

// offlineQueueCap is the most bypass events kept while Telara cannot be
// reached. The next bypass for that class is refused and the class stays
// closed until a later contact uploads the queue.
const offlineQueueCap = 10000

// offlineQueue counts bypasses while Telara is unreachable. It does not keep
// request bodies.
type offlineQueue struct {
	pending int
	closed  map[string]bool
}

// offlineDecision is what the proxy does with one call while it may be unable
// to reach Telara. Refusal is telara_unreachable when the call is not forwarded.
type offlineDecision struct {
	Forward bool
	Bypass  bool
	Refusal string
}

func (q *offlineQueue) decide(class string, mode FailMode, reachable bool) offlineDecision {
	if q.closed == nil {
		q.closed = map[string]bool{}
	}
	if reachable {
		return offlineDecision{Forward: true}
	}
	if mode != FailOpen || q.closed[class] {
		return offlineDecision{Refusal: "telara_unreachable"}
	}
	if q.pending >= offlineQueueCap {
		q.closed[class] = true
		return offlineDecision{Refusal: "telara_unreachable"}
	}
	q.pending++
	if q.pending >= offlineQueueCap {
		q.closed[class] = true
	}
	return offlineDecision{Forward: true, Bypass: true}
}

// contactClock is the one deadline owned by the last successful contact.
// A zero last contact has not started the deadline. Offline is true when now
// is at or past last plus the limit, or when the single timer has fired.
type contactClock struct {
	last  time.Time
	limit time.Duration
	fired bool
}

// Note starts the deadline again. The previous expiry no longer applies.
func (c *contactClock) Note(now time.Time, limit time.Duration) {
	c.last = now
	c.limit = limit
	c.fired = false
}

// Offline reports whether the deadline has passed.
func (c *contactClock) Offline(now time.Time) bool {
	if c.last.IsZero() {
		return false
	}
	if c.fired {
		return true
	}
	return !now.Before(c.last.Add(c.limit))
}
