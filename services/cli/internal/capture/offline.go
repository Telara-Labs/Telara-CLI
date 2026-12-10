package capture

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
