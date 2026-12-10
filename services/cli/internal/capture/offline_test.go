package capture

import "testing"

func TestOffline_DefaultIsClosed(t *testing.T) {
	var q offlineQueue
	got := q.decide("llm", DefaultProfile().Mode("llm"), false)
	if got.Forward || got.Bypass || got.Refusal != "telara_unreachable" || q.pending != 0 {
		t.Fatalf("%+v pending %d", got, q.pending)
	}
}

func TestOffline_FailOpenCountsBypass(t *testing.T) {
	var q offlineQueue
	got := q.decide("llm", FailOpen, false)
	if !got.Forward || !got.Bypass || got.Refusal != "" || q.pending != 1 {
		t.Fatalf("%+v pending %d", got, q.pending)
	}
	again := q.decide("mcp", FailOpen, false)
	if !again.Bypass || q.pending != 2 {
		t.Fatalf("%+v pending %d", again, q.pending)
	}
	reached := q.decide("llm", FailOpen, true)
	if !reached.Forward || reached.Bypass || q.pending != 2 {
		t.Fatalf("a reachable call must not count a bypass: %+v pending %d", reached, q.pending)
	}
}

func TestOffline_QueueCapSwitchesToClosed(t *testing.T) {
	q := offlineQueue{pending: offlineQueueCap - 1}
	last := q.decide("llm", FailOpen, false)
	if !last.Bypass || q.pending != offlineQueueCap || !q.closed["llm"] {
		t.Fatalf("last bypass %+v pending %d closed %v", last, q.pending, q.closed["llm"])
	}
	next := q.decide("llm", FailOpen, false)
	if next.Forward || next.Bypass || next.Refusal != "telara_unreachable" || q.pending != offlineQueueCap {
		t.Fatalf("over cap %+v pending %d", next, q.pending)
	}
	other := q.decide("mcp", FailOpen, false)
	if other.Forward || !q.closed["mcp"] {
		t.Fatalf("another class at the cap must also close: %+v", other)
	}
}
