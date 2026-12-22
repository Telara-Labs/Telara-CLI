package capture

import (
	"context"
	"fmt"
	"net"
	"testing"
)

func queuedOwnerRequest(t *testing.T, principal string, ctx context.Context) *ownerQueuedRequest {
	t.Helper()
	server, client := net.Pipe()
	t.Cleanup(func() { server.Close(); client.Close() })
	return &ownerQueuedRequest{principal: principal, ctx: ctx, conn: server}
}

func TestOwnerFairQueueRotatesPrincipals(t *testing.T) {
	q := &ownerFairQueue{}
	for i := 0; i < ownerMaxQueuedPerPrincipal; i++ {
		if err := q.enqueue(queuedOwnerRequest(t, "busy", context.Background())); err != nil {
			t.Fatal(err)
		}
	}
	if err := q.enqueue(queuedOwnerRequest(t, "quiet", context.Background())); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"busy", "quiet", "busy"} {
		req, err := q.dequeue()
		if err != nil || req == nil || req.principal != want {
			t.Fatalf("got %+v, %v; want %s", req, err, want)
		}
	}
}

func TestOwnerFairQueueRefusesPerPrincipalAndGlobalSaturation(t *testing.T) {
	q := &ownerFairQueue{}
	for i := 0; i < ownerMaxQueuedPerPrincipal; i++ {
		if err := q.enqueue(queuedOwnerRequest(t, "same-user", context.Background())); err != nil {
			t.Fatal(err)
		}
	}
	if err := q.enqueue(queuedOwnerRequest(t, "same-user", context.Background())); err == nil {
		t.Fatal("accepted saturated principal")
	}
	if err := q.enqueue(queuedOwnerRequest(t, "another-user", context.Background())); err != nil {
		t.Fatalf("other principal refused: %v", err)
	}
	for q.size < ownerMaxQueuedRequests {
		principal := fmt.Sprintf("user-%d", q.size)
		if err := q.enqueue(queuedOwnerRequest(t, principal, context.Background())); err != nil {
			t.Fatal(err)
		}
	}
	if err := q.enqueue(queuedOwnerRequest(t, "new-user", context.Background())); err == nil {
		t.Fatal("accepted request over global queue bound")
	}
	if _, err := q.dequeue(); err != nil {
		t.Fatal(err)
	}
	if err := q.enqueue(queuedOwnerRequest(t, "new-user", context.Background())); err != nil {
		t.Fatalf("capacity was not restored: %v", err)
	}
}

func TestOwnerFairQueueReturnsCancelledRequestForRefusal(t *testing.T) {
	q := &ownerFairQueue{}
	ctx, cancel := context.WithCancel(context.Background())
	req := queuedOwnerRequest(t, "user", ctx)
	if err := q.enqueue(req); err != nil {
		t.Fatal(err)
	}
	cancel()
	got, err := q.dequeue()
	if got != req || err == nil || q.size != 0 {
		t.Fatalf("cancelled request got %+v, %v, size %d", got, err, q.size)
	}
	if _, err := q.dequeue(); err != nil {
		t.Fatal(err)
	}
	if err := q.enqueue(queuedOwnerRequest(t, "user", ctx)); err == nil {
		t.Fatal("accepted cancelled request")
	}
}

func TestOwnerFairQueueRemovesCancelledRequestWithoutWaitingForWorker(t *testing.T) {
	q := &ownerFairQueue{}
	first := queuedOwnerRequest(t, "one", context.Background())
	second := queuedOwnerRequest(t, "one", context.Background())
	other := queuedOwnerRequest(t, "two", context.Background())
	for _, req := range []*ownerQueuedRequest{first, second, other} {
		if err := q.enqueue(req); err != nil {
			t.Fatal(err)
		}
	}
	if !q.remove(first) || q.remove(first) {
		t.Fatal("removal did not remove exactly one request")
	}
	if !q.remove(second) || q.size != 1 {
		t.Fatal("principal was not removed when its queue emptied")
	}
	got, err := q.dequeue()
	if err != nil || got != other || q.size != 0 {
		t.Fatalf("remaining request %+v, %v, size %d", got, err, q.size)
	}
}
