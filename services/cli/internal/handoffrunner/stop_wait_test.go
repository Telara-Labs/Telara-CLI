package handoffrunner

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/api"
)

// waitControl answers the stop wait from a script and records what it was asked.
type waitControl struct {
	Control
	mu      sync.Mutex
	answers []func() (*api.HandoffRunsWait, error)
	calls   [][]string
}

func (w *waitControl) WaitHandoffRuns(ctx context.Context, _ []string, _ string, running []string) (*api.HandoffRunsWait, error) {
	w.mu.Lock()
	w.calls = append(w.calls, running)
	var next func() (*api.HandoffRunsWait, error)
	if len(w.answers) > 0 {
		next, w.answers = w.answers[0], w.answers[1:]
	}
	w.mu.Unlock()
	if next == nil {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return next()
}

func TestWatchStopClosesWhenTheRunIsListedAsStopped(t *testing.T) {
	c := &waitControl{answers: []func() (*api.HandoffRunsWait, error){
		func() (*api.HandoffRunsWait, error) { return &api.HandoffRunsWait{Changed: true, Version: "v1"}, nil },
		func() (*api.HandoffRunsWait, error) {
			return &api.HandoffRunsWait{Changed: true, Version: "v2", StoppedExecutionIDs: []string{"other", "run-1"}}, nil
		},
	}}
	r := &Runner{Control: c}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	select {
	case <-r.watchStop(ctx, "run-1", time.Millisecond):
	case <-time.After(10 * time.Second):
		t.Fatal("the stop did not arrive on the held wait")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, call := range c.calls {
		if len(call) != 1 || call[0] != "run-1" {
			t.Fatalf("the wait must name exactly the running run, got %v", call)
		}
	}
}

func TestWatchStopIgnoresAnotherRunsStopAndSurvivesAFailedWait(t *testing.T) {
	c := &waitControl{answers: []func() (*api.HandoffRunsWait, error){
		func() (*api.HandoffRunsWait, error) { return nil, errors.New("telara unreachable") },
		func() (*api.HandoffRunsWait, error) {
			return &api.HandoffRunsWait{Changed: true, StoppedExecutionIDs: []string{"other"}}, nil
		},
	}}
	r := &Runner{Control: c}
	ctx, cancel := context.WithCancel(context.Background())
	stopped := r.watchStop(ctx, "run-1", time.Millisecond)
	select {
	case <-stopped:
		t.Fatal("another run's stop must not stop this run")
	case <-time.After(2500 * time.Millisecond):
	}
	cancel()
	select {
	case <-stopped:
		t.Fatal("ending the watch must not report a stop")
	case <-time.After(50 * time.Millisecond):
	}
}

func TestWatchStopWithoutAWaiterNeverCloses(t *testing.T) {
	r := &Runner{Control: &runControl{}}
	select {
	case <-r.watchStop(context.Background(), "run-1", time.Millisecond):
		t.Fatal("a Control with no wait must leave the stop to the heartbeat report")
	case <-time.After(50 * time.Millisecond):
	}
}
