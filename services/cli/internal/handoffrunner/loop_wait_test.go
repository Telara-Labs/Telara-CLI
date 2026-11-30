package handoffrunner

import (
	"context"
	"testing"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/api"
)

// The real client offers the long-poll, so the runner's Loop waits instead of listing on a timer.
func TestAPIClientIsAWaiter(t *testing.T) {
	var c any = &api.Client{}
	if _, ok := c.(Waiter); !ok {
		t.Fatal("*api.Client must implement Waiter")
	}
}

func TestSleepCtxEndsWithTheContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if sleepCtx(ctx, time.Hour) {
		t.Fatal("a cancelled context must end the sleep")
	}
	if !sleepCtx(context.Background(), time.Millisecond) {
		t.Fatal("an elapsed sleep must report true")
	}
}
