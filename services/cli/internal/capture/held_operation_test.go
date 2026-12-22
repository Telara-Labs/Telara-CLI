package capture

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHeldOperationExactlyOnce(t *testing.T) {
	op := PendingOperation{ID: "op", ConnectionID: "c", Statements: [][]byte{[]byte("delete from t")}}
	digest, err := op.Digest()
	require.NoError(t, err)

	type run struct {
		claimErr error
		expires  time.Duration
		act      func(h *HeldOperations, disconnect context.CancelFunc)
		sent     int64
	}
	approve := func(h *HeldOperations) { h.Resolve("op", ApprovalDecision{Approved: true, Digest: digest}) }
	cases := map[string]run{
		"approved": {act: func(h *HeldOperations, _ context.CancelFunc) {
			var group sync.WaitGroup
			for i := 0; i < 8; i++ {
				group.Add(1)
				go func() { defer group.Done(); approve(h) }()
			}
			group.Wait()
		}, sent: 1},
		"denied": {act: func(h *HeldOperations, _ context.CancelFunc) { h.Resolve("op", ApprovalDecision{Digest: digest}) }},
		"changed": {act: func(h *HeldOperations, _ context.CancelFunc) {
			h.Resolve("op", ApprovalDecision{Approved: true, Digest: "other"})
		}},
		"revoked":          {act: func(h *HeldOperations, _ context.CancelFunc) { h.Revoke("op"); h.Revoke("op"); approve(h) }},
		"disconnected":     {act: func(h *HeldOperations, disconnect context.CancelFunc) { disconnect(); approve(h) }},
		"expired":          {expires: 20 * time.Millisecond, act: func(*HeldOperations, context.CancelFunc) {}},
		"identity revoked": {claimErr: errors.New("user disabled"), act: func(h *HeldOperations, _ context.CancelFunc) { approve(h) }},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			h := NewHeldOperations()
			connection, disconnect := context.WithCancel(context.Background())
			defer disconnect()
			var sent atomic.Int64
			expires := c.expires
			if expires == 0 {
				expires = 10 * time.Second
			}
			done := make(chan error, 1)
			go func() {
				done <- h.Hold(connection, op, time.Now().Add(expires), Release{
					Claim:   func(context.Context, string) error { return c.claimErr },
					Execute: func(context.Context) error { sent.Add(1); return nil },
				})
			}()
			require.Eventually(t, func() bool {
				h.mu.Lock()
				defer h.mu.Unlock()
				return h.held["op"] != nil
			}, time.Second, time.Millisecond)
			c.act(h, disconnect)
			err := <-done
			assert.Equal(t, c.sent, sent.Load())
			if c.sent == 0 {
				assert.ErrorIs(t, err, ErrNotReleased)
			} else {
				assert.NoError(t, err)
			}
			assert.False(t, h.Resolve("op", ApprovalDecision{Approved: true, Digest: digest}))
		})
	}
}
