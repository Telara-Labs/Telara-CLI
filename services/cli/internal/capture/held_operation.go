package capture

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

var ErrNotReleased = errors.New("approval no longer valid")

type PendingOperation struct {
	ID           string
	ConnectionID string
	Statements   [][]byte
}

func (o PendingOperation) Digest() (string, error) {
	if o.ID == "" || o.ConnectionID == "" || len(o.Statements) == 0 {
		return "", errors.New("a held operation needs an id, a connection and its complete statements")
	}
	parts := []any{o.ConnectionID}
	for _, statement := range o.Statements {
		if statement == nil {
			return "", errors.New("the statement history is incomplete")
		}
		parts = append(parts, statement)
	}
	encoded, err := json.Marshal(parts)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

type ApprovalDecision struct {
	Approved bool
	Digest   string
}

type Release struct {
	Claim   func(ctx context.Context, digest string) error
	Execute func(ctx context.Context) error
}

type heldEntry struct {
	decision chan ApprovalDecision
	revoked  chan struct{}
	once     sync.Once
}

type HeldOperations struct {
	mu   sync.Mutex
	held map[string]*heldEntry
}

func NewHeldOperations() *HeldOperations {
	return &HeldOperations{held: map[string]*heldEntry{}}
}

func (h *HeldOperations) Hold(connection context.Context, op PendingOperation, expires time.Time, release Release) error {
	digest, err := op.Digest()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNotReleased, err)
	}
	if release.Claim == nil || release.Execute == nil {
		return fmt.Errorf("%w: no release path", ErrNotReleased)
	}
	entry := &heldEntry{decision: make(chan ApprovalDecision, 1), revoked: make(chan struct{})}
	h.mu.Lock()
	if _, exists := h.held[op.ID]; exists {
		h.mu.Unlock()
		return fmt.Errorf("%w: the operation is already held", ErrNotReleased)
	}
	h.held[op.ID] = entry
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.held, op.ID)
		h.mu.Unlock()
	}()

	ctx, cancel := context.WithDeadline(connection, expires)
	defer cancel()
	var decision ApprovalDecision
	select {
	case decision = <-entry.decision:
	case <-entry.revoked:
		return fmt.Errorf("%w: revoked", ErrNotReleased)
	case <-ctx.Done():
		return fmt.Errorf("%w: %w", ErrNotReleased, ctx.Err())
	}
	if !decision.Approved {
		return fmt.Errorf("%w: denied", ErrNotReleased)
	}
	if decision.Digest != digest {
		return fmt.Errorf("%w: the operation differs from the approved one", ErrNotReleased)
	}
	stopped := func() error {
		select {
		case <-entry.revoked:
			return errors.New("revoked")
		default:
			return ctx.Err()
		}
	}
	if err := stopped(); err != nil {
		return fmt.Errorf("%w: %w", ErrNotReleased, err)
	}
	if err := release.Claim(ctx, digest); err != nil {
		return fmt.Errorf("%w: %w", ErrNotReleased, err)
	}
	if err := stopped(); err != nil {
		return fmt.Errorf("%w: %w", ErrNotReleased, err)
	}
	return release.Execute(ctx)
}

func (h *HeldOperations) Resolve(operationID string, decision ApprovalDecision) bool {
	h.mu.Lock()
	entry := h.held[operationID]
	h.mu.Unlock()
	if entry == nil {
		return false
	}
	select {
	case entry.decision <- decision:
		return true
	default:
		return false
	}
}

func (h *HeldOperations) Revoke(operationID string) {
	h.mu.Lock()
	entry := h.held[operationID]
	h.mu.Unlock()
	if entry != nil {
		entry.once.Do(func() { close(entry.revoked) })
	}
}
