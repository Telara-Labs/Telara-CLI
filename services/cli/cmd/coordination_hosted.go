package cmd

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/Telara-Labs/vibrations"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/mcpstdio"
)

const hostedAnswerTimeout = 15 * time.Second

type hostedUplink struct {
	mu     sync.Mutex
	in     *io.PipeWriter
	out    *bufio.Reader
	nextID int
	ready  bool
	cancel context.CancelFunc
}

func newHostedUplink(ctx context.Context, shim *mcpstdio.Shim) *hostedUplink {
	clientRead, clientWrite := io.Pipe()
	shimRead, shimWrite := io.Pipe()
	ctx, cancel := context.WithCancel(ctx)
	go func() {
		_ = shim.Run(ctx, clientRead, shimWrite, io.Discard)
		shimWrite.Close()
	}()
	return &hostedUplink{in: clientWrite, out: bufio.NewReader(shimRead), cancel: cancel}
}

func (u *hostedUplink) Close() {
	u.cancel()
	u.in.Close()
}

func (u *hostedUplink) send(frame map[string]any) error {
	raw, err := json.Marshal(frame)
	if err != nil {
		return err
	}
	_, err = u.in.Write(append(raw, '\n'))
	return err
}

func (u *hostedUplink) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	u.nextID++
	if err := u.send(map[string]any{"jsonrpc": "2.0", "id": u.nextID, "method": method, "params": params}); err != nil {
		return nil, err
	}
	type answer struct {
		line []byte
		err  error
	}
	done := make(chan answer, 1)
	go func() {
		line, err := u.out.ReadBytes('\n')
		done <- answer{line, err}
	}()
	// poll-exception: (d) a bounded wait inside one request, backed by the hosted gateway answer
	select {
	case a := <-done:
		if a.err != nil {
			return nil, fmt.Errorf("read hosted answer: %w", a.err)
		}
		var env struct {
			Result json.RawMessage `json:"result"`
			Error  *struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(a.line, &env); err != nil {
			return nil, fmt.Errorf("hosted answer is not JSON: %w", err)
		}
		if env.Error != nil {
			return nil, errors.New(env.Error.Message)
		}
		return env.Result, nil
	case <-time.After(hostedAnswerTimeout):
		return nil, errors.New("the hosted gateway did not answer in time")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (u *hostedUplink) Publish(ctx context.Context, events []coordination.Event) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.ready {
		if _, err := u.call(ctx, "initialize", map[string]any{
			"protocolVersion": "2025-06-18",
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": "telara-coordination", "version": "0.1.0"},
		}); err != nil {
			return fmt.Errorf("initialize hosted session: %w", err)
		}
		if err := u.send(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}); err != nil {
			return err
		}
		u.ready = true
	}
	for _, e := range events {
		if e.Kind != "claim" && e.Kind != "release" {
			return fmt.Errorf("event kind %q cannot be published", e.Kind)
		}
		name := e.Name
		if name == "" {
			name = e.Resource
		}
		args := map[string]any{"action": e.Kind, "node_session": e.Session, "resources": []string{name}}
		raw, err := u.call(ctx, "tools/call", map[string]any{"name": "telara_coordination_publish", "arguments": args})
		if err != nil {
			return err
		}
		var result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		}
		if err := json.Unmarshal(raw, &result); err != nil {
			return fmt.Errorf("hosted result is not readable: %w", err)
		}
		if result.IsError {
			text := "no detail"
			if len(result.Content) > 0 {
				text = result.Content[0].Text
			}
			return errors.New(strings.TrimSpace(text))
		}
	}
	return nil
}
