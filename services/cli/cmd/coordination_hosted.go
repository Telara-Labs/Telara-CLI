package cmd

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Telara-Labs/vibrations"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/mcpstdio"
)

const (
	hostedAnswerTimeout = 15 * time.Second
	hostedToolTimeout   = 75 * time.Second
)

type hostedUplink struct {
	mu     sync.Mutex
	in     *io.PipeWriter
	lines  chan []byte
	nextID int
	ready  bool
	cancel context.CancelFunc
}

var (
	_ coordination.Uplink = (*hostedUplink)(nil)
	_ coordination.Remote = (*hostedUplink)(nil)
)

func newHostedUplink(ctx context.Context, shim *mcpstdio.Shim) *hostedUplink {
	clientRead, clientWrite := io.Pipe()
	shimRead, shimWrite := io.Pipe()
	ctx, cancel := context.WithCancel(ctx)
	go func() {
		_ = shim.Run(ctx, clientRead, shimWrite, io.Discard)
		shimWrite.Close()
	}()
	lines := make(chan []byte)
	go func() {
		defer close(lines)
		out := bufio.NewReader(shimRead)
		for {
			line, err := out.ReadBytes('\n')
			if err != nil {
				return
			}
			select {
			case lines <- line:
			case <-ctx.Done():
				return
			}
		}
	}()
	return &hostedUplink{in: clientWrite, lines: lines, cancel: cancel}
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

func (u *hostedUplink) call(ctx context.Context, limit time.Duration, method string, params any) (json.RawMessage, error) {
	u.nextID++
	id := u.nextID
	sent := make(chan error, 1)
	go func() {
		sent <- u.send(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	}()
	timeout := time.NewTimer(limit)
	defer timeout.Stop()
	for {
		// poll-exception: (d) a bounded wait inside one request, backed by the hosted gateway answer
		select {
		case err := <-sent:
			if err != nil {
				return nil, err
			}
			sent = nil
		case line, open := <-u.lines:
			if !open {
				return nil, errors.New("the hosted connection is closed")
			}
			var env struct {
				ID     json.RawMessage `json:"id"`
				Result json.RawMessage `json:"result"`
				Error  *struct {
					Message string `json:"message"`
				} `json:"error"`
			}
			if err := json.Unmarshal(line, &env); err != nil {
				return nil, fmt.Errorf("hosted answer is not JSON: %w", err)
			}
			if string(env.ID) != strconv.Itoa(id) {
				continue
			}
			if env.Error != nil {
				return nil, errors.New(env.Error.Message)
			}
			return env.Result, nil
		case <-timeout.C:
			return nil, errors.New("the hosted gateway did not answer in time, so this call may still have taken effect")
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (u *hostedUplink) tool(ctx context.Context, limit time.Duration, name string, args map[string]any) (string, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.ready {
		if _, err := u.call(ctx, hostedAnswerTimeout, "initialize", map[string]any{
			"protocolVersion": "2025-06-18",
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": "telara-coordination", "version": "0.1.0"},
		}); err != nil {
			return "", fmt.Errorf("initialize hosted session: %w", err)
		}
		if err := u.send(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}); err != nil {
			return "", err
		}
		u.ready = true
	}
	raw, err := u.call(ctx, limit, "tools/call", map[string]any{"name": name, "arguments": args})
	if err != nil {
		return "", err
	}
	var result struct {
		IsError bool `json:"isError"`
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return "", fmt.Errorf("hosted result is not readable: %w", err)
	}
	parts := make([]string, 0, len(result.Content))
	for _, c := range result.Content {
		if text := strings.TrimSpace(c.Text); text != "" {
			parts = append(parts, text)
		}
	}
	text := strings.Join(parts, "\n\n")
	if text == "" {
		return "", errors.New("the hosted gateway answered without text")
	}
	if result.IsError {
		return "", errors.New(text)
	}
	return text, nil
}

func (u *hostedUplink) Call(ctx context.Context, tool string, args map[string]any) (string, error) {
	return u.tool(ctx, hostedToolTimeout, "telara_"+tool, args)
}

func (u *hostedUplink) Publish(ctx context.Context, events []coordination.Event) error {
	for _, e := range events {
		if e.Kind != "claim" && e.Kind != "release" {
			return fmt.Errorf("event kind %q cannot be published", e.Kind)
		}
		name := e.Name
		if name == "" {
			name = e.Resource
		}
		if _, err := u.tool(ctx, hostedAnswerTimeout, "telara_coordination_publish",
			map[string]any{"action": e.Kind, "node_session": e.Session, "resources": []string{name}}); err != nil {
			return err
		}
	}
	return nil
}
