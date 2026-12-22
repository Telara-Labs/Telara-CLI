package mcpguard

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/hooks"
)

const ClientName = "mcp_guard"

const UncheckedReason = "Telara could not check this call, so it was not run."

type Guard struct {
	Server   string
	Evaluate func(ctx context.Context, tool string, args map[string]any) (hooks.Verdict, error)
}

type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) line(b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.w.Write(b); err != nil {
		return err
	}
	if len(b) == 0 || b[len(b)-1] != '\n' {
		_, err := s.w.Write([]byte{'\n'})
		return err
	}
	return nil
}

func (g Guard) Run(ctx context.Context, clientIn io.Reader, clientOut io.Writer, serverIn io.WriteCloser, serverOut io.Reader) error {
	out := &syncWriter{w: clientOut}
	toClient := make(chan error, 1)
	go func() {
		r := bufio.NewReader(serverOut)
		for {
			line, err := r.ReadBytes('\n')
			if len(line) > 0 {
				if werr := out.line(line); werr != nil {
					toClient <- werr
					return
				}
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					err = nil
				}
				toClient <- err
				return
			}
		}
	}()

	r := bufio.NewReader(clientIn)
	var inErr error
	for {
		line, err := r.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			forward, reply := g.filter(ctx, line)
			if reply != nil {
				if werr := out.line(reply); werr != nil {
					inErr = werr
					break
				}
			}
			if forward {
				if _, werr := serverIn.Write(line); werr != nil {
					inErr = fmt.Errorf("write to the MCP server: %w", werr)
					break
				}
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				inErr = err
			}
			break
		}
	}
	closeErr := serverIn.Close()
	outErr := <-toClient
	return errors.Join(inErr, outErr, closeErr)
}

type message struct {
	id      json.RawMessage
	request bool
	call    bool
	tool    string
	args    map[string]any
	bad     bool
}

func (g Guard) filter(ctx context.Context, line []byte) (bool, []byte) {
	trimmed := bytes.TrimSpace(line)
	if err := uniqueKeys(trimmed); err != nil {
		return false, rpcError(nil, -32700, "Telara could not read this message, so it was not run: "+err.Error())
	}
	batch := trimmed[0] == '['
	var raws []json.RawMessage
	if batch {
		if err := json.Unmarshal(trimmed, &raws); err != nil {
			return false, rpcError(nil, -32700, "Telara could not read this message, so it was not run.")
		}
	} else {
		raws = []json.RawMessage{trimmed}
	}
	msgs := make([]message, len(raws))
	denial := ""
	for i, raw := range raws {
		m, err := parseMessage(raw)
		if err != nil {
			return false, rpcError(nil, -32700, "Telara could not read this message, so it was not run.")
		}
		msgs[i] = m
		if !m.call || denial != "" {
			continue
		}
		denial = g.decide(ctx, m)
	}
	if denial == "" {
		return true, nil
	}
	var replies []json.RawMessage
	for _, m := range msgs {
		if !m.request {
			continue
		}
		if m.call {
			replies = append(replies, toolError(m.id, denial))
		} else {
			replies = append(replies, rpcError(m.id, -32000, denial))
		}
	}
	switch {
	case len(replies) == 0:
		return false, nil
	case !batch:
		return false, replies[0]
	}
	out, err := json.Marshal(replies)
	if err != nil {
		return false, rpcError(nil, -32603, UncheckedReason)
	}
	return false, out
}

func (g Guard) decide(ctx context.Context, m message) string {
	if m.bad || m.tool == "" {
		return UncheckedReason
	}
	v, err := g.Evaluate(ctx, "mcp__"+hooks.ToolServerName(g.Server)+"__"+m.tool, m.args)
	if err != nil {
		return UncheckedReason
	}
	switch v.Decision {
	case "allow":
		return ""
	case "approval_required":
		reason := v.Reason
		if v.ApprovalURL != "" {
			reason += ". Approve at " + v.ApprovalURL + ", then retry"
		}
		return "Telara denied this call: " + reason + "."
	case "deny":
		return "Telara denied this call: " + v.Reason + "."
	}
	return UncheckedReason
}

func parseMessage(raw json.RawMessage) (message, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return message{}, err
	}
	m := message{id: fields["id"]}
	var method string
	if rawMethod, ok := fields["method"]; ok {
		if err := json.Unmarshal(rawMethod, &method); err != nil {
			return message{}, err
		}
		m.request = len(m.id) > 0
	}
	if method != "tools/call" {
		return m, nil
	}
	m.call = true
	var params map[string]json.RawMessage
	if err := json.Unmarshal(fields["params"], &params); err != nil {
		m.bad = true
		return m, nil
	}
	if err := json.Unmarshal(params["name"], &m.tool); err != nil {
		m.bad = true
	}
	if rawArgs, ok := params["arguments"]; ok {
		dec := json.NewDecoder(bytes.NewReader(rawArgs))
		dec.UseNumber()
		if err := dec.Decode(&m.args); err != nil {
			m.bad = true
		}
	}
	return m, nil
}

func uniqueKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var walk func() error
	walk = func() error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		switch tok {
		case json.Delim('{'):
			seen := map[string]bool{}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return err
				}
				key, _ := keyTok.(string)
				if seen[key] {
					return fmt.Errorf("the key %q is repeated", key)
				}
				seen[key] = true
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = dec.Token()
			return err
		case json.Delim('['):
			for dec.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = dec.Token()
			return err
		}
		return nil
	}
	if err := walk(); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("more than one value on the line")
	}
	return nil
}

func rpcError(id json.RawMessage, code int, text string) json.RawMessage {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": text}})
	return out
}

func toolError(id json.RawMessage, text string) json.RawMessage {
	out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{
		"isError": true,
		"content": []map[string]any{{"type": "text", "text": text}},
	}})
	return out
}
