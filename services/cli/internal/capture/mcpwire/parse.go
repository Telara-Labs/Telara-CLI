package mcpwire

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

type Message struct {
	ID        json.RawMessage
	Method    string
	Target    string
	Arguments map[string]any
}

var targetParams = map[string]string{
	"tools/call":     "name",
	"resources/read": "uri",
	"prompts/get":    "name",
}

func Decidable(method string) bool {
	_, ok := targetParams[method]
	return ok
}

func Parse(body []byte) ([]Message, error) {
	if err := checkKeys(body); err != nil {
		return nil, err
	}
	var raw []map[string]json.RawMessage
	if trimmed := bytes.TrimLeft(body, " \t\r\n"); len(trimmed) > 0 && trimmed[0] == '[' {
		if err := json.Unmarshal(body, &raw); err != nil {
			return nil, errors.New("batch is not a list of JSON-RPC messages")
		}
	} else {
		var one map[string]json.RawMessage
		if err := json.Unmarshal(body, &one); err != nil {
			return nil, errors.New("body is not a JSON-RPC message")
		}
		raw = []map[string]json.RawMessage{one}
	}
	if len(raw) == 0 {
		return nil, errors.New("batch is empty")
	}
	out := make([]Message, 0, len(raw))
	for _, fields := range raw {
		message, err := parseMessage(fields)
		if err != nil {
			return nil, err
		}
		out = append(out, message)
	}
	return out, nil
}

func parseMessage(fields map[string]json.RawMessage) (Message, error) {
	var message Message
	var version string
	if err := json.Unmarshal(fields["jsonrpc"], &version); err != nil || version != "2.0" {
		return message, errors.New("message is not JSON-RPC 2.0")
	}
	message.ID = fields["id"]
	if raw, ok := fields["method"]; ok {
		if err := json.Unmarshal(raw, &message.Method); err != nil {
			return message, errors.New("method is not a string")
		}
	}
	key, decidable := targetParams[message.Method]
	if !decidable {
		return message, nil
	}
	var params map[string]json.RawMessage
	if err := json.Unmarshal(fields["params"], &params); err != nil {
		return message, fmt.Errorf("%s has no params object", message.Method)
	}
	if err := json.Unmarshal(params[key], &message.Target); err != nil || message.Target == "" {
		return message, fmt.Errorf("%s names no %s", message.Method, key)
	}
	if raw, ok := params["arguments"]; ok {
		if err := json.Unmarshal(raw, &message.Arguments); err != nil {
			return message, fmt.Errorf("%s arguments are not an object", message.Method)
		}
	}
	return message, nil
}

func checkKeys(body []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if err := checkValue(decoder); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("data follows the JSON value")
	}
	return nil
}

func checkValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return errors.New("body is not valid JSON")
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	seen := map[string]bool{}
	for decoder.More() {
		if delim == '{' {
			key, err := decoder.Token()
			if err != nil {
				return errors.New("body is not valid JSON")
			}
			name, ok := key.(string)
			if !ok || seen[name] {
				return errors.New("an object repeats a key")
			}
			seen[name] = true
		}
		if err := checkValue(decoder); err != nil {
			return err
		}
	}
	if _, err := decoder.Token(); err != nil {
		return errors.New("body is not valid JSON")
	}
	return nil
}
