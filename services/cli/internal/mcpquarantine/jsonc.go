package mcpquarantine

// Comment-preserving edits for JSONC object members. The parser replaces
// comments and trailing commas with spaces so offsets continue to name bytes in
// the original document; it never reconstructs unrelated configuration.
import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/discovery"
)

var errJSONCObjectMissing = errors.New("JSONC object missing")

type jsoncMember struct {
	key                    string
	start, valueStart, end int
	value                  json.RawMessage
}
type jsoncObject struct {
	members []jsoncMember
	close   int
}

func jsoncClean(data []byte) ([]byte, []byte, error) {
	clean := append([]byte(nil), data...)
	inString, escaped := false, false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if inString {
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			continue
		}
		if c != '/' || i+1 >= len(data) {
			continue
		}
		if data[i+1] == '/' {
			clean[i] = ' '
			i++
			clean[i] = ' '
			for i+1 < len(data) && data[i+1] != '\n' && data[i+1] != '\r' {
				i++
				clean[i] = ' '
			}
		} else if data[i+1] == '*' {
			clean[i] = ' '
			i++
			clean[i] = ' '
			closed := false
			for i+1 < len(data) {
				i++
				if data[i] == '*' && data[i+1] == '/' {
					clean[i] = ' '
					i++
					clean[i] = ' '
					closed = true
					break
				}
				if data[i] != '\n' && data[i] != '\r' {
					clean[i] = ' '
				}
			}
			if !closed {
				return nil, nil, fmt.Errorf("unterminated JSONC comment")
			}
		}
	}
	normalized := append([]byte(nil), clean...)
	inString, escaped = false, false
	for i, c := range clean {
		if inString {
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(clean) && isJSONSpace(clean[j]) {
				j++
			}
			if j < len(clean) && (clean[j] == '}' || clean[j] == ']') {
				normalized[i] = ' '
			}
		}
	}
	if !json.Valid(normalized) {
		return nil, nil, fmt.Errorf("invalid JSONC")
	}
	decoder := json.NewDecoder(bytes.NewReader(normalized))
	decoder.UseNumber()
	if err := jsoncValidateValue(decoder, 0); err != nil {
		return nil, nil, fmt.Errorf("invalid JSONC: %w", err)
	}
	return clean, normalized, nil
}

// Walk every value, including objects inside arrays, so an ambiguous entry or
// unrelated setting is never silently interpreted with last-key-wins behavior.
// Refuse extremely deep documents rather than risking stack exhaustion.
func jsoncValidateValue(decoder *json.Decoder, depth int) error {
	if depth > 512 {
		return fmt.Errorf("nesting exceeds 512 levels")
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]bool)
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return fmt.Errorf("object key is not a string")
			}
			if seen[key] {
				return fmt.Errorf("duplicate object key %q", key)
			}
			seen[key] = true
			if err := jsoncValidateValue(decoder, depth+1); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim('}') {
			return fmt.Errorf("invalid object close")
		}
	case '[':
		for decoder.More() {
			if err := jsoncValidateValue(decoder, depth+1); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim(']') {
			return fmt.Errorf("invalid array close")
		}
	default:
		return fmt.Errorf("unexpected delimiter %q", delim)
	}
	return nil
}
func isJSONSpace(c byte) bool { return c == ' ' || c == '\n' || c == '\r' || c == '\t' }
func jsoncParseObject(data []byte, base int) (jsoncObject, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	tok, err := d.Token()
	if err != nil || tok != json.Delim('{') {
		return jsoncObject{}, fmt.Errorf("expected object")
	}
	o := jsoncObject{}
	seen := map[string]bool{}
	for d.More() {
		before := int(d.InputOffset())
		tok, err = d.Token()
		if err != nil {
			return o, err
		}
		key, ok := tok.(string)
		if !ok {
			return o, fmt.Errorf("expected object key")
		}
		if seen[key] {
			return o, fmt.Errorf("duplicate object key %q", key)
		}
		seen[key] = true
		start := before
		for start < len(data) && data[start] != '"' {
			start++
		}
		if start >= len(data) {
			return o, fmt.Errorf("missing key")
		}
		vstart := int(d.InputOffset())
		for vstart < len(data) && (isJSONSpace(data[vstart]) || data[vstart] == ':') {
			vstart++
		}
		var value json.RawMessage
		if err = d.Decode(&value); err != nil {
			return o, err
		}
		end := int(d.InputOffset())
		o.members = append(o.members, jsoncMember{key: key, start: base + start, valueStart: base + vstart, end: base + end, value: value})
	}
	before := int(d.InputOffset())
	tok, err = d.Token()
	if err != nil || tok != json.Delim('}') {
		return o, fmt.Errorf("invalid object close")
	}
	close := before
	for close < len(data) && data[close] != '}' {
		close++
	}
	if close >= len(data) {
		return o, fmt.Errorf("missing object close")
	}
	o.close = base + close
	if _, err = d.Token(); err != io.EOF {
		return o, fmt.Errorf("trailing object data")
	}
	return o, nil
}
func jsoncFindObject(data []byte, key string) ([]byte, []byte, jsoncObject, error) {
	clean, norm, err := jsoncClean(data)
	if err != nil {
		return nil, nil, jsoncObject{}, err
	}
	outer, err := jsoncParseObject(norm, 0)
	if err != nil {
		return nil, nil, jsoncObject{}, err
	}
	for _, m := range outer.members {
		if m.key == key {
			o, e := jsoncParseObject(norm[m.valueStart:m.end], m.valueStart)
			return clean, norm, o, e
		}
	}
	return nil, nil, jsoncObject{}, fmt.Errorf("%w: %q", errJSONCObjectMissing, key)
}
func jsoncRemove(data, clean []byte, o jsoncObject, idx int) []byte {
	m := o.members[idx]
	start, end := m.start, m.end
	comma := -1
	// Remove the following comma if there is one; otherwise the preceding
	// comma. Comments outside the member remain untouched.
	for j := end; j < o.close; j++ {
		if isJSONSpace(clean[j]) {
			continue
		}
		if clean[j] == ',' {
			comma = j
		}
		break
	}
	if comma < 0 && idx > 0 {
		for j := start - 1; j >= 0; j-- {
			if isJSONSpace(clean[j]) {
				continue
			}
			if clean[j] == ',' {
				comma = j
			}
			break
		}
	}
	out := make([]byte, 0, len(data)-(end-start))
	for i, c := range data {
		if i == comma || (i >= start && i < end) {
			continue
		}
		out = append(out, c)
	}
	return out
}
func jsoncInsert(data, clean []byte, o jsoncObject, member string) ([]byte, error) {
	// The preserved member is independently validated; it cannot inject an
	// unrelated object key or invalid syntax through a damaged record.
	_, norm, err := jsoncClean([]byte("{" + member + "}"))
	if err != nil {
		return nil, err
	}
	parsed, err := jsoncParseObject(norm, 0)
	if err != nil || len(parsed.members) != 1 {
		return nil, fmt.Errorf("invalid saved JSONC member")
	}
	prefix := ""
	if len(o.members) > 0 {
		j := o.close - 1
		for j >= 0 && isJSONSpace(clean[j]) {
			j--
		}
		if j < 0 || clean[j] != ',' {
			prefix = ","
		}
	}
	insertion := []byte(prefix + "\n" + strings.TrimSpace(member) + "\n")
	out := append([]byte(nil), data[:o.close]...)
	out = append(out, insertion...)
	out = append(out, data[o.close:]...)
	if _, _, err = jsoncClean(out); err != nil {
		return nil, err
	}
	return out, nil
}

func quarantineJSONC(home string, f discovery.MCPConfigFile, data []byte, blocked map[string]bool, now time.Time) ([]Action, error) {
	var actions []Action
	for {
		clean, _, obj, err := jsoncFindObject(data, f.ItemsKey)
		if errors.Is(err, errJSONCObjectMissing) {
			return actions, nil
		}
		if err != nil {
			return actions, fmt.Errorf("%s: JSONC quarantine: %w", f.Path, err)
		}
		index := -1
		var name string
		for i, member := range obj.members {
			if n, hit := blockedName(member.key, blocked); hit {
				index, name = i, n
				break
			}
		}
		if index < 0 {
			return actions, nil
		}
		m := obj.members[index]
		updated := jsoncRemove(data, clean, obj, index)
		if _, _, err := jsoncClean(updated); err != nil {
			return actions, fmt.Errorf("%s: refusing invalid JSONC edit: %w", f.Path, err)
		}
		rec := Record{Server: name, Key: m.key, ClientID: f.ClientID, Path: f.Path, ItemsKey: f.ItemsKey, Entry: m.value, JSONCMember: string(data[m.start:m.end]), Project: f.Project, QuarantinedAt: now.UTC()}
		recPath, err := writeRecord(home, rec)
		if err != nil {
			return actions, err
		}
		if err := writeFileAtomic(f.Path, updated); err != nil {
			return actions, fmt.Errorf("rewrite %s (record %s retained): %w", f.Path, recPath, err)
		}
		actions = append(actions, Action{Server: name, ClientID: f.ClientID, Path: f.Path, Kind: "quarantined", Record: recPath})
		data = updated
	}
}

func reinstateJSONC(rec Record, recPath string) (*Action, error) {
	act := &Action{Server: rec.Server, ClientID: rec.ClientID, Path: rec.Path, Record: recPath}
	data, err := os.ReadFile(rec.Path)
	if err != nil {
		return nil, fmt.Errorf("read %s; %s stays quarantined: %w", rec.Path, rec.Server, err)
	}
	clean, _, obj, err := jsoncFindObject(data, rec.ItemsKey)
	if err != nil {
		return nil, fmt.Errorf("%s; %s stays quarantined: %w", rec.Path, rec.Server, err)
	}
	for _, member := range obj.members {
		if member.key == rec.Key {
			act.Kind, act.Note = "conflict", "a server with this name was added back by hand; the quarantined entry is kept, not merged"
			return act, nil
		}
	}
	_, saved, err := jsoncClean([]byte("{" + rec.JSONCMember + "}"))
	if err != nil {
		return nil, fmt.Errorf("invalid JSONC quarantine record %s: %w", recPath, err)
	}
	member, err := jsoncParseObject(saved, 0)
	if err != nil || len(member.members) != 1 || member.members[0].key != rec.Key {
		return nil, fmt.Errorf("invalid JSONC member identity in %s", recPath)
	}
	var old, snapshot bytes.Buffer
	if json.Compact(&old, member.members[0].value) != nil || json.Compact(&snapshot, rec.Entry) != nil || !bytes.Equal(old.Bytes(), snapshot.Bytes()) {
		return nil, fmt.Errorf("JSONC member does not match snapshot in %s", recPath)
	}
	updated, err := jsoncInsert(data, clean, obj, rec.JSONCMember)
	if err != nil {
		return nil, fmt.Errorf("restore %s: %w", rec.Path, err)
	}
	if err = writeFileAtomic(rec.Path, updated); err != nil {
		return nil, fmt.Errorf("rewrite %s: %w", rec.Path, err)
	}
	if err = os.Remove(recPath); err != nil {
		return nil, fmt.Errorf("reinstated %s but could not remove %s: %w", rec.Server, recPath, err)
	}
	act.Kind = "reinstated"
	return act, nil
}
