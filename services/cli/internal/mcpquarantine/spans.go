package mcpquarantine

import (
	"fmt"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/discovery"
)

type Span struct {
	Key        string
	ValueStart int
	End        int
	Value      []byte
}

func ObjectSpans(data []byte, path []string) (spans []Span, found bool, err error) {
	_, norm, err := discovery.CleanJSONC(data)
	if err != nil {
		return nil, false, err
	}
	object, err := jsoncParseObject(norm, 0)
	if err != nil {
		return nil, false, err
	}
	for _, step := range path {
		next, ok := jsoncMember{}, false
		for _, m := range object.members {
			if m.key == step {
				next, ok = m, true
			}
		}
		if !ok {
			return nil, false, nil
		}
		object, err = jsoncParseObject(norm[next.valueStart:next.end], next.valueStart)
		if err != nil {
			return nil, false, fmt.Errorf("%s: %w", step, err)
		}
	}
	for _, m := range object.members {
		spans = append(spans, Span{Key: m.key, ValueStart: m.valueStart, End: m.end, Value: m.value})
	}
	return spans, true, nil
}
