package mcpwire

import "testing"

func TestToolCallExtracted(t *testing.T) {
	got, err := Parse([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{"q":"x"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Target != "search" || got[0].Arguments["q"] != "x" || !Decidable(got[0].Method) {
		t.Fatalf("parsed %+v", got)
	}
}

func TestBatchKeepsEveryCall(t *testing.T) {
	got, err := Parse([]byte(`[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a"}},
		{"jsonrpc":"2.0","method":"notifications/initialized"},
		{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"file:///b"}}]`))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].Target != "a" || got[1].ID != nil || got[2].Target != "file:///b" {
		t.Fatalf("parsed %+v", got)
	}
}

func TestAmbiguousBodiesRefused(t *testing.T) {
	for _, body := range []string{
		`{"jsonrpc":"2.0","method":"ping","method":"tools/call"}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","name":"b"}}`,
		`{"jsonrpc":"2.0","method":"ping"}{"jsonrpc":"2.0","method":"tools/call"}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}`,
		`[]`,
		`not json`,
	} {
		if _, err := Parse([]byte(body)); err == nil {
			t.Fatalf("accepted %s", body)
		}
	}
}
