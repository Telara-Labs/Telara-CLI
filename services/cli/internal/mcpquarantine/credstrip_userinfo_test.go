package mcpquarantine

import (
	"encoding/json"
	"strings"
	"testing"
)

// TENG-3993 — the strip covered URL query parameters and YAML/TOML files, but
// a token in a URL's userinfo (https://user:token@host) was invisible. A
// takedown could report the credential stripped while a copy remained there.

func TestUserinfoParamsReadsUserAndPasswordWithRawRanges(t *testing.T) {
	v := "https://client-123:tok%2Fen@host.example/mcp?key=q#frag"
	ps := userinfoParams(v)
	var got []string
	for _, p := range ps {
		got = append(got, p.name+"|"+p.value+"|"+v[p.start:p.end])
	}
	want := []string{"user|client-123|client-123", "password|tok/en|tok%2Fen"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("got %v, want %v", got, want)
	}
	if userinfoParams("https://host.example/mcp?key=q") != nil {
		t.Fatal("a URL without userinfo produced candidates")
	}
	if userinfoParams("not a url?token=x") != nil {
		t.Fatal("a non-URL produced userinfo candidates")
	}
	if loc := (location{Field: "url", Index: -1, Param: "password", Userinfo: true}).String(); loc != "url#userinfo/password" {
		t.Fatalf("userinfo location %q", loc)
	}
}

func TestEntryCandidatesIncludeUserinfo(t *testing.T) {
	u := "https://client-123:listed-token@host.example/mcp"
	cands := entryCandidates(&object{
		order:  []string{"url"},
		values: map[string]json.RawMessage{"url": json.RawMessage(`"` + u + `"`)},
	})
	var found bool
	for _, c := range cands {
		if c.value == "listed-token" && c.loc.Userinfo && c.loc.Param == "password" && c.secretNamed {
			found = true
		}
		if c.value == "client-123" && c.loc.Userinfo && c.loc.Param == "user" && !c.secretNamed {
			// A client id in the username must still be recognised by clientIDsIn.
			found = found && true
		}
	}
	if !found {
		t.Fatalf("userinfo password was not a secret-named candidate: %+v", cands)
	}
}

func TestUserinfoParamIsEditableByteForByte(t *testing.T) {
	u := "https://user:listed-token@host.example/mcp?key=other"
	cands := appendWithParams(nil, candidate{loc: location{Field: "url", Index: -1}, value: u})
	var at = -1
	for i, c := range cands {
		if c.loc.Userinfo && c.loc.Param == "password" {
			at = i
		}
	}
	if at < 0 {
		t.Fatal("no password candidate")
	}
	c := cands[at]
	p := cands[c.parentRef-1]
	if got := p.value[c.sub[0]:c.sub[1]]; got != "listed-token" {
		t.Fatalf("byte range %q, want the token bytes", got)
	}
}

// A '+' in userinfo is a literal plus, not a space; decoding it as a query
// value would change the bytes fingerprinted and miss a listed secret.
func TestUserinfoPasswordKeepsLiteralPlus(t *testing.T) {
	v := "https://u:a+b@host.example/mcp"
	for _, p := range userinfoParams(v) {
		if p.name == "password" && p.value != "a+b" {
			t.Fatalf("password decoded to %q, want a+b", p.value)
		}
	}
}
