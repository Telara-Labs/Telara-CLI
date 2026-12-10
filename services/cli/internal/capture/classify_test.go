package capture

import "testing"

func TestHostSet_ExactAndSuffix(t *testing.T) {
	set, err := NewHostSet([]string{"api.openai.com", "*.anthropic.com"})
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"api.openai.com", "API.OpenAI.com.", "anthropic.com", "api.anthropic.com"} {
		if !set.Match(host) {
			t.Fatalf("%s did not match", host)
		}
	}
	if set.Match("not-ai.example") || set.Match("evilanthropic.com") || set.Match("") {
		t.Fatal("an unknown host matched")
	}
}

func TestHostSet_IPLiteralNeverMatches(t *testing.T) {
	if _, err := NewHostSet([]string{"1.1.1.1"}); err == nil {
		t.Fatal("an IP pattern was accepted")
	}
	set, err := NewHostSet([]string{"*.example.com", "api.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if set.Match("1.1.1.1") || set.Match("127.0.0.1") {
		t.Fatal("an IP literal matched")
	}
}

func TestHostSet_RefusesABadPattern(t *testing.T) {
	if _, err := NewHostSet([]string{"*"}); err == nil {
		t.Fatal("a bare star was accepted")
	}
	if _, err := NewHostSet([]string{""}); err == nil {
		t.Fatal("an empty pattern was accepted")
	}
}
