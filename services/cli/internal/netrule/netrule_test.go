package netrule

import (
	"fmt"
	"strings"
	"testing"
)

func TestVariables(t *testing.T) {
	in := Input{Process: "p", User: "u", EndUser: "e", Host: "h", Port: 443, IP: "10.2.3.4", OS: "linux", Scope: "s", Resource: "r", Technology: "t", IsLLMHost: true, PackageRegistry: "registry", IsMirrorRegistry: true}
	for _, expr := range []string{`process == "p"`, `user == "u"`, `end_user == "e"`, `host == "h"`, `port == 443`, `ip.cidr("10.0.0.0/8")`, `os == "linux"`, `scope == "s"`, `resource == "r"`, `technology == "t"`, `is_llm_host`, `package_registry == "registry"`, `is_mirror_registry`} {
		t.Run(expr, func(t *testing.T) {
			s, e := Compile([]Rule{{ID: "r", Status: Active, Stage: Request, Expression: expr, Action: ForwardToConnector, ResourceName: "db"}})
			if e != nil {
				t.Fatal(e)
			}
			got, e := s.Evaluate(Request, in)
			if e != nil || !got.Matched || got.ResourceName != "db" {
				t.Fatalf("%+v %v", got, e)
			}
		})
	}
}
func TestCompileErrorRejectsAll(t *testing.T) {
	s, e := Compile([]Rule{{ID: "good", Status: Active, Stage: Connect, Expression: "true", Action: Block}, {ID: "bad", Status: Active, Priority: 1, Stage: Connect, Expression: "unknown", Action: Block}})
	if e == nil || s != nil || !strings.Contains(e.Error(), "bad") {
		t.Fatalf("%v %v", s, e)
	}
}
func TestRuntimeErrorBlocks(t *testing.T) {
	for _, a := range []Action{Block, Tunnel} {
		s, e := Compile([]Rule{{ID: "r", Status: Active, Stage: Connect, Expression: `ip.cidr("bad")`, Action: a}})
		if e != nil {
			t.Fatal(e)
		}
		r, e := s.Evaluate(Connect, Input{IP: "10.0.0.1"})
		if e != nil || r.Matched != (a == Block) {
			t.Fatalf("%+v %v", r, e)
		}
	}
}
func TestRule501Refused(t *testing.T) {
	r := make([]Rule, 501)
	for i := range r {
		r[i].ID = fmt.Sprint(i)
	}
	if _, e := Compile(r); e == nil {
		t.Fatal("accepted 501 rules")
	}
}
func TestDraftNeverMatches(t *testing.T) {
	s, e := Compile([]Rule{{ID: "r", Status: Draft, Stage: Hello, Expression: "true", Action: Block}})
	if e != nil {
		t.Fatal(e)
	}
	r, e := s.Evaluate(Hello, Input{})
	if e != nil || r.Matched {
		t.Fatalf("%+v %v", r, e)
	}
}

func TestSharedEvaluatorContract(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status Status
		action Action
		input  Input
		want   Result
	}{
		{"block", Active, Block, Input{Host: "example.test"}, Result{Matched: true, RuleID: "example", Action: Block}},
		{"tunnel", Active, Tunnel, Input{Host: "example.test"}, Result{Matched: true, RuleID: "example", Action: Tunnel}},
		{"unknown host blocks", Active, Block, Input{Unknown: []string{"host"}}, Result{Matched: true, RuleID: "example", Action: Block}},
		{"unknown host does not tunnel", Active, Tunnel, Input{Unknown: []string{"host"}}, Result{}},
		{"draft does not match", Draft, Block, Input{Host: "example.test"}, Result{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set, err := Compile([]Rule{{ID: "example", Status: tc.status, Stage: Hello, Expression: `host == "example.test"`, Action: tc.action}})
			if err != nil {
				t.Fatal(err)
			}
			got, err := set.Evaluate(Hello, tc.input)
			if err != nil || got != tc.want {
				t.Fatalf("Evaluate = (%+v, %v), want (%+v, nil)", got, err, tc.want)
			}
		})
	}

	t.Run("accept 500 and refuse 501 rules", func(t *testing.T) {
		rules := make([]Rule, 501)
		for i := range rules {
			rules[i] = Rule{ID: fmt.Sprintf("rule-%d", i), Status: Active, Priority: i, Stage: Connect, Expression: "true", Action: Block}
		}
		if set, err := Compile(rules[:500]); err != nil || set == nil {
			t.Fatalf("500 rules were not accepted: %v", err)
		}
		set, err := Compile(rules)
		if set != nil || err == nil || err.Error() != "network rules: 501 exceeds maximum 500" {
			t.Fatalf("Compile(501 rules) = (%v, %v), want a complete refusal", set, err)
		}
	})
}

func TestIncompleteChainMatchesBlockRule(t *testing.T) {
	set, err := Compile([]Rule{{ID: "b", Status: Active, Priority: 1, Stage: Connect, Action: Block, Expression: `process == "claude"`}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := set.Evaluate(Connect, Input{Process: "curl", Incomplete: true})
	if err != nil || !got.Matched || got.Action != Block {
		t.Fatalf("incomplete chain must match the block rule: %+v %v", got, err)
	}
	got, err = set.Evaluate(Connect, Input{Process: "curl"})
	if err != nil || got.Matched {
		t.Fatalf("complete chain must not match: %+v %v", got, err)
	}
}

func TestMayMatchHonorsStageBeforePriority(t *testing.T) {
	set, err := Compile([]Rule{
		{ID: "later-tunnel", Status: Active, Stage: Request, Priority: 1, Action: Tunnel, Expression: "true"},
		{ID: "earlier-block", Status: Active, Stage: Connect, Priority: 10, Action: Block, Expression: "true"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := set.MayMatch(Input{}); err != nil || !got {
		t.Fatalf("connect block was hidden by request tunnel: %v %v", got, err)
	}
}

func TestHostLiterals(t *testing.T) {
	got, err := HostLiterals(`host == "a.example.com" || host in ["b.example.com"] || host.endsWith(".corp.com") || port == 22`)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"a.example.com", "b.example.com", "*.corp.com"}
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}
}
