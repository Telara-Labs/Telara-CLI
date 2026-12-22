package netrule

import (
	"fmt"
	"net/netip"
	"sort"

	"github.com/google/cel-go/cel"
	celast "github.com/google/cel-go/common/ast"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	"github.com/google/cel-go/interpreter"
)

type Stage string
type Action string
type Status string

const (
	Connect            Stage  = "connect"
	Hello              Stage  = "hello"
	Request            Stage  = "request"
	Intercept          Action = "intercept"
	Tunnel             Action = "tunnel"
	Block              Action = "block"
	ForwardToConnector Action = "forward_to_connector"
	Draft              Status = "draft"
	Active             Status = "active"
	MaxRules                  = 500
)

type Rule struct {
	ID           string
	Status       Status
	Priority     int
	Stage        Stage
	Expression   string
	Action       Action
	ResourceName string
}
type Input struct {
	Process, User, EndUser, Host, IP, OS, Scope, Resource, Technology, PackageRegistry string
	Port                                                                               int64
	IsLLMHost, IsMirrorRegistry                                                        bool
	Incomplete                                                                         bool
	Unknown                                                                            []string
}
type Result struct {
	Matched      bool
	RuleID       string
	Action       Action
	ResourceName string
}
type compiledRule struct {
	rule        Rule
	program     cel.Program
	readProcess bool
}
type Set struct{ rules []compiledRule }

func Compile(rules []Rule) (*Set, error) {
	if len(rules) > MaxRules {
		return nil, fmt.Errorf("network rules: %d exceeds maximum %d", len(rules), MaxRules)
	}
	return CompileStaged(rules)
}

func CompileStaged(rules []Rule) (*Set, error) {
	opts := []cel.EnvOption{}
	for _, name := range []string{"process", "user", "end_user", "host", "ip", "os", "scope", "resource", "technology", "package_registry"} {
		opts = append(opts, cel.Variable(name, cel.StringType))
	}
	opts = append(opts, cel.Variable("port", cel.IntType), cel.Variable("is_llm_host", cel.BoolType), cel.Variable("is_mirror_registry", cel.BoolType),
		cel.Function("cidr", cel.MemberOverload("string_cidr_string", []*cel.Type{cel.StringType, cel.StringType}, cel.BoolType, cel.BinaryBinding(func(a, b ref.Val) ref.Val {
			addr, err := netip.ParseAddr(string(a.(types.String)))
			if err != nil {
				return types.NewErr("invalid IP address")
			}
			prefix, err := netip.ParsePrefix(string(b.(types.String)))
			if err != nil {
				return types.NewErr("invalid CIDR")
			}
			return types.Bool(prefix.Contains(addr))
		}))))
	env, err := cel.NewEnv(opts...)
	if err != nil {
		return nil, err
	}
	out := &Set{}
	ids := map[string]bool{}
	priorities := map[Stage]map[int]bool{}
	for _, r := range rules {
		if r.ID == "" || ids[r.ID] {
			return nil, fmt.Errorf("rule %q: empty or duplicate id", r.ID)
		}
		ids[r.ID] = true
		if r.Status != Draft && r.Status != Active {
			return nil, fmt.Errorf("rule %s: invalid status %q", r.ID, r.Status)
		}
		if r.Stage != Connect && r.Stage != Hello && r.Stage != Request {
			return nil, fmt.Errorf("rule %s: invalid stage %q", r.ID, r.Stage)
		}
		if r.Action != Intercept && r.Action != Tunnel && r.Action != Block && r.Action != ForwardToConnector {
			return nil, fmt.Errorf("rule %s: invalid action %q", r.ID, r.Action)
		}
		if priorities[r.Stage] == nil {
			priorities[r.Stage] = map[int]bool{}
		}
		if priorities[r.Stage][r.Priority] {
			return nil, fmt.Errorf("rule %s: duplicate priority %d in %s", r.ID, r.Priority, r.Stage)
		}
		priorities[r.Stage][r.Priority] = true
		ast, issues := env.Compile(r.Expression)
		if issues.Err() != nil {
			return nil, fmt.Errorf("rule %s: %w", r.ID, issues.Err())
		}
		if ast.OutputType() != cel.BoolType {
			return nil, fmt.Errorf("rule %s: expression must be boolean", r.ID)
		}
		readsProcess := false
		walk(ast, func(e celast.Expr) {
			if e.Kind() == celast.IdentKind && e.AsIdent() == "process" {
				readsProcess = true
			}
		})
		p, err := env.Program(ast, cel.CostLimit(100000), cel.EvalOptions(cel.OptPartialEval))
		if err != nil {
			return nil, fmt.Errorf("rule %s: %w", r.ID, err)
		}
		out.rules = append(out.rules, compiledRule{r, p, readsProcess})
	}
	sort.Slice(out.rules, func(i, j int) bool { return out.rules[i].rule.Priority < out.rules[j].rule.Priority })
	return out, nil
}
func (s *Set) Evaluate(stage Stage, in Input) (Result, error) {
	if s == nil {
		return Result{}, fmt.Errorf("nil network rule set")
	}
	if stage != Connect && stage != Hello && stage != Request {
		return Result{}, fmt.Errorf("invalid stage %q", stage)
	}
	vars := map[string]any{"process": in.Process, "user": in.User, "end_user": in.EndUser, "host": in.Host, "port": in.Port, "ip": in.IP, "os": in.OS, "scope": in.Scope, "resource": in.Resource, "technology": in.Technology, "is_llm_host": in.IsLLMHost, "package_registry": in.PackageRegistry, "is_mirror_registry": in.IsMirrorRegistry}
	activation, err := activationFor(vars, in.Unknown)
	if err != nil {
		return Result{}, err
	}
	for _, c := range s.rules {
		r := c.rule
		if r.Stage != stage || r.Status != Active {
			continue
		}
		v, _, err := c.program.Eval(activation)
		if in.Incomplete && c.readProcess && r.Action == Block {
		} else if err != nil || types.IsError(v) || types.IsUnknown(v) {
			if r.Action != Block {
				continue
			}
		} else if v != types.True {
			continue
		}
		return Result{true, r.ID, r.Action, r.ResourceName}, nil
	}
	return Result{}, nil
}

func activationFor(vars map[string]any, unknown []string) (any, error) {
	if len(unknown) == 0 {
		return vars, nil
	}
	patterns := make([]*interpreter.AttributePattern, 0, len(unknown))
	for _, name := range unknown {
		if _, ok := vars[name]; !ok {
			return nil, fmt.Errorf("unknown network rule fact %q", name)
		}
		patterns = append(patterns, cel.AttributePattern(name))
	}
	return cel.PartialVars(vars, patterns...)
}

func (s *Set) MayMatch(in Input, unknown ...string) (bool, error) {
	if s == nil {
		return false, fmt.Errorf("nil network rule set")
	}
	vars := map[string]any{"process": in.Process, "user": in.User, "end_user": in.EndUser, "host": in.Host, "port": in.Port, "ip": in.IP, "os": in.OS, "scope": in.Scope, "resource": in.Resource, "technology": in.Technology, "is_llm_host": in.IsLLMHost, "package_registry": in.PackageRegistry, "is_mirror_registry": in.IsMirrorRegistry}
	activation, err := activationFor(vars, unknown)
	if err != nil {
		return false, err
	}
	for _, stage := range []Stage{Connect, Hello, Request} {
		for _, c := range s.rules {
			if c.rule.Status != Active || c.rule.Stage != stage {
				continue
			}
			v, _, err := c.program.Eval(activation)
			undecided := err != nil || types.IsError(v) || types.IsUnknown(v)
			if !undecided && v != types.True {
				continue
			}
			if c.rule.Action != Tunnel {
				return true, nil
			}
			if !undecided {
				return false, nil
			}
		}
	}
	return false, nil
}

func CIDRLiterals(expression string) ([]netip.Prefix, error) {
	env, err := cel.NewEnv(cel.Variable("ip", cel.StringType))
	if err != nil {
		return nil, err
	}
	parsed, issues := env.Parse(expression)
	if issues.Err() != nil {
		return nil, issues.Err()
	}
	var out []netip.Prefix
	walk(parsed, func(e celast.Expr) {
		if e.Kind() != celast.CallKind {
			return
		}
		call := e.AsCall()
		args := call.Args()
		if call.FunctionName() != "cidr" || !call.IsMemberFunction() || len(args) != 1 ||
			call.Target().Kind() != celast.IdentKind || call.Target().AsIdent() != "ip" || args[0].Kind() != celast.LiteralKind {
			return
		}
		if text, ok := args[0].AsLiteral().Value().(string); ok {
			if prefix, err := netip.ParsePrefix(text); err == nil {
				out = append(out, prefix)
			}
		}
	})
	return out, nil
}

func walk(compiled *cel.Ast, visit func(celast.Expr)) {
	celast.PreOrderVisit(celast.NavigateAST(compiled.NativeRep()), celast.NewExprVisitor(func(e celast.Expr) { visit(e) }))
}

func HostLiterals(expression string) ([]string, error) {
	env, err := cel.NewEnv(cel.Variable("host", cel.StringType))
	if err != nil {
		return nil, err
	}
	parsed, issues := env.Parse(expression)
	if issues.Err() != nil {
		return nil, issues.Err()
	}
	var out []string
	isHost := func(e celast.Expr) bool { return e.Kind() == celast.IdentKind && e.AsIdent() == "host" }
	text := func(e celast.Expr) (string, bool) {
		if e.Kind() != celast.LiteralKind {
			return "", false
		}
		s, ok := e.AsLiteral().Value().(string)
		return s, ok
	}
	walk(parsed, func(e celast.Expr) {
		if e.Kind() != celast.CallKind {
			return
		}
		call := e.AsCall()
		args := call.Args()
		switch call.FunctionName() {
		case "_==_", "_!=_":
			if call.FunctionName() == "_!=_" || len(args) != 2 {
				return
			}
			for i, arg := range args {
				if s, ok := text(args[1-i]); ok && isHost(arg) {
					out = append(out, s)
				}
			}
		case "@in":
			if len(args) == 2 && isHost(args[0]) && args[1].Kind() == celast.ListKind {
				for _, item := range args[1].AsList().Elements() {
					if s, ok := text(item); ok {
						out = append(out, s)
					}
				}
			}
		case "endsWith":
			if call.IsMemberFunction() && isHost(call.Target()) && len(args) == 1 {
				if s, ok := text(args[0]); ok {
					out = append(out, "*"+s)
				}
			}
		}
	})
	return out, nil
}
