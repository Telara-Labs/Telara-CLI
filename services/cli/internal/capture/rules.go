package capture

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/capture/tlsterm"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/netrule"
)

type SnapshotRule struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Status     string `json:"status"`
	Priority   int    `json:"priority"`
	ConnectCEL string `json:"connect_cel,omitempty"`
	HelloCEL   string `json:"hello_cel,omitempty"`
	RequestCEL string `json:"request_cel,omitempty"`
	Action     string `json:"action"`
	Resource   string `json:"resource,omitempty"`
}

type SnapshotRegistry struct {
	Host      string `json:"host"`
	Ecosystem string `json:"ecosystem"`
	Mirror    bool   `json:"mirror,omitempty"`
}

type rulesRecord []byte

type RuleSnapshot struct {
	Version            uint64              `json:"version"`
	Rules              []SnapshotRule      `json:"rules"`
	Registries         []SnapshotRegistry  `json:"registries,omitempty"`
	InstallationKey    string              `json:"installation_key,omitempty"`
	IssuedAt           int64               `json:"issued_at,omitempty"`
	ExpiresAt          int64               `json:"expires_at,omitempty"`
	Connectors         []SnapshotConnector `json:"connectors,omitempty"`
	ConnectorsComplete bool                `json:"connectors_complete,omitempty"`
}

var (
	errRuleSnapshotStale = errors.New("network rules are older than the applied set")
	ruleBlockedMessage   = "blocked by your organization's network rule"
)

type ruleState struct {
	mu       sync.RWMutex
	set      *netrule.Set
	snapshot RuleSnapshot
	signed   bool
	path     string
	flows    map[*ruleFlow]struct{}
}

type ruleFlow struct {
	input netrule.Input
	close func()
}

func compileSnapshot(snapshot RuleSnapshot) (*netrule.Set, error) {
	var rules []netrule.Rule
	for _, rule := range snapshot.Rules {
		stages := []struct {
			stage      netrule.Stage
			expression string
		}{{netrule.Connect, rule.ConnectCEL}, {netrule.Hello, rule.HelloCEL}, {netrule.Request, rule.RequestCEL}}
		any := false
		for _, s := range stages {
			if strings.TrimSpace(s.expression) == "" {
				continue
			}
			any = true
			rules = append(rules, netrule.Rule{ID: rule.ID + "#" + string(s.stage), Status: netrule.Status(rule.Status),
				Priority: rule.Priority, Stage: s.stage, Expression: s.expression,
				Action: netrule.Action(rule.Action), ResourceName: rule.Resource})
		}
		if !any {
			return nil, fmt.Errorf("rule %s: no expression", rule.ID)
		}
	}
	if len(snapshot.Rules) > netrule.MaxRules {
		return nil, fmt.Errorf("network rules: %d exceeds maximum %d", len(snapshot.Rules), netrule.MaxRules)
	}
	return netrule.CompileStaged(rules)
}

func (p *Proxy) ApplyRules(raw json.RawMessage) error {
	text := strings.TrimSpace(string(raw))
	if text == "" || text == "null" {
		return nil
	}
	body, signed, err := p.verifyRules(raw)
	if err != nil {
		return fmt.Errorf("network rules refused: %w", err)
	}
	var snapshot RuleSnapshot
	if err := json.Unmarshal(body, &snapshot); err != nil {
		return fmt.Errorf("network rules refused: not the documented JSON object")
	}
	if p.InstallationKey != "" && snapshot.InstallationKey != "" && snapshot.InstallationKey != p.InstallationKey {
		return fmt.Errorf("network rules refused: issued to another device")
	}
	set, err := compileSnapshot(snapshot)
	if err != nil {
		return fmt.Errorf("network rules refused: %w", err)
	}
	p.rules.mu.Lock()
	if p.rules.set != nil && snapshot.Version < p.rules.snapshot.Version {
		p.rules.mu.Unlock()
		return errRuleSnapshotStale
	}
	p.rules.set, p.rules.snapshot, p.rules.signed = set, snapshot, signed
	store := p.rules.path
	var revoked []*ruleFlow
	for flow := range p.rules.flows {
		if result, err := set.Evaluate(netrule.Connect, flow.input); err != nil || result.Action == netrule.Block {
			revoked = append(revoked, flow)
		}
	}
	p.rules.mu.Unlock()
	for _, flow := range revoked {
		flow.close()
	}
	if store != "" {
		return writeRecord(store, rulesRecord(raw))
	}
	return nil
}

func (p *Proxy) AppliedRulesVersion() uint64 {
	p.rules.mu.RLock()
	defer p.rules.mu.RUnlock()
	return p.rules.snapshot.Version
}

func RulesPath() (string, error) {
	state, err := StatePath()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(state), "rules.json"), nil
}

func (p *Proxy) LoadRules(file string) error {
	p.rules.mu.Lock()
	p.rules.path = file
	p.rules.mu.Unlock()
	body, _, err := readSealed(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return p.ApplyRules(body)
}

func StoredRulesVersion() uint64 {
	return storedRules().Version
}

func StoredRulesExpiredAt(now time.Time) (time.Time, bool) {
	snapshot := storedRules()
	return time.Unix(snapshot.ExpiresAt, 0).UTC(), snapshot.staleAt(now.Unix())
}

func storedRules() RuleSnapshot {
	file, err := RulesPath()
	if err != nil {
		return RuleSnapshot{}
	}
	body, _, err := readSealed(file)
	if err != nil {
		return RuleSnapshot{}
	}
	var envelope signedRules
	if json.Unmarshal(body, &envelope) == nil && len(envelope.Payload) > 0 {
		body = envelope.Payload
	}
	var snapshot RuleSnapshot
	if json.Unmarshal(body, &snapshot) != nil {
		return RuleSnapshot{}
	}
	return snapshot
}

func (p *Proxy) rulesActive() bool {
	p.rules.mu.RLock()
	defer p.rules.mu.RUnlock()
	return p.rules.set != nil && len(p.rules.snapshot.Rules) > 0
}

func (p *Proxy) ruleDecision(stage netrule.Stage, input netrule.Input) netrule.Result {
	p.rules.mu.RLock()
	set := p.rules.set
	p.rules.mu.RUnlock()
	if set == nil {
		return netrule.Result{}
	}
	result, err := set.Evaluate(stage, input)
	if err != nil {
		return netrule.Result{Matched: true, Action: netrule.Block}
	}
	result.RuleID, _, _ = strings.Cut(result.RuleID, "#")
	return p.applyExpiry(result)
}

func ruleInput(caller recordedCaller, uid int, host string, port int, ip string) netrule.Input {
	input := netrule.Input{Host: host, Port: int64(port), IP: ip, OS: runtime.GOOS, Unknown: []string{"end_user", "scope"}}
	if caller.ProcessIdentity != "" {
		input.Process = path.Base(filepath.ToSlash(caller.ProcessIdentity))
	}
	input.Incomplete = caller.ProcessIdentity == "" || caller.ChainTruncated ||
		(caller.Chain != nil && !caller.Chain.Complete)
	if uid >= 0 {
		if account, err := user.LookupId(strconv.Itoa(uid)); err == nil {
			input.User = account.Username
		}
	}
	return input
}

func (p *Proxy) flowFacts(ctx context.Context, host string, port int) netrule.Input {
	if !p.rulesActive() {
		return netrule.Input{}
	}
	caller, ok := ctx.Value(attrKey{}).(recordedCaller)
	if !ok {
		if id, strength, kind, err := p.processIdentity(ctx); err == nil {
			caller = recordedCaller{ProcessIdentity: id, Strength: strength, ClientKind: kind}
		}
	}
	uid := -1
	if value, ok := ctx.Value(uidKey{}).(int); ok {
		uid = value
	}
	ip := ""
	if net.ParseIP(host) != nil {
		ip = host
	} else if p.Resolve != nil {
		if addrs, err := p.Resolve(host); err == nil && len(addrs) == 1 {
			ip = addrs[0].String()
		}
	}
	input := ruleInput(caller, uid, host, port, ip)
	p.describeHost(ctx, &input)
	return input
}

func (p *Proxy) describeHost(ctx context.Context, input *netrule.Input) {
	host := strings.ToLower(input.Host)
	input.IsLLMHost = p.modelRouteHost(ctx, host) || hostBlocked(host, p.profile().KnownAIDestinations)
	p.rules.mu.RLock()
	defer p.rules.mu.RUnlock()
	for _, registry := range p.rules.snapshot.Registries {
		if registry.Host == host {
			input.PackageRegistry, input.IsMirrorRegistry = registry.Ecosystem, registry.Mirror
			return
		}
	}
}

func (p *Proxy) connectExpression(id string) string {
	p.rules.mu.RLock()
	defer p.rules.mu.RUnlock()
	for _, rule := range p.rules.snapshot.Rules {
		if rule.ID == id {
			return rule.ConnectCEL
		}
	}
	return ""
}

func (p *Proxy) interceptsFlow(host string, decision netrule.Result) bool {
	switch decision.Action {
	case netrule.Tunnel:
		return false
	case netrule.Intercept:
		return p.canIssueFor(host)
	default:
		return p.intercepts(host)
	}
}

func (p *Proxy) canIssueFor(host string) bool {
	if p.Intercept == nil || p.Intercept.CA == nil {
		return false
	}
	material, _, _, err := p.Intercept.CA()
	if err != nil || material.Expired(p.now()) || !material.Covers(tlsterm.LeafNotAfter(p.now())) {
		return false
	}
	allowed, err := material.Permits(host)
	if err != nil || !allowed {
		p.addClassifyError("a network rule intercepts " + host + " and the issuing CA does not permit the host")
		return false
	}
	return true
}

func writeRuleRefusal(w http.ResponseWriter, reason error) {
	message := ruleBlockedMessage
	if reason != nil {
		message = reason.Error()
	}
	body, _ := json.Marshal(map[string]any{"error": map[string]string{"code": "network_rule_blocked", "message": message}})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write(body)
}

func (p *Proxy) refuseByRule(w http.ResponseWriter, r *http.Request, host string, decision netrule.Result, reason error) {
	writeRuleRefusal(w, reason)
	p.recordFrom(r.Context(), Event{Time: p.now(), Class: "other", Dest: host, Status: http.StatusForbidden, Rule: decision.RuleID})
}

func (p *Proxy) trackFlow(input netrule.Input, closers ...io.Closer) func() {
	flow := &ruleFlow{input: input, close: func() {
		for _, c := range closers {
			_ = c.Close()
		}
	}}
	p.rules.mu.Lock()
	defer p.rules.mu.Unlock()
	if p.rules.flows == nil {
		p.rules.flows = map[*ruleFlow]struct{}{}
	}
	p.rules.flows[flow] = struct{}{}
	return func() {
		p.rules.mu.Lock()
		delete(p.rules.flows, flow)
		p.rules.mu.Unlock()
	}
}
