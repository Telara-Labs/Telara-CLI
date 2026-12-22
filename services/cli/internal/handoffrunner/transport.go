package handoffrunner

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/api"
)

type runTransport interface {
	Start() (int, error)
	BindAndProve(ctx context.Context) error
	SendFirstInput(ctx context.Context, text string) error
	WaitTerminal(ctx context.Context) (string, error)
	Interrupt()
	Close()
	inputThread
}

const (
	terminalCompleted   = "completed"
	terminalInterrupted = "interrupted"
	terminalFailed      = "failed"
)

type codexTransport struct {
	runner      *Runner
	launch      launch
	agent       *codex
	models      *modelProxy
	proxy       *sessionProxy
	workdir     string
	confined    string
	executionID string
}

func (t *codexTransport) Start() (int, error) {
	agent, err := startCodex(t.launch)
	if err != nil {
		return 0, err
	}
	t.agent = agent
	return agent.pid(), nil
}

func (t *codexTransport) BindAndProve(context.Context) error {
	kind, err := t.agent.accountType()
	if err != nil || kind == "" {
		return errors.New("Codex is not signed in in the runner's own home (run: telara handoff runner login)")
	}
	upstream, err := upstreamFor(kind)
	if err != nil {
		return err
	}
	if err := t.agent.startThread(t.workdir, t.proxy.URL(), t.proxy.localAuthorization()); err != nil {
		return err
	}
	if _, err := t.agent.proveToolSurface(t.workdir, t.proxy.URL(), t.proxy.localAuthorization(), t.models); err != nil {
		return err
	}
	if err := t.models.arm(t.agent.grantTools, upstream); err != nil {
		return err
	}
	confined := t.confined
	if confined == "" {
		confined = "not confined"
	}
	t.runner.logf("run %s: Codex %s offers only the grant session's tools (%d); process confinement: %s", t.executionID, t.agent.version, len(t.agent.grantTools), confined)
	return nil
}

func (t *codexTransport) thread() codexThread {
	return codexThread{agent: t.agent, workdir: t.workdir, mcpURL: t.proxy.URL(), localAuthorizing: t.proxy.localAuthorization()}
}

func (t *codexTransport) attachment() api.HandoffRunAttachment { return t.thread().attachment() }
func (t *codexTransport) reopen() error                        { return t.thread().reopen() }

func (t *codexTransport) SendFirstInput(_ context.Context, text string) error {
	if err := t.agent.startTurn(text); err != nil {
		return err
	}
	t.runner.logf("run %s: started Codex %s, thread %s", t.executionID, t.agent.version, t.agent.thread)
	return nil
}

func (t *codexTransport) WaitTerminal(ctx context.Context) (string, error) {
	return t.agent.waitTurn(ctx)
}

func (t *codexTransport) Interrupt() { t.agent.interrupt() }

func (t *codexTransport) Close() {
	if t.agent != nil {
		t.agent.close()
	}
}

type stdioSpec struct {
	Executable            string            `json:"executable"`
	ArgvTemplate          []string          `json:"argv_template"`
	Protocol              string            `json:"protocol"`
	RPCEnvelope           string            `json:"rpc_envelope,omitempty"`
	Delimiter             string            `json:"delimiter"`
	VersionArgs           []string          `json:"version_args"`
	BinaryVersion         string            `json:"binary_version"`
	ProtocolVersion       string            `json:"protocol_version,omitempty"`
	SessionID             stdioSessionID    `json:"session_id"`
	RequestIDPath         string            `json:"request_id_path,omitempty"`
	FrameTypePath         string            `json:"frame_type_path,omitempty"`
	MethodPath            string            `json:"method_path,omitempty"`
	ParamsPath            string            `json:"params_path,omitempty"`
	ResultPath            string            `json:"result_path,omitempty"`
	ErrorPath             string            `json:"error_path,omitempty"`
	MaxPendingTurns       int64             `json:"max_pending_turns"`
	Frames                []stdioFrame      `json:"frames"`
	StartupPredicates     []stdioPredicate  `json:"startup_predicates,omitempty"`
	TerminalPredicates    []stdioPredicate  `json:"terminal_predicates"`
	EvidenceRules         []stdioEvidence   `json:"evidence_rules,omitempty"`
	OpenSets              []stdioOpenSet    `json:"open_sets,omitempty"`
	StartupTimeoutSeconds int64             `json:"startup_timeout_seconds"`
	MaxFrameBytes         int64             `json:"max_frame_bytes"`
	MaxInflightFrames     int64             `json:"max_inflight_frames"`
	ConfigFiles           []stdioConfigFile `json:"config_files,omitempty"`
	ModelUpstream         string            `json:"model_upstream,omitempty"`
}

type stdioSessionID struct {
	Source    string `json:"source"`
	InitPath  string `json:"init_path,omitempty"`
	InputPath string `json:"input_path,omitempty"`
	EventPath string `json:"event_path,omitempty"`
}

type stdioFrame struct {
	Kind                string `json:"kind"`
	Direction           string `json:"direction"`
	TypeValue           string `json:"type_value,omitempty"`
	Method              string `json:"method,omitempty"`
	PayloadTemplate     any    `json:"payload_template,omitempty"`
	CorrelationPath     string `json:"correlation_path,omitempty"`
	SessionPath         string `json:"session_path,omitempty"`
	ResponseDisposition string `json:"response_disposition,omitempty"`
}

type stdioConfigFile struct {
	Root            string `json:"root"`
	RelativePath    string `json:"relative_path"`
	Format          string `json:"format"`
	ContentTemplate any    `json:"content_template"`
	Mode            string `json:"mode"`
}

type stdioCondition struct {
	Path       string `json:"path"`
	Operator   string `json:"operator"`
	Value      any    `json:"value,omitempty"`
	BindingRef string `json:"binding_ref,omitempty"`
}

type stdioPredicate struct {
	Outcome          string           `json:"outcome"`
	EventType        string           `json:"event_type,omitempty"`
	MatchAll         []stdioCondition `json:"match_all,omitempty"`
	RequiredEvidence []string         `json:"required_evidence,omitempty"`
	ExcludedEvidence []string         `json:"excluded_evidence,omitempty"`
	EmptySets        []string         `json:"empty_sets,omitempty"`
}

type stdioEvidence struct {
	Name               string           `json:"name"`
	EventType          string           `json:"event_type"`
	MatchAll           []stdioCondition `json:"match_all,omitempty"`
	SubjectIDPath      string           `json:"subject_id_path,omitempty"`
	CorrelationPath    string           `json:"correlation_path,omitempty"`
	CorrelationBinding string           `json:"correlation_binding,omitempty"`
}

type stdioOpenSet struct {
	Name            string   `json:"name"`
	EntityIDPath    string   `json:"entity_id_path"`
	OpenEventTypes  []string `json:"open_event_types"`
	CloseEventTypes []string `json:"close_event_types"`
}

const (
	maxStdioFrameBytes   = 16 << 20
	maxStartupSeconds    = 600
	maxVersionOutput     = 64 << 10
	versionProbeTimeout  = 30 * time.Second
	stdioInterruptWait   = 5 * time.Second
	runnerDenialCode     = -32001
	runnerDenialMessage  = "denied by the Telara runner"
	transportUnsupported = "this runner does not support the destination's transport"
)

var templatePlaceholder = regexp.MustCompile(`\{\{[^}]*\}\}`)

func parseStdioSpec(raw string) (*stdioSpec, error) {
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	var s stdioSpec
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("%s: %w", transportUnsupported, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%s: trailing data", transportUnsupported)
	}
	return &s, s.validate()
}

func (s *stdioSpec) validate() error {
	refuse := func(format string, args ...any) error {
		return fmt.Errorf(transportUnsupported+": "+format, args...)
	}
	if s.Executable == "" || s.BinaryVersion == "" || len(s.VersionArgs) == 0 || len(s.ArgvTemplate) == 0 {
		return refuse("executable, argv_template, version_args and binary_version are required")
	}
	switch s.Protocol {
	case "json_lines":
		if s.RPCEnvelope != "" || s.FrameTypePath == "" {
			return refuse("json_lines takes frame_type_path and no rpc_envelope")
		}
	case "request_id_json_rpc":
		switch s.RPCEnvelope {
		case "jsonrpc_2_0":
		case "tagged_json":
			if s.FrameTypePath == "" || s.RequestIDPath == "" {
				return refuse("tagged_json takes frame_type_path and request_id_path")
			}
		default:
			return refuse("rpc_envelope %q", s.RPCEnvelope)
		}
	default:
		return refuse("protocol %q", s.Protocol)
	}
	if s.Delimiter != "newline" {
		return refuse("delimiter %q", s.Delimiter)
	}
	if s.SessionID.Source != "generated" && (s.SessionID.Source != "response" || s.SessionID.InitPath == "") {
		return refuse("session_id source %q needs init_path when the agent names it", s.SessionID.Source)
	}
	if s.MaxPendingTurns < 1 || s.MaxInflightFrames < 1 || s.MaxFrameBytes < 1 || s.MaxFrameBytes > maxStdioFrameBytes || s.StartupTimeoutSeconds < 1 || s.StartupTimeoutSeconds > maxStartupSeconds {
		return refuse("frame, turn, inflight and startup bounds are missing or out of range")
	}
	if len(s.TerminalPredicates) == 0 {
		return refuse("no terminal_predicates")
	}
	inputs := 0
	for _, f := range s.Frames {
		switch f.Kind {
		case "initialize", "input", "interrupt", "close", "request", "response", "notification", "error":
		default:
			return refuse("frame kind %q", f.Kind)
		}
		if f.Direction != "stdin" && f.Direction != "stdout" {
			return refuse("frame direction %q", f.Direction)
		}
		switch f.ResponseDisposition {
		case "", "ack", "deny", "hold":
		default:
			return refuse("response_disposition %q", f.ResponseDisposition)
		}
		if f.Kind == "input" && f.Direction == "stdin" {
			inputs++
		}
	}
	if inputs != 1 {
		return refuse("exactly one stdin input frame is required")
	}
	rules, sets := map[string]bool{}, map[string]bool{}
	for _, r := range s.EvidenceRules {
		rules[r.Name] = true
		if err := validateStdioConditions(r.MatchAll); err != nil {
			return refuse("%v", err)
		}
	}
	for _, set := range s.OpenSets {
		sets[set.Name] = true
	}
	check := func(predicates []stdioPredicate, startup bool) error {
		for _, p := range predicates {
			if startup != (p.Outcome == "startup_ready") {
				return refuse("predicate outcome %q", p.Outcome)
			}
			if !startup && p.Outcome != "succeeded" && p.Outcome != "failed" && p.Outcome != "cancelled" {
				return refuse("predicate outcome %q", p.Outcome)
			}
			if p.EventType == "" && len(p.MatchAll) == 0 {
				return refuse("a predicate with no event_type and no conditions")
			}
			if err := validateStdioConditions(p.MatchAll); err != nil {
				return refuse("%v", err)
			}
			for _, name := range append(append([]string{}, p.RequiredEvidence...), p.ExcludedEvidence...) {
				if !rules[name] {
					return refuse("unknown evidence rule %q", name)
				}
			}
			for _, name := range p.EmptySets {
				if !sets[name] {
					return refuse("unknown open set %q", name)
				}
			}
		}
		return nil
	}
	if err := check(s.StartupPredicates, true); err != nil {
		return err
	}
	return check(s.TerminalPredicates, false)
}

func validateStdioConditions(conditions []stdioCondition) error {
	for _, c := range conditions {
		switch c.Operator {
		case "eq", "in", "exists", "absent":
		default:
			return fmt.Errorf("condition operator %q", c.Operator)
		}
		switch c.BindingRef {
		case "", "subject_id", "operation_id", "input_id", "interrupt_id":
		default:
			return fmt.Errorf("binding_ref %q", c.BindingRef)
		}
	}
	return nil
}

func renderTemplate(template any, values map[string]string) (any, error) {
	switch v := template.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			rendered, err := renderTemplate(item, values)
			if err != nil {
				return nil, err
			}
			out[key] = rendered
		}
		return out, nil
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			rendered, err := renderTemplate(item, values)
			if err != nil {
				return nil, err
			}
			out[i] = rendered
		}
		return out, nil
	case string:
		return renderString(v, values)
	}
	return template, nil
}

func renderString(s string, values map[string]string) (string, error) {
	var missing string
	out := templatePlaceholder.ReplaceAllStringFunc(s, func(p string) string {
		value, ok := values[strings.Trim(p, "{}")]
		if !ok {
			missing = p
		}
		return value
	})
	if missing != "" {
		return "", fmt.Errorf("%s: substitution %s is not available", transportUnsupported, missing)
	}
	return out, nil
}

func lookupPath(m map[string]any, path string) (any, bool) {
	var current any = m
	for _, part := range strings.Split(path, ".") {
		object, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		if current, ok = object[part]; !ok {
			return nil, false
		}
	}
	return current, true
}

func setPath(m map[string]any, path string, value any) error {
	parts := strings.Split(path, ".")
	for _, part := range parts[:len(parts)-1] {
		next, ok := m[part].(map[string]any)
		if !ok {
			if _, taken := m[part]; taken {
				return fmt.Errorf("%s: path %q crosses a value", transportUnsupported, path)
			}
			next = map[string]any{}
			m[part] = next
		}
		m = next
	}
	m[parts[len(parts)-1]] = value
	return nil
}

func scalarString(v any) (string, bool) {
	switch s := v.(type) {
	case string:
		return s, true
	case float64:
		return strconv.FormatFloat(s, 'f', -1, 64), true
	}
	return "", false
}

type stdioRoots struct {
	Home, Workdir string
}

type stdioTransport struct {
	spec      *stdioSpec
	bin       string
	roots     stdioRoots
	values    map[string]string
	attached  <-chan struct{}
	logf      func(string, ...any)
	written   []string
	confine   *confinement
	cmd       *exec.Cmd
	in        io.WriteCloser
	exited    chan struct{}
	startup   chan struct{}
	terminal  chan struct{}
	broken    chan struct{}
	writeLock sync.Mutex

	mu       sync.Mutex
	nextID   int
	pending  map[string]string
	replies  map[string]chan error
	held     int
	session  string
	evidence map[string]bool
	open     map[string]map[string]bool
	ready    bool
	outcome  string
	failure  error
	stopOnce sync.Once
}

func newUUID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}

func newStdioTransport(spec *stdioSpec, bin string, roots stdioRoots, executionID, mcpURL, mcpAuthorization string, attached <-chan struct{}, logf func(string, ...any)) (*stdioTransport, error) {
	t := &stdioTransport{
		spec: spec, bin: bin, roots: roots, attached: attached, logf: logf,
		exited: make(chan struct{}), startup: make(chan struct{}), terminal: make(chan struct{}), broken: make(chan struct{}),
		pending: map[string]string{}, replies: map[string]chan error{}, evidence: map[string]bool{}, open: map[string]map[string]bool{},
		ready: len(spec.StartupPredicates) == 0,
	}
	inputID, err := newUUID()
	if err != nil {
		return nil, err
	}
	interruptID, err := newUUID()
	if err != nil {
		return nil, err
	}
	t.values = map[string]string{
		"workdir": roots.Workdir, "isolated_home": roots.Home, "mcp_url": mcpURL, "mcp_authorization": mcpAuthorization,
		"operation_id": executionID, "input_id": inputID, "interrupt_id": interruptID, "protocol_version": spec.ProtocolVersion,
	}
	if spec.SessionID.Source == "generated" {
		if t.session, err = newUUID(); err != nil {
			return nil, err
		}
		t.values["session_id"] = t.session
	}
	if t.ready {
		close(t.startup)
	}
	return t, nil
}

func (t *stdioTransport) writeConfigFiles() error {
	for _, f := range t.spec.ConfigFiles {
		root := map[string]string{"isolated_home": t.roots.Home, "workdir": t.roots.Workdir}[f.Root]
		clean := filepath.Clean(filepath.FromSlash(f.RelativePath))
		if root == "" || f.Format != "json" || f.Mode != "owner_read_write" || clean != filepath.FromSlash(f.RelativePath) || !filepath.IsLocal(clean) {
			return fmt.Errorf("%s: config file %q", transportUnsupported, f.RelativePath)
		}
		content, err := renderTemplate(f.ContentTemplate, t.values)
		if err != nil {
			return err
		}
		body, err := json.Marshal(content)
		if err != nil {
			return err
		}
		dir := root
		parts := strings.Split(clean, string(filepath.Separator))
		for _, part := range parts[:len(parts)-1] {
			dir = filepath.Join(dir, part)
			if err := os.Mkdir(dir, 0o700); err != nil && !os.IsExist(err) {
				return err
			}
			if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
				return fmt.Errorf("config directory %s is not a plain directory", dir)
			}
		}
		path := filepath.Join(root, clean)
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		t.written = append(t.written, path)
		_, err = file.Write(body)
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return err
		}
		if len(t.spec.ConfigFiles) == 1 {
			t.values["config_path"] = path
		}
	}
	return nil
}

func (t *stdioTransport) Start() (int, error) {
	if err := t.writeConfigFiles(); err != nil {
		return 0, err
	}
	args := make([]string, len(t.spec.ArgvTemplate))
	for i, template := range t.spec.ArgvTemplate {
		arg, err := renderString(template, t.values)
		if err != nil {
			return 0, err
		}
		args[i] = arg
	}
	cmd := exec.Command(t.bin, args...)
	cmd.Dir = t.roots.Workdir
	cmd.Env = stdioEnv(t.roots.Home)
	if t.confine != nil {
		if _, err := confineCommand(cmd, t.confine); err != nil {
			return 0, err
		}
		cmd.Env = append(cmd.Env, "TMPDIR="+t.confine.Tmp)
	}
	isolateProcess(cmd)
	in, err := cmd.StdinPipe()
	if err != nil {
		return 0, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return 0, err
	}
	if err := cmd.Start(); err != nil {
		return 0, fmt.Errorf("start the agent: %w", err)
	}
	t.cmd, t.in = cmd, in
	go t.read(out)
	return cmd.Process.Pid, nil
}

func stdioEnv(home string) []string {
	env := []string{"HOME=" + home}
	for _, key := range []string{"PATH", "LANG", "TMPDIR", "SYSTEMROOT", "WINDIR"} {
		if v, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+v)
		}
	}
	return env
}

func (t *stdioTransport) fail(err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.failLocked(err)
}

func (t *stdioTransport) failLocked(err error) {
	if t.failure == nil && t.outcome == "" {
		t.failure = err
		close(t.broken)
	}
}

func (t *stdioTransport) read(out io.Reader) {
	defer close(t.exited)
	scanner := bufio.NewScanner(out)
	limit := int(t.spec.MaxFrameBytes) + 1
	scanner.Buffer(make([]byte, 0, min(limit, 64<<10)), limit)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var frame map[string]any
		if err := json.Unmarshal(line, &frame); err != nil || frame == nil {
			t.fail(errors.New("the agent sent a frame that is not a JSON object"))
			break
		}
		if err := t.handle(frame); err != nil {
			t.fail(err)
			break
		}
	}
	if err := scanner.Err(); err != nil {
		t.fail(fmt.Errorf("the agent's output could not be read within %d bytes per frame: %w", t.spec.MaxFrameBytes, err))
	}
	t.fail(errors.New("the agent closed its output without a final state"))
}

type inboundFrame struct {
	kind, eventType, requestID string
	declared                   *stdioFrame
}

func (t *stdioTransport) declared(kinds []string, typeValue, method string) *stdioFrame {
	for i := range t.spec.Frames {
		f := &t.spec.Frames[i]
		if f.Direction != "stdout" || f.TypeValue != typeValue || f.Method != method {
			continue
		}
		for _, kind := range kinds {
			if f.Kind == kind {
				return f
			}
		}
	}
	return nil
}

var inboundKinds = []string{"initialize", "request", "response", "notification", "error"}

func (t *stdioTransport) classify(frame map[string]any) (inboundFrame, error) {
	text := func(path string) string {
		if path == "" {
			return ""
		}
		v, _ := lookupPath(frame, path)
		s, _ := scalarString(v)
		return s
	}
	if t.spec.RPCEnvelope == "jsonrpc_2_0" {
		if frame["jsonrpc"] != "2.0" {
			return inboundFrame{}, errors.New("the agent sent a frame outside JSON-RPC 2.0")
		}
		method, _ := frame["method"].(string)
		id, hasID := scalarString(frame["id"])
		switch {
		case method != "" && hasID:
			return inboundFrame{kind: "request", eventType: method, requestID: id, declared: t.declared([]string{"request"}, "", method)}, nil
		case method != "":
			f := t.declared([]string{"notification", "error"}, "", method)
			if f == nil {
				return inboundFrame{}, fmt.Errorf("the agent sent an undeclared notification %q", method)
			}
			return inboundFrame{kind: f.Kind, eventType: method, declared: f}, nil
		case hasID:
			return inboundFrame{kind: "response", eventType: "response", requestID: id}, nil
		}
		return inboundFrame{}, errors.New("the agent sent a frame with no method and no id")
	}
	typeValue, method := text(t.spec.FrameTypePath), text(t.spec.MethodPath)
	f := t.declared(inboundKinds, typeValue, method)
	if f == nil {
		f = t.declared(inboundKinds, typeValue, "")
	}
	if typeValue == "" || f == nil {
		return inboundFrame{}, fmt.Errorf("the agent sent an undeclared frame type %q", typeValue)
	}
	event := typeValue
	if method != "" {
		event = method
	}
	return inboundFrame{kind: f.Kind, eventType: event, requestID: text(t.spec.RequestIDPath), declared: f}, nil
}

func (t *stdioTransport) checkSession(frame map[string]any, path string) error {
	if path == "" {
		return nil
	}
	v, ok := lookupPath(frame, path)
	if !ok {
		return nil
	}
	if s, _ := scalarString(v); s == "" || s != t.session {
		return errors.New("the agent sent a frame for another session")
	}
	return nil
}

func (t *stdioTransport) handle(frame map[string]any) error {
	in, err := t.classify(frame)
	if err != nil {
		return err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.session == "" {
		if v, ok := lookupPath(frame, t.spec.SessionID.InitPath); ok {
			t.session, _ = scalarString(v)
			t.values["session_id"] = t.session
		}
	}
	if t.session != "" {
		if err := t.checkSession(frame, t.spec.SessionID.EventPath); err != nil {
			return err
		}
		if in.declared != nil {
			if err := t.checkSession(frame, in.declared.SessionPath); err != nil {
				return err
			}
		}
	}
	switch in.kind {
	case "request":
		return t.answerLocked(in)
	case "response", "error", "initialize":
		if err := t.correlateLocked(frame, in); err != nil {
			return err
		}
	}
	t.observeLocked(frame, in.eventType)
	return t.decideLocked(frame, in.eventType)
}

func (t *stdioTransport) correlateLocked(frame map[string]any, in inboundFrame) error {
	id := in.requestID
	if in.declared != nil && in.declared.CorrelationPath != "" {
		v, _ := lookupPath(frame, in.declared.CorrelationPath)
		id, _ = scalarString(v)
	}
	if id == "" {
		if t.spec.Protocol == "request_id_json_rpc" && in.kind == "response" {
			return errors.New("the agent sent a response that names no request")
		}
		return nil
	}
	if _, ok := t.pending[id]; !ok {
		return fmt.Errorf("the agent answered request %q, which was not sent or was already answered", id)
	}
	delete(t.pending, id)
	errorPath := t.spec.ErrorPath
	if errorPath == "" {
		errorPath = "error"
	}
	var failed error
	if v, ok := lookupPath(frame, errorPath); ok && v != nil {
		failed = fmt.Errorf("the agent refused the request: %v", firstLine(fmt.Sprint(v)))
	}
	if reply := t.replies[id]; reply != nil {
		delete(t.replies, id)
		reply <- failed
		return nil
	}
	return failed
}

func (t *stdioTransport) observeLocked(frame map[string]any, event string) {
	for _, rule := range t.spec.EvidenceRules {
		if rule.EventType != event || !t.matches(frame, rule.MatchAll) {
			continue
		}
		if rule.SubjectIDPath != "" {
			v, _ := lookupPath(frame, rule.SubjectIDPath)
			if s, _ := scalarString(v); s == "" || s != t.session {
				continue
			}
		}
		if rule.CorrelationPath != "" {
			v, _ := lookupPath(frame, rule.CorrelationPath)
			if s, _ := scalarString(v); s == "" || s != t.values[rule.CorrelationBinding] {
				continue
			}
		}
		t.evidence[rule.Name] = true
	}
	for _, set := range t.spec.OpenSets {
		v, _ := lookupPath(frame, set.EntityIDPath)
		id, _ := scalarString(v)
		if id == "" {
			continue
		}
		if t.open[set.Name] == nil {
			t.open[set.Name] = map[string]bool{}
		}
		for _, opened := range set.OpenEventTypes {
			if opened == event {
				t.open[set.Name][id] = true
			}
		}
		for _, closed := range set.CloseEventTypes {
			if closed == event {
				delete(t.open[set.Name], id)
			}
		}
	}
}

func (t *stdioTransport) matches(frame map[string]any, conditions []stdioCondition) bool {
	for _, c := range conditions {
		v, ok := lookupPath(frame, c.Path)
		want := c.Value
		if c.BindingRef != "" {
			bound := t.values[c.BindingRef]
			if c.BindingRef == "subject_id" {
				bound = t.session
			}
			if bound == "" {
				return false
			}
			want = bound
			if c.Operator == "in" {
				want = []any{bound}
			}
		}
		switch c.Operator {
		case "exists":
			if !ok {
				return false
			}
		case "absent":
			if ok {
				return false
			}
		case "eq":
			if !ok || !reflect.DeepEqual(v, want) {
				return false
			}
		case "in":
			list, _ := want.([]any)
			found := false
			for _, item := range list {
				found = found || (ok && reflect.DeepEqual(v, item))
			}
			if !found {
				return false
			}
		}
	}
	return true
}

func (t *stdioTransport) predicateHolds(p stdioPredicate, frame map[string]any, event string) bool {
	if p.EventType != "" && p.EventType != event {
		return false
	}
	if !t.matches(frame, p.MatchAll) {
		return false
	}
	for _, name := range p.RequiredEvidence {
		if !t.evidence[name] {
			return false
		}
	}
	for _, name := range p.ExcludedEvidence {
		if t.evidence[name] {
			return false
		}
	}
	for _, name := range p.EmptySets {
		if len(t.open[name]) != 0 {
			return false
		}
	}
	return true
}

func (t *stdioTransport) decideLocked(frame map[string]any, event string) error {
	if !t.ready {
		for _, p := range t.spec.StartupPredicates {
			if t.predicateHolds(p, frame, event) {
				t.ready = true
				close(t.startup)
				break
			}
		}
	}
	outcome := ""
	for _, p := range t.spec.TerminalPredicates {
		if !t.predicateHolds(p, frame, event) {
			continue
		}
		if outcome != "" && outcome != p.Outcome {
			return fmt.Errorf("the agent's frame matches both %s and %s", outcome, p.Outcome)
		}
		outcome = p.Outcome
	}
	if outcome == "" || t.outcome != "" || t.failure != nil {
		return nil
	}
	t.outcome = map[string]string{"succeeded": terminalCompleted, "cancelled": terminalInterrupted, "failed": terminalFailed}[outcome]
	close(t.terminal)
	return nil
}

func (t *stdioTransport) answerLocked(in inboundFrame) error {
	disposition := "deny"
	if in.declared == nil {
		if t.spec.RPCEnvelope != "jsonrpc_2_0" {
			return fmt.Errorf("the agent made an undeclared request %q", in.eventType)
		}
	} else if in.declared.ResponseDisposition != "" {
		disposition = in.declared.ResponseDisposition
	}
	if in.requestID == "" {
		return errors.New("the agent made a request with no id")
	}
	name := strings.ToLower(in.eventType)
	if disposition == "ack" && (strings.Contains(name, "approv") || strings.Contains(name, "permission")) {
		disposition = "deny"
	}
	if disposition == "hold" {
		t.held++
		if int64(t.held) > t.spec.MaxInflightFrames {
			return fmt.Errorf("the agent left more than %d requests waiting", t.spec.MaxInflightFrames)
		}
		t.logf("agent request %q is held; the runner does not decide it", in.eventType)
		return nil
	}
	var body any
	if in.declared != nil && in.declared.PayloadTemplate != nil {
		rendered, err := renderTemplate(in.declared.PayloadTemplate, t.values)
		if err != nil {
			return err
		}
		body = rendered
	}
	reply := map[string]any{}
	denial := map[string]any{"code": runnerDenialCode, "message": runnerDenialMessage}
	if t.spec.RPCEnvelope == "jsonrpc_2_0" {
		reply["jsonrpc"] = "2.0"
		var id any = in.requestID
		if n, err := strconv.ParseInt(in.requestID, 10, 64); err == nil {
			id = n
		}
		reply["id"] = id
		if body == nil && disposition == "deny" {
			reply["error"] = denial
		} else {
			if body == nil {
				body = map[string]any{}
			}
			reply["result"] = body
		}
	} else {
		response := t.outbound("response")
		if response == nil {
			return fmt.Errorf("%s: no stdin response frame for a runtime request", transportUnsupported)
		}
		if err := setPath(reply, t.spec.FrameTypePath, response.TypeValue); err != nil {
			return err
		}
		if err := setPath(reply, t.spec.RequestIDPath, in.requestID); err != nil {
			return err
		}
		path, value := t.spec.ResultPath, body
		if body == nil && disposition == "deny" {
			path, value = t.spec.ErrorPath, denial
		}
		if path == "" {
			return fmt.Errorf("%s: result_path and error_path are required to answer a request", transportUnsupported)
		}
		if value == nil {
			value = map[string]any{}
		}
		if err := setPath(reply, path, value); err != nil {
			return err
		}
	}
	return t.write(reply)
}

func (t *stdioTransport) outbound(kind string) *stdioFrame {
	for i := range t.spec.Frames {
		if t.spec.Frames[i].Direction == "stdin" && t.spec.Frames[i].Kind == kind {
			return &t.spec.Frames[i]
		}
	}
	return nil
}

func (t *stdioTransport) write(message map[string]any) error {
	b, err := json.Marshal(message)
	if err != nil {
		return err
	}
	if int64(len(b)) > t.spec.MaxFrameBytes {
		return fmt.Errorf("the frame to the agent is larger than %d bytes", t.spec.MaxFrameBytes)
	}
	t.writeLock.Lock()
	defer t.writeLock.Unlock()
	_, err = t.in.Write(append(b, '\n'))
	return err
}

func (t *stdioTransport) send(f *stdioFrame, extra map[string]any) (<-chan error, error) {
	t.mu.Lock()
	payload, err := renderTemplate(f.PayloadTemplate, t.values)
	if err != nil {
		t.mu.Unlock()
		return nil, err
	}
	object, _ := payload.(map[string]any)
	if payload != nil && object == nil {
		t.mu.Unlock()
		return nil, fmt.Errorf("%s: a payload_template must be an object", transportUnsupported)
	}
	if object == nil {
		object = map[string]any{}
	}
	for path, value := range extra {
		if err := setPath(object, path, value); err != nil {
			t.mu.Unlock()
			return nil, err
		}
	}
	message := object
	var reply chan error
	if t.spec.Protocol == "request_id_json_rpc" {
		if int64(len(t.pending)) >= t.spec.MaxInflightFrames {
			t.mu.Unlock()
			return nil, fmt.Errorf("more than %d requests are unanswered", t.spec.MaxInflightFrames)
		}
		t.nextID++
		id := strconv.Itoa(t.nextID)
		if t.spec.RPCEnvelope == "jsonrpc_2_0" {
			message = map[string]any{"jsonrpc": "2.0", "id": t.nextID, "method": f.Method, "params": object}
		} else {
			message = map[string]any{}
			if t.spec.ParamsPath != "" {
				err = setPath(message, t.spec.ParamsPath, object)
			} else {
				for key, value := range object {
					if err = setPath(message, key, value); err != nil {
						break
					}
				}
			}
			set := []struct{ path, value string }{{t.spec.FrameTypePath, f.TypeValue}, {t.spec.RequestIDPath, id}, {t.spec.MethodPath, f.Method}}
			for _, field := range set {
				if err != nil || field.path == "" || field.value == "" {
					continue
				}
				err = setPath(message, field.path, field.value)
			}
			if err != nil {
				t.mu.Unlock()
				return nil, err
			}
		}
		reply = make(chan error, 1)
		t.pending[id] = f.Kind
		t.replies[id] = reply
	} else if f.TypeValue != "" {
		if err := setPath(message, t.spec.FrameTypePath, f.TypeValue); err != nil {
			t.mu.Unlock()
			return nil, err
		}
	}
	t.mu.Unlock()
	return reply, t.write(message)
}

func (t *stdioTransport) await(ctx context.Context, reply <-chan error) error {
	if reply == nil {
		return nil
	}
	select {
	case err := <-reply:
		return err
	case <-t.broken:
		return t.failed()
	case <-t.terminal:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (t *stdioTransport) failed() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.failure
}

func (t *stdioTransport) BindAndProve(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(t.spec.StartupTimeoutSeconds)*time.Second)
	defer cancel()
	if f := t.outbound("initialize"); f != nil {
		reply, err := t.send(f, nil)
		if err != nil {
			return err
		}
		if err := t.await(ctx, reply); err != nil {
			return fmt.Errorf("initialize: %w", err)
		}
	}
	for _, wait := range []struct {
		done <-chan struct{}
		what string
	}{{t.startup, "did not report ready"}, {t.attached, "did not connect to the grant session"}} {
		select {
		case <-wait.done:
		case <-t.broken:
			return t.failed()
		case <-ctx.Done():
			return fmt.Errorf("the agent %s within %d seconds", wait.what, t.spec.StartupTimeoutSeconds)
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.session == "" {
		return errors.New("the agent did not name its session")
	}
	if t.outcome != "" {
		return errors.New("the agent reported a final state before any input")
	}
	return nil
}

func (t *stdioTransport) attachment() api.HandoffRunAttachment {
	t.mu.Lock()
	defer t.mu.Unlock()
	return api.HandoffRunAttachment{RuntimeVersion: t.spec.BinaryVersion, ThreadID: t.session, AttachmentName: AttachmentName}
}

func (t *stdioTransport) reopen() error {
	return errors.New("this runner cannot open a fresh session for this agent")
}

func (t *stdioTransport) SendFirstInput(ctx context.Context, text string) error {
	t.mu.Lock()
	t.values["input"] = text
	session := t.session
	t.mu.Unlock()
	extra := map[string]any{}
	if t.spec.SessionID.InputPath != "" {
		extra[t.spec.SessionID.InputPath] = session
	}
	_, err := t.send(t.outbound("input"), extra)
	return err
}

func (t *stdioTransport) WaitTerminal(ctx context.Context) (string, error) {
	select {
	case <-t.terminal:
	case <-t.broken:
		return "", t.failed()
	case <-ctx.Done():
		return "", ctx.Err()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.outcome, nil
}

func (t *stdioTransport) Interrupt() {
	f := t.outbound("interrupt")
	if f == nil || t.in == nil {
		return
	}
	if _, err := t.send(f, nil); err != nil {
		t.logf("interrupt: %v", err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), stdioInterruptWait)
	defer cancel()
	_, _ = t.WaitTerminal(ctx)
}

func (t *stdioTransport) Close() {
	t.stopOnce.Do(func() {
		if t.in != nil {
			if f := t.outbound("close"); f != nil {
				if _, err := t.send(f, nil); err != nil {
					t.logf("close: %v", err)
				}
			}
			_ = t.in.Close()
		}
		if t.cmd != nil && t.cmd.Process != nil {
			killTree(t.cmd.Process.Pid)
			_ = t.cmd.Wait()
		}
		for _, path := range t.written {
			_ = os.Remove(path)
		}
	})
}

var shellNames = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "fish": true, "csh": true, "tcsh": true, "cmd.exe": true, "powershell.exe": true, "pwsh": true}

func verifyExecutable(spec *stdioSpec, enrolled map[string]string) (string, error) {
	path, ok := enrolled[spec.Executable]
	if !ok {
		return "", fmt.Errorf("the program %q is not enrolled on this device (run: telara handoff runner enroll %s <absolute path>)", spec.Executable, spec.Executable)
	}
	if !filepath.IsAbs(path) || (filepath.IsAbs(spec.Executable) && filepath.Clean(spec.Executable) != filepath.Clean(path)) {
		return "", fmt.Errorf("the enrolled path for %q is not the absolute path this destination names", spec.Executable)
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(real)
	if err != nil || !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a program file", path)
	}
	if shellNames[filepath.Base(real)] {
		return "", fmt.Errorf("%s is a shell; the runner does not start agents through a shell", path)
	}
	file, err := os.Open(real)
	if err != nil {
		return "", err
	}
	defer file.Close()
	line, err := bufio.NewReader(io.LimitReader(file, 256)).ReadString('\n')
	if err != nil && err != io.EOF {
		return "", err
	}
	if strings.HasPrefix(line, "#!") {
		for _, field := range strings.Fields(strings.TrimPrefix(line, "#!")) {
			if shellNames[filepath.Base(field)] {
				return "", fmt.Errorf("%s is a shell script; the runner does not start agents through a shell", path)
			}
		}
	}
	return real, nil
}

type boundedOutput struct {
	buf  bytes.Buffer
	over bool
}

func (b *boundedOutput) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > maxVersionOutput {
		b.over = true
		return len(p), nil
	}
	return b.buf.Write(p)
}

func verifyVersion(ctx context.Context, bin, home string, spec *stdioSpec, confine ...*confinement) error {
	ctx, cancel := context.WithTimeout(ctx, versionProbeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, spec.VersionArgs...)
	cmd.Env = stdioEnv(home)
	cmd.Dir = home
	var out boundedOutput
	cmd.Stdout = &out
	cmd.WaitDelay = time.Second
	for _, c := range confine {
		if _, err := confineCommand(cmd, c); err != nil {
			return err
		}
		cmd.Env = append(cmd.Env, "TMPDIR="+c.Tmp)
	}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("read the agent's version: %w", err)
	}
	if out.over {
		return fmt.Errorf("the agent's version output is larger than %d bytes", maxVersionOutput)
	}
	want := strings.TrimPrefix(spec.BinaryVersion, "v")
	for _, field := range strings.Fields(out.buf.String()) {
		if strings.TrimPrefix(field, "v") == want {
			return nil
		}
	}
	return fmt.Errorf("the installed agent is not version %s, the version this destination was checked with", spec.BinaryVersion)
}
