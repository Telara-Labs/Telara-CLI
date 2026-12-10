package capture

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SandboxConfig is the file a workload proxy reads at start. The profile is
// fixed until the next deploy. There is no device key and no receiver wait.
type SandboxConfig struct {
	APIURL     string `json:"api_url"`
	Listen     string `json:"listen"`
	Credential struct {
		Method    string `json:"method"`
		KeyFile   string `json:"key_file,omitempty"`
		TokenFile string `json:"token_file,omitempty"`
	} `json:"credential"`
	Profile    Profile `json:"-"`
	ListenPort int     `json:"-"`
}

// LoadSandboxConfig reads one config file. Unknown fields are refused. The
// key stays in the file. This function does not copy it into an environment
// variable and does not return the key bytes.
func LoadSandboxConfig(path string) (SandboxConfig, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return SandboxConfig{}, fmt.Errorf("sandbox config file: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var envelope struct {
		APIURL     string          `json:"api_url"`
		Listen     string          `json:"listen"`
		Credential json.RawMessage `json:"credential"`
		Profile    json.RawMessage `json:"profile"`
	}
	if err := dec.Decode(&envelope); err != nil {
		if field, ok := unknownJSONField(err); ok {
			return SandboxConfig{}, fmt.Errorf("config file has unknown field %q", field)
		}
		return SandboxConfig{}, fmt.Errorf("sandbox config file is not the documented JSON object: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != nil && !errors.Is(err, io.EOF) {
		return SandboxConfig{}, fmt.Errorf("sandbox config file is not the documented JSON object: %w", err)
	}
	listen := strings.TrimSpace(envelope.Listen)
	if listen == "" {
		listen = "127.0.0.1:18437"
	}
	host, portText, err := net.SplitHostPort(listen)
	if err != nil || host != "127.0.0.1" {
		return SandboxConfig{}, fmt.Errorf("listen %q must be a 127.0.0.1 address", listen)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return SandboxConfig{}, fmt.Errorf("listen %q must be a 127.0.0.1 address", listen)
	}
	var cred struct {
		Method    string `json:"method"`
		KeyFile   string `json:"key_file,omitempty"`
		TokenFile string `json:"token_file,omitempty"`
	}
	credDec := json.NewDecoder(bytes.NewReader(envelope.Credential))
	credDec.DisallowUnknownFields()
	if err := credDec.Decode(&cred); err != nil {
		if field, ok := unknownJSONField(err); ok {
			return SandboxConfig{}, fmt.Errorf("config file has unknown field %q", field)
		}
		return SandboxConfig{}, fmt.Errorf("sandbox config file is not the documented JSON object: %w", err)
	}
	switch cred.Method {
	case "service_key":
		if strings.TrimSpace(cred.KeyFile) == "" {
			return SandboxConfig{}, fmt.Errorf("credential.key_file is required for service_key")
		}
		if err := secretFileMode(cred.KeyFile, "key file"); err != nil {
			return SandboxConfig{}, err
		}
	case "oidc_workload":
		if strings.TrimSpace(cred.TokenFile) == "" {
			return SandboxConfig{}, fmt.Errorf("credential.token_file is required for oidc_workload")
		}
		if err := secretFileMode(cred.TokenFile, "token file"); err != nil {
			return SandboxConfig{}, err
		}
	default:
		return SandboxConfig{}, fmt.Errorf("credential.method %q is not service_key or oidc_workload", cred.Method)
	}
	if len(envelope.Profile) == 0 {
		return SandboxConfig{}, fmt.Errorf("sandbox profile is required")
	}
	profile, err := ParseProfile(envelope.Profile)
	if err != nil {
		return SandboxConfig{}, err
	}
	if strings.TrimSpace(envelope.APIURL) == "" {
		return SandboxConfig{}, fmt.Errorf("sandbox api_url is empty")
	}
	cfg := SandboxConfig{APIURL: strings.TrimSpace(envelope.APIURL), Listen: listen, Profile: profile, ListenPort: port}
	cfg.Credential.Method = cred.Method
	cfg.Credential.KeyFile = cred.KeyFile
	cfg.Credential.TokenFile = cred.TokenFile
	return cfg, nil
}

func unknownJSONField(err error) (string, bool) {
	const marker = "unknown field "
	msg := err.Error()
	i := strings.Index(msg, marker)
	if i < 0 {
		return "", false
	}
	field := msg[i+len(marker):]
	field = strings.Trim(field, "\" ")
	if cut := strings.IndexAny(field, "\" \n"); cut >= 0 {
		field = field[:cut]
	}
	if field == "" {
		return "", false
	}
	return field, true
}

func secretFileMode(path, name string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("credential %s cannot be read: %w", name, err)
	}
	if info.IsDir() {
		return fmt.Errorf("credential %s cannot be read: %s is a directory", name, path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s is readable by group or others (mode %04o); refusing to start", name, info.Mode().Perm())
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("credential %s cannot be read: %w", name, err)
	}
	if strings.TrimSpace(string(body)) == "" {
		return fmt.Errorf("credential %s is empty", name)
	}
	return nil
}

// RefreshDeadline is sixty seconds before the session expiry.
func RefreshDeadline(exp time.Time) (time.Time, error) {
	if exp.IsZero() {
		return time.Time{}, fmt.Errorf("sandbox token expiry is empty")
	}
	return exp.Add(-60 * time.Second), nil
}

// sessionRefresher owns the workload session refresh deadlines. Each
// successful exchange presents the new session and arms the next deadline
// from the new expiry. A failed exchange is loud: it clears the presented
// session and reports through onFail, which stops the proxy. It never
// silently keeps serving with an expired session, and it never retries in
// a tight loop. The previous StartSession helper could not do this because
// its exchange returned no new expiry and had no failure channel, so it was
// removed in favour of this refresher, which prepareSandbox uses.
// poll-exception: (e) every deadline is a token expiry, not a scan.
type sessionRefresher struct {
	proxy    *Proxy
	exchange func(context.Context) (SessionGrant, error)
	onFail   func(error)

	mu      sync.Mutex
	timer   *time.Timer
	stopped bool
}

func (r *sessionRefresher) stop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopped = true
	if r.timer != nil {
		r.timer.Stop()
	}
}

func (r *sessionRefresher) arm(exp time.Time) error {
	deadline, err := RefreshDeadline(exp)
	if err != nil {
		return err
	}
	wait := time.Until(deadline)
	if wait <= 0 {
		return fmt.Errorf("sandbox refresh deadline has passed")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped {
		return nil
	}
	// poll-exception: (e) the deadline is the token expiry, not a scan.
	r.timer = time.AfterFunc(wait, r.refresh)
	return nil
}

func (r *sessionRefresher) refresh() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	grant, err := r.exchange(ctx)
	cancel()
	if err != nil {
		r.fail(fmt.Errorf("sandbox session refresh failed: %w", err))
		return
	}
	if r.proxy != nil {
		r.proxy.setSessionKey(grant.Token)
	}
	if err := r.arm(grant.ExpiresAt); err != nil {
		r.fail(fmt.Errorf("sandbox session refresh failed: %w", err))
	}
}

func (r *sessionRefresher) fail(err error) {
	if r.proxy != nil {
		r.proxy.setSessionKey("")
	}
	if r.onFail != nil {
		r.onFail(err)
	}
}

// SessionGrant is the minted session. The platform token is not kept.
type SessionGrant struct {
	Token     string
	ExpiresAt time.Time
}

// sandboxExchangePost is one bounded request.
// poll-exception: (d) a bounded wait inside one exchange.
var sandboxExchangePost = postSandboxExchange

func postSandboxExchange(ctx context.Context, endpoint, bearer string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16+1))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	if len(body) > 1<<16 {
		return resp.StatusCode, nil, fmt.Errorf("sandbox session exchange response is too large")
	}
	return resp.StatusCode, body, nil
}

// ExchangeWorkloadSession posts the platform token to /v1/mcp/session and
// returns the minted session. The platform token is not returned and is not
// put in an error.
func ExchangeWorkloadSession(ctx context.Context, apiURL, tokenFile string, post func(context.Context, string, string) (int, []byte, error)) (SessionGrant, error) {
	if strings.TrimSpace(apiURL) == "" || post == nil {
		return SessionGrant{}, fmt.Errorf("sandbox session exchange is not configured")
	}
	raw, err := os.ReadFile(tokenFile)
	if err != nil {
		return SessionGrant{}, fmt.Errorf("credential token file cannot be read: %w", err)
	}
	platform := strings.TrimSpace(string(raw))
	if platform == "" {
		return SessionGrant{}, fmt.Errorf("credential token file is empty")
	}
	status, body, err := post(ctx, strings.TrimRight(apiURL, "/")+"/v1/mcp/session", platform)
	if err != nil {
		return SessionGrant{}, fmt.Errorf("sandbox session exchange: %w", err)
	}
	if status != http.StatusOK {
		return SessionGrant{}, fmt.Errorf("sandbox session exchange refused (%d)", status)
	}
	var parsed struct {
		SessionToken string `json:"session_token"`
		ExpiresAt    int64  `json:"expires_at"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return SessionGrant{}, fmt.Errorf("sandbox session exchange response is not the documented JSON object")
	}
	if parsed.SessionToken == "" || strings.Contains(parsed.SessionToken, platform) {
		return SessionGrant{}, fmt.Errorf("sandbox session exchange returned no session")
	}
	if parsed.ExpiresAt <= 0 {
		return SessionGrant{}, fmt.Errorf("sandbox token expiry is empty")
	}
	return SessionGrant{Token: parsed.SessionToken, ExpiresAt: time.Unix(parsed.ExpiresAt, 0).UTC()}, nil
}

// RunSandbox listens with the profile from the file. It does not write the
// laptop state file, does not register a device, and does not wait on the
// receiver. A service key is read into the process and is not written to the
// environment. An oidc workload exchanges once before it listens, refreshes
// at each expiry minus sixty seconds, and stops with the refresh error when
// a refresh exchange is refused.
func RunSandbox(ctx context.Context, cfg SandboxConfig) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var failMu sync.Mutex
	var failErr error
	proxy, refresher, err := prepareSandbox(runCtx, cfg, func(refreshErr error) {
		failMu.Lock()
		if failErr == nil {
			failErr = refreshErr
		}
		failMu.Unlock()
		cancel()
	})
	if err != nil {
		return err
	}
	if refresher != nil {
		defer refresher.stop()
	}
	ln, err := listenCapture(cfg.ListenPort)
	if err != nil {
		return err
	}
	defer ln.Close()
	serveErr := proxy.Serve(runCtx, ln)
	failMu.Lock()
	refreshErr := failErr
	failMu.Unlock()
	if refreshErr != nil {
		return refreshErr
	}
	return serveErr
}

func prepareSandbox(ctx context.Context, cfg SandboxConfig, onFail func(error)) (*Proxy, *sessionRefresher, error) {
	proxy, err := sandboxProxy(cfg)
	if err != nil {
		return nil, nil, err
	}
	if cfg.Credential.Method != "oidc_workload" {
		return proxy, nil, nil
	}
	grant, err := ExchangeWorkloadSession(ctx, cfg.APIURL, cfg.Credential.TokenFile, sandboxExchangePost)
	if err != nil {
		return nil, nil, err
	}
	proxy.setSessionKey(grant.Token)
	refresher := &sessionRefresher{
		proxy:  proxy,
		onFail: onFail,
		exchange: func(exchangeCtx context.Context) (SessionGrant, error) {
			return ExchangeWorkloadSession(exchangeCtx, cfg.APIURL, cfg.Credential.TokenFile, sandboxExchangePost)
		},
	}
	if err := refresher.arm(grant.ExpiresAt); err != nil {
		refresher.stop()
		proxy.setSessionKey("")
		return nil, nil, err
	}
	return proxy, refresher, nil
}

func sandboxProxy(cfg SandboxConfig) (*Proxy, error) {
	profile := cfg.Profile
	proxy := &Proxy{
		APIURL:     cfg.APIURL,
		Profile:    func() Profile { return profile },
		ServiceUID: os.Getuid(),
		Identify:   platformIdentify,
		Resolve:    resolveHost,
	}
	if cfg.Credential.Method != "service_key" {
		return proxy, nil
	}
	body, err := os.ReadFile(cfg.Credential.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("credential key file cannot be read: %w", err)
	}
	key := strings.TrimSpace(string(body))
	if key == "" {
		return nil, fmt.Errorf("credential key file is empty")
	}
	proxy.MCPKey = key
	return proxy, nil
}

// dnsLookupIP is the workload resolver lookup. Tests replace it. Topic 11
// carries the same lookup as defaultResolve in connect.go; this sandbox
// copy keeps the workload proxy buildable on its own. Dedupe by binding
// sandboxProxy to defaultResolve when that change lands.
// poll-exception: (d) a bounded wait inside one CONNECT request.
var dnsLookupIP = func(ctx context.Context, host string) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, "ip", host)
}

// resolveHost resolves one CONNECT host once. DialTarget validates every
// returned address and dials the resolved IP, never the hostname, so a
// later dial cannot follow a different answer.
// poll-exception: (d) a bounded wait inside one CONNECT request.
func resolveHost(host string) ([]net.IP, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return dnsLookupIP(ctx, host)
}

// platformIdentify identifies an accepted peer with the tools the host
// actually has — this binding is the single place Topic 11's shared helper
// replaces both branches when it lands. macOS keeps the existing
// lsof/ps/codesign path. Linux uses /proc and runs no external binary, so
// it works in a workload container with no codesign and no lsof. Any other
// platform is refused by name instead of failing inside a macOS-only tool.
func platformIdentify(conn net.Conn) (int, recordedCaller, error) {
	switch runtime.GOOS {
	case "linux":
		return identifyLinux(conn, "/proc")
	case "darwin":
		return identifyAccepted(conn)
	default:
		return 0, recordedCaller{}, fmt.Errorf("capture peer identification is not supported on %s", runtime.GOOS)
	}
}

func identifyLinux(conn net.Conn, procRoot string) (int, recordedCaller, error) {
	localPort, remotePort, err := connPorts(conn)
	if err != nil {
		return 0, recordedCaller{}, err
	}
	pid, uid, err := linuxPeerPIDUID(procRoot, localPort, remotePort, os.Getpid())
	if err != nil {
		return 0, recordedCaller{}, err
	}
	self, parents, truncated, err := linuxIdentity(pid, procRoot)
	if err != nil {
		return 0, recordedCaller{}, err
	}
	self.ChainTruncated = truncated
	for _, parent := range parents {
		self.ParentChain = append(self.ParentChain, parent.ProcessIdentity)
	}
	return uid, self, nil
}

func linuxIdentity(pid int, procRoot string) (recordedCaller, []recordedCaller, bool, error) {
	got, err := attributeLinux(pid, procFSView{root: procRoot})
	if err != nil {
		return recordedCaller{}, nil, false, err
	}
	if got.Self.ProcessIdentity == "" {
		return recordedCaller{}, nil, false, fmt.Errorf("capture peer identity is empty")
	}
	return got.Self, got.Parents, got.Truncated, nil
}

func connPorts(conn net.Conn) (int, int, error) {
	local, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok || local == nil || local.Port <= 0 || local.Port > 65535 {
		return 0, 0, fmt.Errorf("capture peer is not a tcp address")
	}
	remotePort, err := peerPort(conn)
	if err != nil {
		return 0, 0, err
	}
	return local.Port, remotePort, nil
}

// procFSView reads one /proc tree. Tests point it at a fixture tree.
type procFSView struct {
	root string
}

func (v procFSView) exe(pid int) (string, error) {
	path, err := os.Readlink(filepath.Join(v.root, strconv.Itoa(pid), "exe"))
	if err != nil {
		return "", fmt.Errorf("capture peer exe: %w", err)
	}
	if strings.HasSuffix(path, " (deleted)") {
		return "", fmt.Errorf("capture peer exe %q is deleted", path)
	}
	return path, nil
}

func (v procFSView) stat(pid int) (string, error) {
	body, err := os.ReadFile(filepath.Join(v.root, strconv.Itoa(pid), "stat"))
	if err != nil {
		return "", fmt.Errorf("capture peer stat: %w", err)
	}
	return string(body), nil
}

func (v procFSView) contents(path string) ([]byte, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("capture peer exe contents: %w", err)
	}
	return body, nil
}

// linuxPeerPIDUID finds the one established connection to this listener
// from the remote port, then the process that owns its socket. This
// process is excluded. No process, or two different other processes, is an
// error. A pid whose fd directory cannot be read is skipped; such a peer
// cannot pass the same-uid admission check, so the lookup fails closed.
func linuxPeerPIDUID(procRoot string, localPort, remotePort, selfPID int) (int, int, error) {
	inodes := map[string]struct{}{}
	for _, name := range []string{"tcp", "tcp6"} {
		body, err := os.ReadFile(filepath.Join(procRoot, "net", name))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return 0, 0, fmt.Errorf("capture peer lookup: %w", err)
		}
		found, err := tcpInodesForRemotePort(string(body), localPort, remotePort)
		if err != nil {
			return 0, 0, err
		}
		for _, inode := range found {
			inodes[inode] = struct{}{}
		}
	}
	if len(inodes) == 0 {
		return 0, 0, fmt.Errorf("capture peer was not found")
	}
	pids, err := pidsOwningInodes(procRoot, inodes)
	if err != nil {
		return 0, 0, err
	}
	other, err := peerPID(pidsToRecords(pids), selfPID)
	if err != nil {
		return 0, 0, err
	}
	status, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(other), "status"))
	if err != nil {
		return 0, 0, fmt.Errorf("capture peer lookup: %w", err)
	}
	uid, err := parseProcUID(string(status))
	if err != nil {
		return 0, 0, err
	}
	return other, uid, nil
}

func pidsToRecords(pids []int) []lsofRecord {
	recs := make([]lsofRecord, 0, len(pids))
	for _, pid := range pids {
		recs = append(recs, lsofRecord{pid: pid})
	}
	return recs
}

// tcpInodesForRemotePort reads /proc/net/tcp text. The state column must be
// 01 (ESTABLISHED) and both ports must match. The inode is field 9.
func tcpInodesForRemotePort(text string, localPort, remotePort int) ([]string, error) {
	var inodes []string
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || i == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 10 {
			return nil, fmt.Errorf("capture peer socket table has a short line")
		}
		if fields[3] != "01" {
			continue
		}
		local, err := hexPort(fields[1])
		if err != nil || local != localPort {
			continue
		}
		remote, err := hexPort(fields[2])
		if err != nil || remote != remotePort {
			continue
		}
		inodes = append(inodes, fields[9])
	}
	return inodes, nil
}

func hexPort(hostport string) (int, error) {
	parts := strings.Split(hostport, ":")
	if len(parts) != 2 {
		return 0, fmt.Errorf("capture peer socket address %q is not a port", hostport)
	}
	port, err := strconv.ParseInt(parts[1], 16, 32)
	if err != nil || port <= 0 || port > 65535 {
		return 0, fmt.Errorf("capture peer socket port %q is not a port", parts[1])
	}
	return int(port), nil
}

func pidsOwningInodes(procRoot string, inodes map[string]struct{}) ([]int, error) {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, fmt.Errorf("capture peer lookup: %w", err)
	}
	var pids []int
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 || !entry.IsDir() {
			continue
		}
		fds, err := os.ReadDir(filepath.Join(procRoot, entry.Name(), "fd"))
		if err != nil {
			continue
		}
		matched := false
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(procRoot, entry.Name(), "fd", fd.Name()))
			if err != nil || !strings.HasPrefix(target, "socket:[") {
				continue
			}
			if _, ok := inodes[strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")]; ok {
				matched = true
				break
			}
		}
		if matched {
			pids = append(pids, pid)
		}
	}
	return pids, nil
}

// parseProcUID reads the real uid, the first field of the Uid line.
func parseProcUID(status string) (int, error) {
	for _, line := range strings.Split(status, "\n") {
		if !strings.HasPrefix(line, "Uid:") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "Uid:"))
		if len(fields) == 0 {
			return 0, fmt.Errorf("capture peer uid is empty")
		}
		uid, err := strconv.Atoi(fields[0])
		if err != nil || uid < 0 {
			return 0, fmt.Errorf("capture peer uid is not a number")
		}
		return uid, nil
	}
	return 0, fmt.Errorf("capture peer uid is missing")
}
