package capture

import (
	"bytes"
	"context"
	"encoding/hex"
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
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return SandboxConfig{}, fmt.Errorf("sandbox config file has trailing or incomplete JSON")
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
// a tight loop.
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
		APIURL:         cfg.APIURL,
		Profile:        func() Profile { return profile },
		ServiceUID:     os.Getuid(),
		Identify:       platformIdentify,
		Resolve:        resolveHost,
		PrivateTunnels: true,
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

// dnsLookupIP is the workload resolver lookup. Tests replace it.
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

func platformIdentify(conn net.Conn) (int, recordedCaller, error) {
	switch runtime.GOOS {
	case "linux":
		return identifyViaOwnerHelper(conn)
	case "darwin":
		return identifyAccepted(conn)
	default:
		return 0, recordedCaller{}, fmt.Errorf("capture peer identification is not supported on %s", runtime.GOOS)
	}
}

func identifyLinux(conn net.Conn, procRoot string) (int, recordedCaller, error) {
	return identifyLinuxContext(context.Background(), conn, procRoot)
}

func identifyLinuxContext(ctx context.Context, conn net.Conn, procRoot string) (int, recordedCaller, error) {
	local, remote, err := connEndpoints(conn)
	if err != nil {
		return 0, recordedCaller{}, err
	}
	pid, uid, err := linuxPeerPIDUIDContext(ctx, procRoot, local, remote, os.Getpid())
	if err != nil {
		return 0, recordedCaller{}, err
	}
	resolvedUID, caller, err := identifyPeerChain(pid, uid, procFSView{root: procRoot}, func() (int, int, error) {
		return linuxPeerPIDUIDContext(ctx, procRoot, local, remote, os.Getpid())
	})
	if ctx.Err() != nil {
		return 0, recordedCaller{}, fmt.Errorf("capture peer lookup cancelled: %w", ctx.Err())
	}
	return resolvedUID, caller, err
}

func linuxIdentity(pid int, procRoot string) (recordedCaller, error) {
	chain, err := walkChain(pid, procFSView{root: procRoot})
	if err != nil {
		return recordedCaller{}, err
	}
	if chain.Process.Identity == "" {
		return recordedCaller{}, fmt.Errorf("capture peer identity is empty")
	}
	return callerFromChain(chain), nil
}

func connEndpoints(conn net.Conn) (*net.TCPAddr, *net.TCPAddr, error) {
	local, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok || local == nil || local.IP == nil || local.Port <= 0 || local.Port > 65535 {
		return nil, nil, fmt.Errorf("capture local endpoint is not a supported tcp address")
	}
	remote, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok || remote == nil || remote.IP == nil || remote.Port <= 0 || remote.Port > 65535 {
		return nil, nil, fmt.Errorf("capture remote endpoint is not a supported tcp address")
	}
	return local, remote, nil
}

func linuxPeerPIDUID(procRoot string, local, remote *net.TCPAddr, selfPID int) (int, int, error) {
	return linuxPeerPIDUIDContext(context.Background(), procRoot, local, remote, selfPID)
}

func linuxPeerPIDUIDContext(ctx context.Context, procRoot string, local, remote *net.TCPAddr, selfPID int) (int, int, error) {
	if err := ctx.Err(); err != nil {
		return 0, 0, fmt.Errorf("capture peer lookup cancelled: %w", err)
	}
	inodes := map[string]struct{}{}
	if local.Zone != "" || remote.Zone != "" {
		found, err := scopedSocketInodes(local, remote)
		if err != nil {
			return 0, 0, err
		}
		for _, inode := range found {
			inodes[inode] = struct{}{}
		}
	} else {
		names := []string{"tcp6"}
		if local.IP.To4() != nil && remote.IP.To4() != nil {
			names = []string{"tcp", "tcp6"}
		}
		for _, name := range names {
			body, err := os.ReadFile(filepath.Join(procRoot, "net", name))
			if err != nil {
				return 0, 0, fmt.Errorf("capture peer lookup: %w", err)
			}
			found, err := tcpInodesForEndpointsFamily(string(body), remote, local, name == "tcp6")
			if err != nil {
				return 0, 0, err
			}
			for _, inode := range found {
				inodes[inode] = struct{}{}
			}
		}
	}
	if len(inodes) != 1 {
		if len(inodes) == 0 {
			return 0, 0, fmt.Errorf("capture peer was not found")
		}
		return 0, 0, fmt.Errorf("capture peer socket lookup is ambiguous: %d inodes", len(inodes))
	}
	pids, err := pidsOwningInodesContext(ctx, procRoot, inodes)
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

func tcpInodesForEndpoints(text string, local, remote *net.TCPAddr) ([]string, error) {
	return tcpInodesForEndpointsFamily(text, local, remote, local.IP.To4() == nil)
}

func tcpInodesForEndpointsFamily(text string, local, remote *net.TCPAddr, ipv6 bool) ([]string, error) {
	if !strings.HasSuffix(text, "\n") {
		return nil, fmt.Errorf("capture peer socket table is incomplete")
	}
	lines := strings.Split(text, "\n")
	header := strings.Fields(lines[0])
	if len(header) < 4 || header[0] != "sl" || header[1] != "local_address" || header[2] != "rem_address" || header[3] != "st" {
		return nil, fmt.Errorf("capture peer socket table header is invalid")
	}
	localAddress, err := procEndpointFamily(local, ipv6)
	if err != nil {
		return nil, err
	}
	remoteAddress, err := procEndpointFamily(remote, ipv6)
	if err != nil {
		return nil, err
	}
	var inodes []string
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || i == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 10 {
			return nil, fmt.Errorf("capture peer socket table has a short line")
		}
		if len(fields[3]) != 2 {
			return nil, fmt.Errorf("capture peer socket table has an invalid state")
		}
		if _, err := strconv.ParseUint(fields[3], 16, 8); err != nil {
			return nil, fmt.Errorf("capture peer socket table has an invalid state")
		}
		if fields[3] != "01" {
			continue
		}
		for _, endpoint := range fields[1:3] {
			parts := strings.Split(endpoint, ":")
			if len(parts) != 2 || (len(parts[0]) != 8 && len(parts[0]) != 32) {
				return nil, fmt.Errorf("capture peer socket table has an invalid endpoint")
			}
			if _, err := hex.DecodeString(parts[0]); err != nil {
				return nil, fmt.Errorf("capture peer socket table has an invalid address: %w", err)
			}
			if _, err := hexPort(endpoint); err != nil {
				return nil, err
			}
		}
		if strings.ToUpper(fields[1]) != localAddress || strings.ToUpper(fields[2]) != remoteAddress {
			continue
		}
		if _, err := strconv.ParseUint(fields[9], 10, 64); err != nil || fields[9] == "0" {
			return nil, fmt.Errorf("capture peer socket has an invalid inode")
		}
		inodes = append(inodes, fields[9])
	}
	return inodes, nil
}

func procEndpoint(addr *net.TCPAddr) (string, error) {
	return procEndpointFamily(addr, addr != nil && addr.IP.To4() == nil)
}

func procEndpointFamily(addr *net.TCPAddr, ipv6 bool) (string, error) {
	if addr == nil || addr.Port <= 0 || addr.Port > 65535 || addr.Zone != "" {
		return "", fmt.Errorf("capture endpoint is invalid")
	}
	var ip net.IP
	if ipv6 {
		ip = addr.IP.To16()
	} else {
		ip = addr.IP.To4()
	}
	if ip == nil {
		return "", fmt.Errorf("capture endpoint IP is invalid")
	}
	var b strings.Builder
	for i := 0; i < len(ip); i += 4 {
		fmt.Fprintf(&b, "%02X%02X%02X%02X", ip[i+3], ip[i+2], ip[i+1], ip[i])
	}
	return fmt.Sprintf("%s:%04X", b.String(), addr.Port), nil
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
	return pidsOwningInodesContext(context.Background(), procRoot, inodes)
}

func pidsOwningInodesContext(ctx context.Context, procRoot string, inodes map[string]struct{}) ([]int, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("capture peer lookup cancelled: %w", err)
	}
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, fmt.Errorf("capture peer lookup: %w", err)
	}
	var pids []int
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("capture peer lookup cancelled: %w", err)
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 || !entry.IsDir() {
			continue
		}
		fds, err := os.ReadDir(filepath.Join(procRoot, entry.Name(), "fd"))
		if err != nil {
			return nil, fmt.Errorf("capture peer lookup incomplete for pid %d: %w", pid, err)
		}
		matched := false
		for _, fd := range fds {
			if err := ctx.Err(); err != nil {
				return nil, fmt.Errorf("capture peer lookup cancelled: %w", err)
			}
			target, err := os.Readlink(filepath.Join(procRoot, entry.Name(), "fd", fd.Name()))
			if err != nil {
				return nil, fmt.Errorf("capture peer lookup incomplete for pid %d fd %s: %w", pid, fd.Name(), err)
			}
			if !strings.HasPrefix(target, "socket:[") {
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
