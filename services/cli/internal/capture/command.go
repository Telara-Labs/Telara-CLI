package capture

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/auth"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/capture/ca"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/capture/tlsterm"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/config"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/discovery"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/dpop"
)

// ProfileUpdate is one capture profile from a receiver wait.
type ProfileUpdate struct {
	Version string
	Raw     json.RawMessage
}

// LaptopConfig is the wiring cmd/capture.go hands to the real command. Every
// field the proxy needs at runtime arrives here. An empty APIURL is refused
// before anything listens. A nil resolver, store or bypass path is filled
// with the device defaults. A nil Intercept leaves CONNECT tunnels
// untouched, and a profile listing intercept hosts then logs that no TLS
// terminator is configured instead of silently tunnelling members.
type LaptopConfig struct {
	APIURL string
	MCPKey string
	// DeviceKey signs caller attestations. Nil leaves calls unattested.
	DeviceKey       *dpop.Key
	Resolve         func(string) ([]net.IP, error)
	Observations    *ObservedStore
	BypassPath      string
	InstallationKey string
	ReportUpload    func([]discovery.DiscoveryReport) error
	Intercept       *tlsterm.Terminator
	TrustRoots      func() ([]*x509.Certificate, error)
}

// defaultLaptopConfig builds the wiring from the saved CLI configuration and
// credential store. A missing MCP key is empty, not an error, so the proxy
// still listens and the gateway answers the missing credential. Any other
// read failure is returned before the listener opens.
func defaultLaptopConfig() (LaptopConfig, error) {
	prefs, err := config.Load()
	if err != nil {
		return LaptopConfig{}, err
	}
	cfg := LaptopConfig{APIURL: prefs.APIURL, Resolve: defaultResolve, Intercept: deviceTerminator(), TrustRoots: deviceTrustRoots}
	key, err := auth.LoadMCPKey(cfg.APIURL)
	switch {
	case err == nil:
		cfg.MCPKey = key
	case errors.Is(err, auth.ErrNoMCPKey):
	default:
		return LaptopConfig{}, err
	}
	if err := cfg.fillDefaults(); err != nil {
		return LaptopConfig{}, err
	}
	return cfg, nil
}

func (c *LaptopConfig) fillDefaults() error {
	if c.DeviceKey == nil {
		if key, err := loadReceiverDeviceKey(); err == nil {
			c.DeviceKey = key
		}
	}
	if c.Resolve == nil {
		c.Resolve = defaultResolve
	}
	if c.Observations == nil {
		path, err := ObservationsPath()
		if err != nil {
			return err
		}
		store, err := OpenObservedStore(path)
		if err != nil {
			return err
		}
		c.Observations = store
	}
	if c.BypassPath == "" {
		path, err := BypassPath()
		if err != nil {
			return err
		}
		c.BypassPath = path
	}
	return nil
}

// loadReceiverDeviceKey loads the enrolled device key that signs receiver
// waits and caller attestations.
func loadReceiverDeviceKey() (*dpop.Key, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	return dpop.Load(filepath.Join(home, ".telara", "receiver", "keys", "receiver-dpop-key.pem"))
}

// deviceCADir is ~/.telara/capture/ca, where issuing.pem, root.pem and the
// 0600 key.pem live when enrollment has written them.
func deviceCADir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".telara", "capture", "ca"), nil
}

// deviceTerminator builds the TLS terminator from the enrolled device CA
// material on disk. The CA function is called per intercepted CONNECT, so
// material enrolled or rotated after startup is picked up. When nothing is
// enrolled it returns an error and the proxy keeps the host as a tunnel.
func deviceTerminator() *tlsterm.Terminator {
	return &tlsterm.Terminator{
		CA: func() (ca.Material, *x509.Certificate, crypto.Signer, error) {
			return loadDeviceCA()
		},
		Fallback: &tlsterm.Fallback{},
		Cache:    &tlsterm.Cache{},
	}
}

func loadDeviceCA() (ca.Material, *x509.Certificate, crypto.Signer, error) {
	dir, err := deviceCADir()
	if err != nil {
		return ca.Material{}, nil, nil, err
	}
	issuingPEM, err := os.ReadFile(filepath.Join(dir, "issuing.pem"))
	if err != nil {
		return ca.Material{}, nil, nil, fmt.Errorf("capture ca: issuing CA is not enrolled: %w", err)
	}
	rootPEM, err := os.ReadFile(filepath.Join(dir, "root.pem"))
	if err != nil {
		return ca.Material{}, nil, nil, fmt.Errorf("capture ca: tenant root is not enrolled: %w", err)
	}
	root, err := parseCertPEM(rootPEM)
	if err != nil {
		return ca.Material{}, nil, nil, err
	}
	signer, err := ca.FileKeyStore{Path: filepath.Join(dir, "key.pem")}.Signer()
	if err != nil {
		return ca.Material{}, nil, nil, err
	}
	material := ca.Material{IssuingCertPEM: issuingPEM, RootSerial: serialHex(root.SerialNumber)}
	return material, root, signer, nil
}

func deviceTrustRoots() ([]*x509.Certificate, error) {
	dir, err := deviceCADir()
	if err != nil {
		return nil, err
	}
	rootPEM, err := os.ReadFile(filepath.Join(dir, "root.pem"))
	if err != nil {
		return nil, fmt.Errorf("capture ca: tenant root is not enrolled: %w", err)
	}
	root, err := parseCertPEM(rootPEM)
	if err != nil {
		return nil, err
	}
	return []*x509.Certificate{root}, nil
}

func parseCertPEM(raw []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("capture ca: enrolled root is not a certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

func serialHex(n *big.Int) string {
	if n == nil {
		return ""
	}
	return strings.TrimLeft(strings.ToLower(n.Text(16)), "0")
}

// EnsurePort returns the recorded loopback port. The first call binds
// 127.0.0.1:0, records that port, and closes the listener. A later call
// reuses the recorded port and does not move it.
func EnsurePort() (int, error) {
	path, err := StatePath()
	if err != nil {
		return 0, err
	}
	st, err := readStateFile(path)
	if err == nil {
		if st.Port <= 0 || st.Port > 65535 {
			return 0, fmt.Errorf("capture state port %d is not a port", st.Port)
		}
		return st.Port, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	ln, err := listenCapture(0)
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	if err := writeStateFile(path, State{Port: port}); err != nil {
		return 0, err
	}
	return port, nil
}

// Run listens on the recorded port until ctx is cancelled, with the device
// defaults for API URL, credential, resolver, observation store and TLS
// terminator. The peer uid comes from the platform identifier. A failed
// lookup is the existing fail-closed decision.
func Run(ctx context.Context) error {
	return RunWithProfiles(ctx, nil)
}

// RunWithProfiles listens and applies each receiver profile using the
// device defaults.
func RunWithProfiles(ctx context.Context, updates <-chan ProfileUpdate) error {
	cfg, err := defaultLaptopConfig()
	if err != nil {
		return err
	}
	return RunWithProfilesConfig(ctx, updates, cfg)
}

// peerIdentify is the platform peer identifier both real commands wire into
// the proxy. Tests replace it because an in-process listener cannot be its
// own peer.
var peerIdentify = platformIdentify

// captureLastSeenHeartbeat is how often a running proxy refreshes last_seen.
// It is a variable so tests can shorten it without a new setting.
var captureLastSeenHeartbeat = 30 * time.Second

// RunWithProfilesConfig listens with the given wiring and applies each
// receiver profile. The same version is not applied twice. A refused
// profile leaves the one already in use, and the refusal is written to the
// proxy log. last_seen is written only after the listener binds, refreshed
// while it runs, and written with the stop time on the way out, so a
// capture_silent alert measures absence from the actual stop.
func RunWithProfilesConfig(ctx context.Context, updates <-chan ProfileUpdate, cfg LaptopConfig) error {
	if strings.TrimSpace(cfg.APIURL) == "" {
		return fmt.Errorf("capture API URL is not configured")
	}
	if err := cfg.fillDefaults(); err != nil {
		return err
	}
	path, err := StatePath()
	if err != nil {
		return err
	}
	st, err := readStateFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("capture is not installed; run telara capture install")
	}
	if err != nil {
		return err
	}
	if st.Port <= 0 || st.Port > 65535 {
		return fmt.Errorf("capture state port %d is not a port", st.Port)
	}
	ln, err := listenCapture(st.Port)
	if err != nil {
		return err
	}
	defer ln.Close()
	started := time.Now().UTC()
	st.LastSeen = started
	st.PID = os.Getpid()
	if st.StartedAt.IsZero() {
		st.StartedAt = started
	}
	if err := writeStateFile(path, st); err != nil {
		return err
	}
	done := make(chan struct{})
	defer close(done)
	go heartbeatLastSeen(ctx, path, done)
	statusPath, err := StatusPath()
	if err != nil {
		return err
	}
	proxy := &Proxy{
		APIURL:          strings.TrimRight(cfg.APIURL, "/"),
		MCPKey:          cfg.MCPKey,
		DeviceKey:       cfg.DeviceKey,
		Profile:         DefaultProfile,
		ServiceUID:      os.Getuid(),
		Identify:        peerIdentify,
		Resolve:         cfg.Resolve,
		Observations:    cfg.Observations,
		BypassPath:      cfg.BypassPath,
		InstallationKey: cfg.InstallationKey,
		ReportUpload:    cfg.ReportUpload,
		Intercept:       cfg.Intercept,
		TrustRoots:      cfg.TrustRoots,
		Log:             os.Stderr,
		StatusPath:      statusPath,
	}
	if proxy.DeviceKey == nil {
		fmt.Fprintln(proxy.Log, "capture: no device key available, calls are unattested")
	}
	if updates != nil {
		go applyProfileUpdates(ctx, proxy, updates)
	}
	serveErr := proxy.Serve(ctx, ln)
	if err := recordLastSeenAt(path, time.Now().UTC()); err != nil && serveErr == nil {
		return err
	}
	return serveErr
}

// heartbeatLastSeen refreshes last_seen while this process holds the
// listener. poll-exception: (b) detecting absence, such as a missing
// heartbeat. The refreshed value is the heartbeat absence detection reads.
func heartbeatLastSeen(ctx context.Context, path string, done <-chan struct{}) {
	interval := captureLastSeenHeartbeat
	if interval <= 0 {
		interval = 30 * time.Second
	}
	timer := time.NewTimer(interval)
	defer timer.Stop()
	for {
		select {
		case <-done:
			return
		case <-ctx.Done():
			return
		case <-timer.C:
			_ = recordLastSeenAt(path, time.Now().UTC())
			timer.Reset(interval)
		}
	}
}

func recordLastSeenAt(path string, at time.Time) error {
	st, err := readStateFile(path)
	if err != nil {
		return err
	}
	st.LastSeen = at.UTC()
	if st.PID == 0 {
		st.PID = os.Getpid()
	}
	return writeStateFile(path, st)
}

type profileCursor struct {
	last string
	have bool
}

func (c *profileCursor) accept(proxy *Proxy, update ProfileUpdate) bool {
	if c.have && update.Version != "" && update.Version == c.last {
		return false
	}
	if err := proxy.ApplyProfileWait(update.Raw); err != nil {
		writeProfileRefusal(proxy.Log, err)
		return false
	}
	if err := proxy.writePinnedVersion(proxy.profile().PinnedVersion); err != nil {
		writeProfileRefusal(proxy.Log, err)
	}
	if hosts := proxy.profile().Intercept; len(hosts) > 0 {
		if proxy.Intercept == nil {
			writeProfileRefusal(proxy.Log, fmt.Errorf("capture profile lists intercept hosts but no TLS terminator is configured"))
		} else if proxy.Intercept.CA != nil {
			if _, _, _, err := proxy.Intercept.CA(); err != nil {
				writeProfileRefusal(proxy.Log, fmt.Errorf("capture intercept is not enrolled, hosts stay tunnels: %w", err))
			}
		}
	}
	if update.Version != "" {
		c.last = update.Version
		c.have = true
	}
	return true
}

func applyProfileUpdates(ctx context.Context, proxy *Proxy, updates <-chan ProfileUpdate) {
	var cursor profileCursor
	for {
		select {
		case <-ctx.Done():
			return
		case update, ok := <-updates:
			if !ok {
				return
			}
			cursor.accept(proxy, update)
		}
	}
}

func writeProfileRefusal(w io.Writer, err error) {
	if w == nil || err == nil {
		return
	}
	fmt.Fprintf(w, "%s\n", err.Error())
}
