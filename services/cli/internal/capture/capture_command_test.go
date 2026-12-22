package capture

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/capture/ca"
)

const interceptProfile = `{"fail_mode":{"llm":"fail_closed","mcp":"fail_closed","other":"fail_closed"},"max_offline_seconds":600,"intercept":["api.anthropic.com"]}`

func testTenantRoot(t *testing.T) (*x509.CertPool, func(context.Context) error) {
	t.Helper()
	now := time.Now().UTC()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTpl := &x509.Certificate{
		SerialNumber: big.NewInt(0x3a91), Subject: pkix.Name{CommonName: "tenant root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTpl, rootTpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	issue := func(_ context.Context, csrDER []byte) (ca.Issued, error) {
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil {
			return ca.Issued{}, err
		}
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "issuing"},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour),
			IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign,
			PermittedDNSDomains: []string{"api.anthropic.com"}, PermittedDNSDomainsCritical: true,
		}, root, csr.PublicKey, rootKey)
		if err != nil {
			return ca.Issued{}, err
		}
		chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})...)
		return ca.Issued{CertPEM: chain, RootSerial: "3a91", InterceptHosts: []string{"api.anthropic.com"}}, nil
	}
	return pool, func(ctx context.Context) error {
		dir, err := deviceCADir()
		if err != nil {
			return err
		}
		_, err = ca.Enroll(ctx, dir, issue, time.Now().UTC())
		return err
	}
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatal(what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestShippedCommandIntercepts(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	port, err := EnsurePort()
	if err != nil {
		t.Fatal(err)
	}
	stubPeerIdentify(t)

	shipped := LaptopConfig{APIURL: "http://127.0.0.1:9", MCPKey: "k", InstallationKey: "install-1"}
	if err := shipped.fillDefaults(); err != nil {
		t.Fatal(err)
	}
	if shipped.Intercept == nil || shipped.TrustRoots == nil || shipped.Enroll == nil {
		t.Fatalf("the shipped config cannot intercept: %+v", shipped)
	}

	var mu sync.Mutex
	var sawPath string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		sawPath = r.URL.Path
		mu.Unlock()
		_, _ = io.WriteString(w, `{"id":"msg_test"}`)
	}))
	defer upstream.Close()

	pool, enroll := testTenantRoot(t)
	updates := make(chan ProfileUpdate, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- RunWithProfilesConfig(ctx, updates, LaptopConfig{
			APIURL: upstream.URL, MCPKey: "k", InstallationKey: "install-1", Enroll: enroll,
			Resolve: func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("93.184.216.34")}, nil },
		})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("run: %v", err)
		}
	}()
	updates <- ProfileUpdate{Version: "v1", Raw: json.RawMessage(interceptProfile)}
	waitFor(t, "the device never enrolled", func() bool {
		_, err := os.Stat(filepath.Join(home, ".telara", "capture", "ca", "issuing.pem"))
		return err == nil
	})

	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	established, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil || established.StatusCode != http.StatusOK {
		t.Fatalf("connect: %v %+v", err, established)
	}
	secure := tls.Client(conn, &tls.Config{ServerName: "api.anthropic.com", RootCAs: pool, NextProtos: []string{"http/1.1"}})
	if err := secure.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost, "https://api.anthropic.com/v1/messages", bytes.NewBufferString(`{"model":"claude-test","messages":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := req.Write(secure); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(secure), req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	mu.Lock()
	defer mu.Unlock()
	if resp.StatusCode != http.StatusOK || string(body) != `{"id":"msg_test"}` || sawPath != "/mediated/v1/messages" {
		t.Fatalf("status %d body %q upstream path %q", resp.StatusCode, body, sawPath)
	}
}

type syncedLog struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (l *syncedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *syncedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func TestUnenrolledTunnelsAndSaysSo(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	log := &syncedLog{}
	proxy := &Proxy{Profile: DefaultProfile, Intercept: deviceTerminator(), Log: log}
	updates := make(chan ProfileUpdate, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		applyProfileUpdates(ctx, proxy, updates, nil)
	}()
	defer func() {
		cancel()
		<-done
	}()
	updates <- ProfileUpdate{Version: "v1", Raw: json.RawMessage(interceptProfile)}
	waitFor(t, "the log never said the device is not enrolled", func() bool {
		return strings.Contains(log.String(), "capture interception is off: this device is not enrolled")
	})
	if proxy.intercepts("api.anthropic.com") {
		t.Fatal("an unenrolled device intercepted")
	}
}
