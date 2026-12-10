package tlsterm

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/capture/ca"
)

func TestHandshake_TerminatesAListedNameAndStoresNoBody(t *testing.T) {
	now := time.Now().UTC()
	term, pool := testTerminator(t, now)
	plain, sni := dialTerminated(t, term, pool, "api.anthropic.com", "secret-prompt")
	if sni != "api.anthropic.com" {
		t.Fatalf("sni %s", sni)
	}
	buf := make([]byte, 64)
	n, err := plain.Read(buf)
	if err != nil && err != io.EOF {
		t.Fatal(err)
	}
	if string(buf[:n]) != "secret-prompt" {
		t.Fatalf("plaintext %q", buf[:n])
	}
	if plain.ConnectionState().NegotiatedProtocol != "h2" && plain.ConnectionState().NegotiatedProtocol != "http/1.1" {
		t.Fatalf("alpn %q", plain.ConnectionState().NegotiatedProtocol)
	}
	raw, _ := json.Marshal(term.Fallback.Events)
	if strings.Contains(string(raw), "secret-prompt") || len(term.Fallback.Events) != 0 {
		t.Fatalf("body stored %s", raw)
	}
	if _, ok := term.Cache.Get("api.anthropic.com", now); !ok {
		t.Fatal("the leaf was not cached")
	}
}

func TestHandshake_UnlistedNameIsNotSigned(t *testing.T) {
	now := time.Now().UTC()
	term, pool := testTerminator(t, now)
	err := dialRefused(t, term, pool, "bank.example.com")
	if err == nil || err.Error() != "tlsterm: sni bank.example.com is not on the intercept list" {
		t.Fatalf("%v", err)
	}
	if _, ok := term.Cache.Get("bank.example.com", now); ok {
		t.Fatal("an unlisted name was signed")
	}
}

func TestHandshake_ThirdFailureStopsInterception(t *testing.T) {
	now := time.Now().UTC()
	term, _ := testTerminator(t, now)
	empty := x509.NewCertPool()
	for i := 0; i < 3; i++ {
		err := dialRefused(t, term, empty, "api.anthropic.com")
		if err == nil || strings.Contains(err.Error(), "interception off") {
			t.Fatalf("failure %d: %v", i, err)
		}
	}
	if len(term.Fallback.Events) != 1 || term.Fallback.Events[0].Class != "pinned_or_untrusting" {
		t.Fatalf("%+v", term.Fallback.Events)
	}
	err := dialRefused(t, term, empty, "api.anthropic.com")
	if err == nil || err.Error() != "tlsterm: interception off for api.anthropic.com" {
		t.Fatalf("%v", err)
	}
	if len(term.Fallback.Events) != 1 {
		t.Fatalf("another event was recorded: %+v", term.Fallback.Events)
	}
}

func TestHandshake_NoProcessIsRefused(t *testing.T) {
	now := time.Now().UTC()
	term, _ := testTerminator(t, now)
	term.Process = func() string { return "" }
	_, _, err := term.Handshake(context.Background(), nil)
	if err == nil || err.Error() != "tlsterm: handshake has no process identity" {
		t.Fatalf("%v", err)
	}
}

func testTerminator(t *testing.T, now time.Time) (*Terminator, *x509.CertPool) {
	t.Helper()
	material, root, key := issuingMaterial(t, now)
	pool := x509.NewCertPool()
	pool.AddCert(root)
	term := &Terminator{
		Hosts:    func() map[string]struct{} { return map[string]struct{}{"api.anthropic.com": {}} },
		CA:       func() (ca.Material, *x509.Certificate, crypto.Signer, error) { return material, root, key, nil },
		Process:  func() string { return "sha256:curl" },
		Clock:    func() time.Time { return now },
		Fallback: &Fallback{},
		Cache:    &Cache{},
	}
	return term, pool
}

func dialTerminated(t *testing.T, term *Terminator, pool *x509.CertPool, serverName, payload string) (*tls.Conn, string) {
	t.Helper()
	client, server := net.Pipe()
	errc := make(chan error, 1)
	go func() {
		cfg := &tls.Config{ServerName: serverName, RootCAs: pool, NextProtos: []string{"h2", "http/1.1"}}
		conn := tls.Client(client, cfg)
		if err := conn.Handshake(); err != nil {
			errc <- err
			return
		}
		_, err := io.WriteString(conn, payload)
		errc <- err
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	plain, sni, err := term.Handshake(ctx, server)
	if err != nil {
		client.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		client.Close()
		server.Close()
		plain.Close()
	})
	return plain, sni
}

func dialRefused(t *testing.T, term *Terminator, pool *x509.CertPool, serverName string) error {
	t.Helper()
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		cfg := &tls.Config{ServerName: serverName, RootCAs: pool, NextProtos: []string{"h2", "http/1.1"}}
		conn := tls.Client(client, cfg)
		_ = conn.Handshake()
		_ = conn.Close()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _, err := term.Handshake(ctx, server)
	client.Close()
	server.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("client handshake did not finish")
	}
	return err
}
