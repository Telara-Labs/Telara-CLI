package tlsterm

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/capture/ca"
)

// Terminator finishes a TLS handshake for an intercepted host. It stores no
// request or response body. A system extension is not used.
type Terminator struct {
	Hosts    func() map[string]struct{}
	CA       func() (ca.Material, *x509.Certificate, crypto.Signer, error)
	Process  func() string
	Clock    func() time.Time
	Fallback *Fallback
	Cache    *Cache
}

// Handshake reads the client hello on raw and completes TLS when the server
// name is on the intercept list and the issuing CA verifies. The returned
// connection is the plaintext side. A refused name is not signed. A handshake
// that fails after a leaf was chosen counts toward pinned fallback.
func (t *Terminator) Handshake(ctx context.Context, raw net.Conn) (*tls.Conn, string, error) {
	if t == nil || t.Hosts == nil || t.CA == nil {
		return nil, "", fmt.Errorf("tlsterm: terminator is not configured")
	}
	process := ""
	if t.Process != nil {
		process = t.Process()
	}
	if process == "" {
		return nil, "", fmt.Errorf("tlsterm: handshake has no process identity")
	}
	material, root, signer, err := t.CA()
	if err != nil {
		return nil, "", err
	}
	issuing, err := issuingFromMaterial(material)
	if err != nil {
		return nil, "", err
	}
	var sni string
	var decided bool
	var decideErr error
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			sni = hello.ServerName
			leaf, _, err := Decide(sni, process, t.Hosts(), t.Fallback, material, root, signer, t.cache(), t.now())
			if err != nil {
				decideErr = err
				return nil, err
			}
			decided = true
			return &tls.Config{
				MinVersion: tls.VersionTLS12,
				NextProtos: []string{"h2", "http/1.1"},
				Certificates: []tls.Certificate{{
					Certificate: [][]byte{leaf.Cert.Raw, issuing.Raw},
					PrivateKey:  leaf.Key,
				}},
			}, nil
		},
	}
	conn := tls.Server(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		if decideErr != nil {
			return nil, sni, decideErr
		}
		if decided && t.Fallback != nil {
			t.Fallback.HandshakeFailed(process, sni, t.now())
		}
		return nil, sni, err
	}
	return conn, sni, nil
}

func (t *Terminator) cache() *Cache {
	if t.Cache == nil {
		t.Cache = &Cache{}
	}
	return t.Cache
}

func (t *Terminator) now() time.Time {
	if t.Clock == nil {
		return time.Now().UTC()
	}
	return t.Clock()
}
