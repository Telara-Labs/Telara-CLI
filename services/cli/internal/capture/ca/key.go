package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// KeyStore holds the device issuing key. The private key does not leave it.
type KeyStore interface {
	Signer() (crypto.Signer, error)
}

// FileKeyStore is the 0600 key file. The Mac keychain store is not this type.
type FileKeyStore struct {
	Path string
}

// Signer loads the P-256 key, or creates it mode 0600. A file that is not
// mode 0600 is refused. An existing key is not replaced.
func (s FileKeyStore) Signer() (crypto.Signer, error) {
	if s.Path == "" {
		return nil, fmt.Errorf("capture ca: key path is empty")
	}
	body, err := os.ReadFile(s.Path)
	if os.IsNotExist(err) {
		return s.create()
	}
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(s.Path)
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm() != 0o600 {
		return nil, fmt.Errorf("capture ca: key file is not mode 0600")
	}
	block, _ := pem.Decode(body)
	if block == nil {
		return nil, fmt.Errorf("capture ca: key file is not a private key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("capture ca: key file is not a private key")
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, fmt.Errorf("capture ca: key file is not a P-256 key")
	}
	return key, nil
}

func (s FileKeyStore) create() (crypto.Signer, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return nil, err
	}
	body := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(s.Path, body, 0o600); err != nil {
		return nil, err
	}
	if err := os.Chmod(s.Path, 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

// NewCSR returns a P-256 certificate request. The private key stays in the store.
func NewCSR(store KeyStore) ([]byte, error) {
	if store == nil {
		return nil, fmt.Errorf("capture ca: key store is missing")
	}
	signer, err := store.Signer()
	if err != nil {
		return nil, err
	}
	return x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: "Telara capture device"},
		SignatureAlgorithm: x509.ECDSAWithSHA256,
	}, signer)
}

// RenewalRetry is the delay before another renewal attempt. It starts at 30
// seconds and doubles until it reaches one hour.
func RenewalRetry(previous time.Duration) time.Duration {
	if previous < 30*time.Second {
		return 30 * time.Second
	}
	next := previous * 2
	if next > time.Hour {
		return time.Hour
	}
	return next
}

// ArmRenewal starts the one timer that asks for a replacement at RenewAt.
// A certificate that cannot be read does not start a timer.
func ArmRenewal(m Material, now time.Time, ask func()) *time.Timer {
	at := RenewAt(m)
	if at.IsZero() || ask == nil {
		return nil
	}
	delay := at.Sub(now)
	if delay < 0 {
		delay = 0
	}
	// poll-exception: none, deadline computed from the certificate, one timer
	return time.AfterFunc(delay, ask)
}

// Status is the capture status line for this material. An expired issuing CA
// says interception is off. Any other refusal is the Verify sentence.
func Status(m Material, root *x509.Certificate, hosts []string, now time.Time) string {
	err := Verify(m, root, hosts, now)
	if err == nil {
		return ""
	}
	if err.Error() == "capture ca: issuing CA has expired" {
		return "issuing CA expired, interception off"
	}
	return err.Error()
}
