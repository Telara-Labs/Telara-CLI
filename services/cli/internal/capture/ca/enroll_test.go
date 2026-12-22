package ca

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func issuerFor(t *testing.T, now time.Time, override *ecdsa.PublicKey) IssueFunc {
	t.Helper()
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
	return func(_ context.Context, csrDER []byte) (Issued, error) {
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil {
			return Issued{}, err
		}
		public := csr.PublicKey
		if override != nil {
			public = override
		}
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "issuing"},
			NotBefore: now, NotAfter: now.Add(30 * 24 * time.Hour),
			IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign,
			PermittedDNSDomains: []string{"api.anthropic.com"}, PermittedDNSDomainsCritical: true,
		}, root, public, rootKey)
		if err != nil {
			return Issued{}, err
		}
		chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})...)
		return Issued{CertPEM: chain, RootSerial: "3a91", InterceptHosts: []string{"api.anthropic.com"}}, nil
	}
}

func TestEnrollStoresIssuedChain(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	dir := filepath.Join(t.TempDir(), "ca")
	material, err := Enroll(context.Background(), dir, issuerFor(t, now, nil), now)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"key.pem", "issuing.pem", "root.pem"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	stored, err := os.ReadFile(filepath.Join(dir, "issuing.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if string(stored) != string(material.IssuingCertPEM) || material.RootSerial != "3a91" {
		t.Fatalf("material %+v", material)
	}

	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	refused := filepath.Join(t.TempDir(), "ca")
	_, err = Enroll(context.Background(), refused, issuerFor(t, now, &other.PublicKey), now)
	if err == nil || !strings.Contains(err.Error(), "signed for another key") {
		t.Fatalf("%v", err)
	}
	if _, err := os.Stat(filepath.Join(refused, "issuing.pem")); !os.IsNotExist(err) {
		t.Fatal("a refused answer was stored")
	}
}

func TestRenewScheduledFromNotAfter(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	material, err := Enroll(context.Background(), filepath.Join(t.TempDir(), "ca"), issuerFor(t, now, nil), now)
	if err != nil {
		t.Fatal(err)
	}
	if at := RenewAt(material); !at.Equal(now.Add(20 * 24 * time.Hour)) {
		t.Fatalf("renew at %s, issued %s", at, now)
	}
}
