package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func key(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func certPEM(t *testing.T, tpl, parent *x509.Certificate, pub any, signer any) []byte {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func issuingTemplate(now time.Time, hosts []string, pathLen int, critical bool) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber:                big.NewInt(2),
		Subject:                     pkix.Name{CommonName: "issuing"},
		NotBefore:                   now,
		NotAfter:                    now.Add(30 * 24 * time.Hour),
		IsCA:                        true,
		BasicConstraintsValid:       true,
		MaxPathLen:                  pathLen,
		MaxPathLenZero:              pathLen == 0,
		KeyUsage:                    x509.KeyUsageCertSign,
		PermittedDNSDomains:         hosts,
		PermittedDNSDomainsCritical: critical,
	}
}

func TestCAVerify_AcceptsAConstrainedIssuingCA(t *testing.T) {
	rootKey := key(t)
	device := key(t)
	now := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	rootTpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 1,
		KeyUsage: x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTpl, rootTpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := certPEM(t, issuingTemplate(now, []string{"api.anthropic.com"}, 0, true), root, &device.PublicKey, rootKey)
	material := Material{IssuingCertPEM: pemBytes, NotAfter: now.Add(30 * 24 * time.Hour)}
	if err := Verify(material, root, []string{"api.anthropic.com"}, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	renew := RenewAt(material)
	if !renew.Equal(now.Add(15 * 24 * time.Hour)) {
		t.Fatalf("renew %s", renew)
	}
}

func TestCAVerify_RefusesUnconstrainedIssuingCA(t *testing.T) {
	rootKey := key(t)
	device := key(t)
	now := time.Now().UTC()
	rootTpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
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
	pemBytes := certPEM(t, issuingTemplate(now, nil, 0, false), root, &device.PublicKey, rootKey)
	err = Verify(Material{IssuingCertPEM: pemBytes}, root, []string{"api.anthropic.com"}, now.Add(time.Hour))
	if err == nil || err.Error() != "capture ca: issuing CA is not name constrained" {
		t.Fatalf("%v", err)
	}
}

func TestCAVerify_RefusesAForeignSignerAnOutsideHostAndExpiry(t *testing.T) {
	rootKey := key(t)
	other := key(t)
	device := key(t)
	now := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	rootTpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour),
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
	foreign := certPEM(t, issuingTemplate(now, []string{"api.anthropic.com"}, 0, true), rootTpl, &device.PublicKey, other)
	if err := Verify(Material{IssuingCertPEM: foreign}, root, []string{"api.anthropic.com"}, now.Add(time.Hour)); err == nil || err.Error() != "capture ca: issuing CA is not signed by the tenant root" {
		t.Fatalf("foreign %v", err)
	}
	outside := certPEM(t, issuingTemplate(now, []string{"bank.example.com"}, 0, true), root, &device.PublicKey, rootKey)
	err = Verify(Material{IssuingCertPEM: outside}, root, []string{"api.anthropic.com"}, now.Add(time.Hour))
	if err == nil || err.Error() != "capture ca: issuing CA permits bank.example.com which the profile does not intercept" {
		t.Fatalf("outside %v", err)
	}
	expired := issuingTemplate(now.Add(-48*time.Hour), []string{"api.anthropic.com"}, 0, true)
	expired.NotAfter = now
	pemBytes := certPEM(t, expired, root, &device.PublicKey, rootKey)
	err = Verify(Material{IssuingCertPEM: pemBytes}, root, []string{"api.anthropic.com"}, now)
	if err == nil || err.Error() != "capture ca: issuing CA has expired" {
		t.Fatalf("expired %v", err)
	}
	wide := certPEM(t, issuingTemplate(now, []string{"api.anthropic.com"}, 1, true), root, &device.PublicKey, rootKey)
	err = Verify(Material{IssuingCertPEM: wide}, root, []string{"api.anthropic.com"}, now.Add(time.Hour))
	if err == nil || err.Error() != "capture ca: issuing CA is not a leaf-only CA" {
		t.Fatalf("pathlen %v", err)
	}
}
