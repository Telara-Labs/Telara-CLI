package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestNewCSR_WritesA0600KeyAndReusesIt(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows keeps the key in the TPM or a DPAPI protected file")
	}
	path := filepath.Join(t.TempDir(), "capture", "issuing.key")
	store := FileKeyStore{Path: path}
	first, err := NewCSR(store)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}
	dir, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if dir.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %o", dir.Mode().Perm())
	}
	parsed, err := x509.ParseCertificateRequest(first)
	if err != nil {
		t.Fatal(err)
	}
	if err := parsed.CheckSignature(); err != nil {
		t.Fatal(err)
	}
	if parsed.Subject.CommonName != "Telara capture device" {
		t.Fatalf("subject %s", parsed.Subject)
	}
	second, err := NewCSR(store)
	if err != nil {
		t.Fatal(err)
	}
	again, err := x509.ParseCertificateRequest(second)
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.PublicKey.(*ecdsa.PublicKey).Equal(again.PublicKey) {
		t.Fatal("a second request used a different key")
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Signer(); err == nil || err.Error() != "capture ca: key file is not mode 0600" {
		t.Fatalf("%v", err)
	}
}

func TestRenewalRetry_DoublesUntilOneHour(t *testing.T) {
	if RenewalRetry(0) != 30*time.Second || RenewalRetry(30*time.Second) != time.Minute || RenewalRetry(40*time.Minute) != time.Hour || RenewalRetry(time.Hour) != time.Hour {
		t.Fatal("retry did not double from 30 seconds to one hour")
	}
}

func TestArmRenewal_FiresWhenDueAndExpiredStatusStopsInterception(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "issuing"},
		NotBefore: now, NotAfter: now.Add(200 * time.Millisecond),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage:                    x509.KeyUsageCertSign,
		PermittedDNSDomains:         []string{"api.anthropic.com"},
		PermittedDNSDomainsCritical: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	material := Material{IssuingCertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
	fired := make(chan struct{}, 1)
	timer := ArmRenewal(material, now, func() { fired <- struct{}{} })
	if timer == nil {
		t.Fatal("no timer")
	}
	defer timer.Stop()
	select {
	case <-fired:
	case <-time.After(2 * time.Second):
		t.Fatal("the renewal timer did not fire")
	}
	if got := Status(material, cert, []string{"api.anthropic.com"}, now.Add(time.Second)); got != "issuing CA expired, interception off" {
		t.Fatalf("%q", got)
	}
}
