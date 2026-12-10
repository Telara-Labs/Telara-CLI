package tlsterm

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strconv"
	"testing"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/capture/ca"
)

func TestLeafCache_ReusesFor12HoursAndEvictsAt512(t *testing.T) {
	var cache Cache
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	for i := 0; i < leafCacheCap; i++ {
		cache.Put("h"+strconv.Itoa(i), Leaf{Cert: &x509.Certificate{NotAfter: now.Add(24 * time.Hour)}}, now)
	}
	cache.Put("h512", Leaf{Cert: &x509.Certificate{NotAfter: now.Add(24 * time.Hour)}}, now)
	if cache.Evicted() != 1 {
		t.Fatalf("evicted %d", cache.Evicted())
	}
	if _, ok := cache.Get("h0", now); ok {
		t.Fatal("the oldest leaf was kept")
	}
	if _, ok := cache.Get("h1", now); !ok {
		t.Fatal("a recent leaf was dropped")
	}
	cache.Put("h513", Leaf{Cert: &x509.Certificate{NotAfter: now.Add(24 * time.Hour)}}, now)
	if cache.Evicted() != 2 {
		t.Fatalf("evicted %d", cache.Evicted())
	}
	if _, ok := cache.Get("h2", now); ok {
		t.Fatal("the least recently used leaf survived")
	}
	if _, ok := cache.Get("h1", now.Add(leafCacheTTL)); ok {
		t.Fatal("a 12 hour old leaf was reused")
	}
}

func TestDecide_RefusesSNIFallbackAndABadCAThenReusesALeaf(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	hosts := map[string]struct{}{"api.anthropic.com": {}}
	var cache Cache
	if _, _, err := Decide("bank.example.com", "sha256:abc", hosts, nil, ca.Material{}, nil, nil, &cache, now); err == nil || err.Error() != "tlsterm: sni bank.example.com is not on the intercept list" {
		t.Fatalf("sni %v", err)
	}
	var fb Fallback
	fb.HandshakeFailed("sha256:abc", "api.anthropic.com", now)
	fb.HandshakeFailed("sha256:abc", "api.anthropic.com", now.Add(time.Minute))
	fb.HandshakeFailed("sha256:abc", "api.anthropic.com", now.Add(2*time.Minute))
	if _, _, err := Decide("api.anthropic.com", "sha256:abc", hosts, &fb, ca.Material{}, nil, nil, &cache, now.Add(3*time.Minute)); err == nil || err.Error() != "tlsterm: interception off for api.anthropic.com" {
		t.Fatalf("fallback %v", err)
	}
	material, root, signer := issuingMaterial(t, now)
	if _, _, err := Decide("api.anthropic.com", "sha256:other", hosts, nil, ca.Material{}, root, signer, &cache, now); err == nil || err.Error() != "capture ca: issuing CA is not signed by the tenant root" {
		t.Fatalf("bad ca %v", err)
	}
	first, reused, err := Decide("api.anthropic.com", "sha256:other", hosts, nil, material, root, signer, &cache, now)
	if err != nil || reused || first.Cert == nil {
		t.Fatalf("reused %v err %v", reused, err)
	}
	second, reused, err := Decide("api.anthropic.com", "sha256:other", hosts, nil, material, root, signer, &cache, now.Add(time.Hour))
	if err != nil || !reused || second.Cert.SerialNumber.Cmp(first.Cert.SerialNumber) != 0 {
		t.Fatalf("reused %v err %v", reused, err)
	}
}

func issuingMaterial(t *testing.T, now time.Time) (ca.Material, *x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "issuing"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true,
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
	return ca.Material{IssuingCertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}, cert, key
}
