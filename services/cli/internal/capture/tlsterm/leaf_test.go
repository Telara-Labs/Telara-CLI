package tlsterm

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

func TestMintLeaf_TwentyFourHoursAndBackdated(t *testing.T) {
	issuingKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "issuing"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage:                    x509.KeyUsageCertSign,
		PermittedDNSDomains:         []string{"api.anthropic.com"},
		PermittedDNSDomainsCritical: true,
	}
	parentDER, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &issuingKey.PublicKey, issuingKey)
	if err != nil {
		t.Fatal(err)
	}
	issuing, err := x509.ParseCertificate(parentDER)
	if err != nil {
		t.Fatal(err)
	}
	cert, key, err := MintLeaf(issuing, issuingKey, "api.anthropic.com", now)
	if err != nil {
		t.Fatal(err)
	}
	if key == nil || len(cert.DNSNames) != 1 || cert.DNSNames[0] != "api.anthropic.com" {
		t.Fatalf("%+v", cert)
	}
	if cert.NotBefore != now.Add(-5*time.Minute) || cert.NotAfter.Sub(cert.NotBefore) != 24*time.Hour {
		t.Fatalf("notBefore %s life %s", cert.NotBefore, cert.NotAfter.Sub(cert.NotBefore))
	}
	if _, _, err := MintLeaf(issuing, issuingKey, "bank.example.com", now); err == nil || err.Error() != "tlsterm: sni bank.example.com is not permitted by the issuing CA" {
		t.Fatalf("%v", err)
	}
	short := *issuing
	short.NotAfter = now.Add(time.Hour)
	if _, _, err := MintLeaf(&short, issuingKey, "api.anthropic.com", now); err == nil || err.Error() != "tlsterm: issuing CA expires before the leaf" {
		t.Fatalf("%v", err)
	}
}

func TestSNI_NotOnTheInterceptList(t *testing.T) {
	hosts := map[string]struct{}{"api.anthropic.com": {}, "*.openai.com": {}}
	if err := RefuseSNI("api.anthropic.com", hosts); err != nil {
		t.Fatal(err)
	}
	if err := RefuseSNI("api.openai.com", hosts); err != nil {
		t.Fatal(err)
	}
	err := RefuseSNI("bank.example.com", hosts)
	if err == nil || err.Error() != "tlsterm: sni bank.example.com is not on the intercept list" {
		t.Fatalf("%v", err)
	}
}

func TestFallback_ThirdFailureInsideTenMinutes(t *testing.T) {
	var fb Fallback
	start := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	if fb.HandshakeFailed("sha256:abc", "api.anthropic.com", start) || fb.HandshakeFailed("sha256:abc", "api.anthropic.com", start.Add(time.Minute)) {
		t.Fatal("the first two failures entered fallback")
	}
	if !fb.HandshakeFailed("sha256:abc", "api.anthropic.com", start.Add(2*time.Minute)) {
		t.Fatal("the third failure did not enter fallback")
	}
	if !fb.IsFallback("sha256:abc", "api.anthropic.com", start.Add(3*time.Hour)) {
		t.Fatal("fallback ended early")
	}
	if fb.IsFallback("sha256:abc", "api.anthropic.com", start.Add(25*time.Hour)) {
		t.Fatal("fallback lasted past 24 hours")
	}
	if len(fb.Events) != 1 || fb.Events[0].Class != "pinned_or_untrusting" {
		t.Fatalf("%+v", fb.Events)
	}
	if fb.HandshakeFailed("sha256:other", "api.anthropic.com", start.Add(2*time.Minute)) {
		t.Fatal("a different process was included")
	}
}
