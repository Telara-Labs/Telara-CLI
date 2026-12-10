package ca

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"
	"time"
)

// Material is one device's issuing CA. The private key is not in this struct.
type Material struct {
	IssuingCertPEM []byte
	RootSerial     string
	NotAfter       time.Time
	Hosts          []string
}

// Verify refuses material that is not safe to intercept with. The checks run
// in the order named by the errors.
func Verify(m Material, root *x509.Certificate, profileIntercept []string, now time.Time) error {
	cert, err := parsePEM(m.IssuingCertPEM)
	if err != nil {
		return err
	}
	if root == nil || cert.CheckSignatureFrom(root) != nil {
		return fmt.Errorf("capture ca: issuing CA is not signed by the tenant root")
	}
	if !cert.PermittedDNSDomainsCritical || len(cert.PermittedDNSDomains) == 0 {
		return fmt.Errorf("capture ca: issuing CA is not name constrained")
	}
	for _, host := range cert.PermittedDNSDomains {
		if !profileAllows(host, profileIntercept) {
			return fmt.Errorf("capture ca: issuing CA permits %s which the profile does not intercept", host)
		}
	}
	if !now.Before(cert.NotAfter) {
		return fmt.Errorf("capture ca: issuing CA has expired")
	}
	if !cert.IsCA || cert.MaxPathLen != 0 || !cert.MaxPathLenZero {
		return fmt.Errorf("capture ca: issuing CA is not a leaf-only CA")
	}
	return nil
}

// RenewAt is the halfway point of the issuing certificate's life. The device
// asks for a replacement then. A certificate that cannot be read has no time.
func RenewAt(m Material) time.Time {
	cert, err := parsePEM(m.IssuingCertPEM)
	if err != nil {
		return time.Time{}
	}
	life := cert.NotAfter.Sub(cert.NotBefore)
	return cert.NotBefore.Add(life / 2)
}

func parsePEM(raw []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("capture ca: issuing CA is not signed by the tenant root")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("capture ca: issuing CA is not signed by the tenant root")
	}
	return cert, nil
}

// Permits reports whether the issuing certificate's name constraint allows host.
// A certificate that is not name constrained permits nothing.
func Permits(cert *x509.Certificate, host string) bool {
	if cert == nil || !cert.PermittedDNSDomainsCritical {
		return false
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	for _, domain := range cert.PermittedDNSDomains {
		domain = strings.ToLower(domain)
		if domain == host || strings.HasSuffix(host, "."+domain) {
			return true
		}
		if strings.HasPrefix(domain, "*.") {
			suffix := strings.TrimPrefix(domain, "*.")
			if host == suffix || strings.HasSuffix(host, "."+suffix) {
				return true
			}
		}
	}
	return false
}

// Covers reports whether the issuing certificate is still valid at until.
// A certificate that cannot be read does not decide this question.
func (m Material) Covers(until time.Time) bool {
	cert, err := parsePEM(m.IssuingCertPEM)
	if err != nil {
		return true
	}
	return !until.After(cert.NotAfter)
}

// Expired reports whether the issuing certificate's not_after has passed.
// A certificate that cannot be read is not treated as expired.
func (m Material) Expired(now time.Time) bool {
	cert, err := parsePEM(m.IssuingCertPEM)
	if err != nil || cert.NotAfter.IsZero() {
		return false
	}
	return !now.Before(cert.NotAfter)
}

// Permits reports whether this issuing material allows host. A certificate
// that cannot be read is an error, not a permission.
func (m Material) Permits(host string) (bool, error) {
	cert, err := parsePEM(m.IssuingCertPEM)
	if err != nil {
		return false, err
	}
	return Permits(cert, host), nil
}

func profileAllows(host string, profile []string) bool {
	host = strings.ToLower(host)
	for _, pattern := range profile {
		pattern = strings.ToLower(strings.TrimSpace(pattern))
		if pattern == host {
			return true
		}
		if strings.HasPrefix(pattern, "*.") {
			suffix := strings.TrimPrefix(pattern, "*.")
			if host == suffix || strings.HasSuffix(host, "."+suffix) {
				return true
			}
		}
	}
	return false
}
