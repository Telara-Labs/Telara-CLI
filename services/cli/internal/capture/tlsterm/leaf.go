package tlsterm

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"strings"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/capture/ca"
)

const (
	leafLife     = 24 * time.Hour
	leafBackdate = 5 * time.Minute
)

// LeafNotAfter is the end of a leaf minted at now. The leaf is backdated
// five minutes and then lives 24 hours.
func LeafNotAfter(now time.Time) time.Time {
	return now.Add(-leafBackdate).Add(leafLife)
}

// RefuseSNI reports the plan's sentence when the server name is not on the
// intercept list. The list holds exact hosts and *.suffix patterns.
func RefuseSNI(sni string, hosts map[string]struct{}) error {
	if !intercepts(sni, hosts) {
		return fmt.Errorf("tlsterm: sni %s is not on the intercept list", sni)
	}
	return nil
}

// MintLeaf signs a 24 hour certificate for sni, backdated five minutes. The
// issuing CA must already permit that name. A name it does not permit is not
// signed.
func MintLeaf(issuing *x509.Certificate, signer crypto.Signer, sni string, now time.Time) (*x509.Certificate, crypto.Signer, error) {
	if issuing == nil || signer == nil {
		return nil, nil, fmt.Errorf("tlsterm: issuing CA is missing")
	}
	if !issuingPermits(issuing, sni) {
		return nil, nil, fmt.Errorf("tlsterm: sni %s is not permitted by the issuing CA", sni)
	}
	start := now.Add(-leafBackdate)
	end := start.Add(leafLife)
	if end.After(issuing.NotAfter) {
		return nil, nil, fmt.Errorf("tlsterm: issuing CA expires before the leaf")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := leafSerial()
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: sni},
		DNSNames:     []string{sni},
		NotBefore:    start,
		NotAfter:     end,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, issuing, &key.PublicKey, signer)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	return cert, key, nil
}

func intercepts(sni string, hosts map[string]struct{}) bool {
	sni = strings.ToLower(strings.TrimSpace(sni))
	if sni == "" || hosts == nil {
		return false
	}
	if _, ok := hosts[sni]; ok {
		return true
	}
	for pattern := range hosts {
		if strings.HasPrefix(pattern, "*.") {
			suffix := strings.TrimPrefix(pattern, "*.")
			if sni == suffix || strings.HasSuffix(sni, "."+suffix) {
				return true
			}
		}
	}
	return false
}

func issuingPermits(cert *x509.Certificate, sni string) bool {
	return ca.Permits(cert, sni)
}

func leafSerial() (*big.Int, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return nil, err
	}
	buf[0] &= 0x7f
	return new(big.Int).SetBytes(buf[:]), nil
}
