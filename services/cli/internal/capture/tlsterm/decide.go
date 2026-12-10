package tlsterm

import (
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/capture/ca"
)

// Decide mints or reuses a leaf for sni. A name off the intercept list, a
// pair in fallback, or an issuing CA that Verify refuses is not signed.
// reused is true when the leaf came from the cache.
func Decide(sni, process string, hosts map[string]struct{}, fb *Fallback, material ca.Material, root *x509.Certificate, signer crypto.Signer, cache *Cache, now time.Time) (Leaf, bool, error) {
	if err := RefuseSNI(sni, hosts); err != nil {
		return Leaf{}, false, err
	}
	if fb != nil && fb.IsFallback(process, sni, now) {
		return Leaf{}, false, fmt.Errorf("tlsterm: interception off for %s", sni)
	}
	patterns := make([]string, 0, len(hosts))
	for pattern := range hosts {
		patterns = append(patterns, pattern)
	}
	if err := ca.Verify(material, root, patterns, now); err != nil {
		return Leaf{}, false, err
	}
	if leaf, ok := cache.Get(sni, now); ok {
		return leaf, true, nil
	}
	issuing, err := issuingFromMaterial(material)
	if err != nil {
		return Leaf{}, false, err
	}
	cert, key, err := MintLeaf(issuing, signer, sni, now)
	if err != nil {
		return Leaf{}, false, err
	}
	leaf := Leaf{Cert: cert, Key: key}
	cache.Put(sni, leaf, now)
	return leaf, false, nil
}

func issuingFromMaterial(material ca.Material) (*x509.Certificate, error) {
	block, _ := pem.Decode(material.IssuingCertPEM)
	if block == nil {
		return nil, fmt.Errorf("capture ca: issuing CA is not signed by the tenant root")
	}
	return x509.ParseCertificate(block.Bytes)
}
