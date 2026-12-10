package ca

import (
	"crypto/x509"
	"fmt"
	"math/big"
	"strings"
)

// SelectRoot returns the certificate whose serial is serial. It does not
// return the first certificate. An empty serial, a missing serial, and two
// certificates with the same serial are errors.
func SelectRoot(certs []*x509.Certificate, serial string) (*x509.Certificate, error) {
	serial = strings.ToLower(strings.TrimSpace(serial))
	if serial == "" {
		return nil, fmt.Errorf("capture ca: root serial is empty")
	}
	want := strings.TrimLeft(serial, "0")
	if want == "" {
		want = "0"
	}
	var match *x509.Certificate
	for _, cert := range certs {
		if cert == nil || cert.SerialNumber == nil {
			continue
		}
		if serialText(cert.SerialNumber) != want {
			continue
		}
		if match != nil {
			return nil, fmt.Errorf("capture ca: root serial %s matches more than one certificate", serial)
		}
		match = cert
	}
	if match == nil {
		return nil, fmt.Errorf("capture ca: root serial %s is not in the trust store", serial)
	}
	return match, nil
}

func serialText(n *big.Int) string {
	text := strings.TrimLeft(strings.ToLower(n.Text(16)), "0")
	if text == "" {
		return "0"
	}
	return text
}
