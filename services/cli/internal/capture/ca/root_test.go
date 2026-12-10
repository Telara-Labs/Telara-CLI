package ca

import (
	"crypto/x509"
	"math/big"
	"testing"
)

func TestSelectRoot_PicksTheSerialAndNeverTheFirst(t *testing.T) {
	first := &x509.Certificate{SerialNumber: big.NewInt(0x111111)}
	second := &x509.Certificate{SerialNumber: big.NewInt(0x3a91c2)}
	got, err := SelectRoot([]*x509.Certificate{first, nil, second}, "3a91c2")
	if err != nil || got != second {
		t.Fatalf("%v %v", err, got)
	}
	if _, err := SelectRoot([]*x509.Certificate{first, second}, ""); err == nil || err.Error() != "capture ca: root serial is empty" {
		t.Fatalf("%v", err)
	}
	if _, err := SelectRoot([]*x509.Certificate{first}, "3a91c2"); err == nil || err.Error() != "capture ca: root serial 3a91c2 is not in the trust store" {
		t.Fatalf("%v", err)
	}
	if _, err := SelectRoot([]*x509.Certificate{second, second}, "03a91c2"); err == nil || err.Error() != "capture ca: root serial 03a91c2 matches more than one certificate" {
		t.Fatalf("%v", err)
	}
}
