//go:build windows

package ca

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsDeviceKeyIsNotReadableAsAKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.pem")
	signer, err := DeviceKeyStore(path).Signer()
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("x"))
	signature, err := signer.Sign(rand.Reader, digest[:], nil)
	if err != nil {
		t.Fatal(err)
	}
	public, ok := signer.Public().(*ecdsa.PublicKey)
	if !ok || !ecdsa.VerifyASN1(public, digest[:], signature) {
		t.Fatal("the signature does not verify")
	}
	body, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if bytes.Contains(body, []byte("PRIVATE KEY")) {
		t.Fatal("the private key is stored in clear")
	}
}
