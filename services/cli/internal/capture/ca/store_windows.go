//go:build windows

package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

func DeviceKeyStore(path string) KeyStore { return windowsKeyStore{path: path} }

type windowsKeyStore struct{ path string }

const (
	platformProvider   = "Microsoft Platform Crypto Provider"
	ncryptMachineKey   = 0x20
	ncryptSilent       = 0x40
	nteBadKeyset       = 0x80090016
	eccPublicP256Magic = 0x31534345
)

var ncrypt = windows.NewLazySystemDLL("ncrypt.dll")

func ncryptCall(name string, args ...uintptr) error {
	status, _, _ := ncrypt.NewProc(name).Call(args...)
	if status != 0 {
		return fmt.Errorf("capture ca: %s: %w", name, windows.Errno(status))
	}
	return nil
}

func wide(s string) uintptr {
	p, err := windows.UTF16PtrFromString(s)
	if err != nil {
		panic(err)
	}
	return uintptr(unsafe.Pointer(p))
}

func (s windowsKeyStore) Signer() (crypto.Signer, error) {
	if s.path == "" {
		return nil, fmt.Errorf("capture ca: key path is empty")
	}
	if _, err := os.Stat(s.path); err == nil {
		return s.protectedFile()
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key, err := s.tpmKey()
	if err == nil {
		return key, nil
	}
	log.Printf("capture ca: no TPM key, using a DPAPI protected key file: %v", err)
	return s.protectedFile()
}

type tpmSigner struct {
	handle uintptr
	public *ecdsa.PublicKey
}

func (s windowsKeyStore) tpmKey() (crypto.Signer, error) {
	var provider uintptr
	if err := ncryptCall("NCryptOpenStorageProvider", uintptr(unsafe.Pointer(&provider)), wide(platformProvider), 0); err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(s.path))
	name := wide("TelaraCapture-" + hex.EncodeToString(sum[:8]))
	var handle uintptr
	open, _, _ := ncrypt.NewProc("NCryptOpenKey").Call(provider, uintptr(unsafe.Pointer(&handle)), name, 0, ncryptMachineKey|ncryptSilent)
	switch uint32(open) {
	case 0:
	case nteBadKeyset:
		if err := ncryptCall("NCryptCreatePersistedKey", provider, uintptr(unsafe.Pointer(&handle)), wide("ECDSA_P256"), name, 0, ncryptMachineKey); err != nil {
			return nil, err
		}
		if err := ncryptCall("NCryptFinalizeKey", handle, ncryptSilent); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("capture ca: NCryptOpenKey: %w", windows.Errno(open))
	}
	blob := make([]byte, 8+64)
	var size uint32
	if err := ncryptCall("NCryptExportKey", handle, 0, wide("ECCPUBLICBLOB"), 0,
		uintptr(unsafe.Pointer(&blob[0])), uintptr(len(blob)), uintptr(unsafe.Pointer(&size)), 0); err != nil {
		return nil, err
	}
	if int(size) != len(blob) || binary.LittleEndian.Uint32(blob) != eccPublicP256Magic {
		return nil, fmt.Errorf("capture ca: the TPM key is not a P-256 key")
	}
	public := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(blob[8:40]), Y: new(big.Int).SetBytes(blob[40:])}
	return tpmSigner{handle: handle, public: public}, nil
}

func (t tpmSigner) Public() crypto.PublicKey { return t.public }

func (t tpmSigner) Sign(_ io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
	if len(digest) == 0 {
		return nil, fmt.Errorf("capture ca: nothing to sign")
	}
	raw := make([]byte, 64)
	var size uint32
	if err := ncryptCall("NCryptSignHash", t.handle, 0, uintptr(unsafe.Pointer(&digest[0])), uintptr(len(digest)),
		uintptr(unsafe.Pointer(&raw[0])), uintptr(len(raw)), uintptr(unsafe.Pointer(&size)), ncryptSilent); err != nil {
		return nil, err
	}
	return asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(raw[:size/2]), new(big.Int).SetBytes(raw[size/2 : size])})
}

func (s windowsKeyStore) protectedFile() (crypto.Signer, error) {
	body, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return s.createProtected()
	}
	if err != nil {
		return nil, err
	}
	der, err := unprotect(body)
	if err != nil {
		return nil, fmt.Errorf("capture ca: key file cannot be opened by this account: %w", err)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("capture ca: key file is not a private key")
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, fmt.Errorf("capture ca: key file is not a P-256 key")
	}
	return key, nil
}

func (s windowsKeyStore) createProtected() (crypto.Signer, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	in := blob(der)
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(s.path, unsafe.Slice(out.Data, out.Size), 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

func blob(data []byte) windows.DataBlob {
	return windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
}

func unprotect(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("empty file")
	}
	in := blob(data)
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return append([]byte(nil), unsafe.Slice(out.Data, out.Size)...), nil
}

func InstallRoot(cert *x509.Certificate) error {
	return withRootStore(cert, func(store windows.Handle, entry *windows.CertContext) error {
		return windows.CertAddCertificateContextToStore(store, entry, windows.CERT_STORE_ADD_REPLACE_EXISTING, nil)
	})
}

func RemoveRoot(cert *x509.Certificate) error {
	return withRootStore(cert, func(store windows.Handle, entry *windows.CertContext) error {
		const findExisting = 0x000d0000
		found, err := windows.CertFindCertificateInStore(store, windows.X509_ASN_ENCODING, 0, findExisting, unsafe.Pointer(entry), nil)
		if errors.Is(err, windows.Errno(windows.CRYPT_E_NOT_FOUND)) {
			return nil
		}
		if err != nil {
			return err
		}
		return windows.CertDeleteCertificateFromStore(found)
	})
}

func withRootStore(cert *x509.Certificate, act func(windows.Handle, *windows.CertContext) error) error {
	if cert == nil || len(cert.Raw) == 0 {
		return fmt.Errorf("capture ca: no root certificate")
	}
	name, err := windows.UTF16PtrFromString("Root")
	if err != nil {
		return err
	}
	store, err := windows.CertOpenStore(windows.CERT_STORE_PROV_SYSTEM, 0, 0,
		windows.CERT_SYSTEM_STORE_LOCAL_MACHINE, uintptr(unsafe.Pointer(name)))
	if err != nil {
		return fmt.Errorf("capture ca: open the computer root store: %w", err)
	}
	defer windows.CertCloseStore(store, 0)
	entry, err := windows.CertCreateCertificateContext(windows.X509_ASN_ENCODING, &cert.Raw[0], uint32(len(cert.Raw)))
	if err != nil {
		return err
	}
	defer windows.CertFreeCertificateContext(entry)
	return act(store, entry)
}
