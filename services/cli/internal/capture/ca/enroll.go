package ca

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Issued struct {
	CertPEM        []byte
	RootSerial     string
	InterceptHosts []string
}

type IssueFunc func(ctx context.Context, csrDER []byte) (Issued, error)

func Enroll(ctx context.Context, dir string, issue IssueFunc, now time.Time) (Material, error) {
	if dir == "" || issue == nil {
		return Material{}, fmt.Errorf("capture ca: enrollment needs a directory and an issuer")
	}
	store := DeviceKeyStore(filepath.Join(dir, "key.pem"))
	csr, err := NewCSR(store)
	if err != nil {
		return Material{}, err
	}
	issued, err := issue(ctx, csr)
	if err != nil {
		return Material{}, err
	}
	certs, err := parseChain(issued.CertPEM)
	if err != nil {
		return Material{}, err
	}
	root, err := SelectRoot(certs, issued.RootSerial)
	if err != nil {
		return Material{}, fmt.Errorf("capture ca: the issue answer holds no usable tenant root: %w", err)
	}
	var others []*x509.Certificate
	for _, cert := range certs {
		if cert != root {
			others = append(others, cert)
		}
	}
	if len(others) != 1 {
		return Material{}, fmt.Errorf("capture ca: the issue answer must hold one issuing CA and its root, got %d other certificates", len(others))
	}
	issuing := others[0]
	signer, err := store.Signer()
	if err != nil {
		return Material{}, err
	}
	public, ok := signer.Public().(*ecdsa.PublicKey)
	if !ok || !public.Equal(issuing.PublicKey) {
		return Material{}, fmt.Errorf("capture ca: issuing CA was signed for another key")
	}
	material := Material{
		IssuingCertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuing.Raw}),
		RootSerial:     serialText(root.SerialNumber),
		NotAfter:       issuing.NotAfter,
		Hosts:          append([]string(nil), issued.InterceptHosts...),
	}
	if err := Verify(material, root, issued.InterceptHosts, now); err != nil {
		return Material{}, err
	}
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})
	if err := replaceFile(filepath.Join(dir, "root.pem"), rootPEM); err != nil {
		return Material{}, err
	}
	if err := replaceFile(filepath.Join(dir, "issuing.pem"), material.IssuingCertPEM); err != nil {
		return Material{}, err
	}
	return material, nil
}

func parseChain(raw []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := raw
	for len(strings.TrimSpace(string(rest))) > 0 {
		block, after := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("capture ca: the issue answer is not a certificate chain")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("capture ca: the issue answer holds an unreadable certificate: %w", err)
		}
		certs = append(certs, cert)
		rest = after
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("capture ca: the issue answer is empty")
	}
	return certs, nil
}

func replaceFile(path string, body []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(body); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
