//go:build !windows

package ca

import "crypto/x509"

func DeviceKeyStore(path string) KeyStore { return FileKeyStore{Path: path} }

func InstallRoot(*x509.Certificate) error { return nil }

func RemoveRoot(*x509.Certificate) error { return nil }
