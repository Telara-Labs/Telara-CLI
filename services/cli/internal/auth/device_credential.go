package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

type DeviceCredential struct {
	APIURL   string `json:"api_url"`
	Token    string `json:"token"`
	DeviceID string `json:"device_id"`
}

func deviceCredentialPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".telara", "device.json"), nil
}

func SaveDeviceCredential(cred DeviceCredential) error {
	path, err := deviceCredentialPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create %s: %w", filepath.Dir(path), err)
	}
	data, err := json.Marshal(cred)
	if err != nil {
		return fmt.Errorf("marshal device credential: %w", err)
	}
	return writeFileOwnerOnly(path, data)
}

func LoadDeviceCredential(apiURL string) (DeviceCredential, error) {
	path, err := deviceCredentialPath()
	if err != nil {
		return DeviceCredential{}, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return DeviceCredential{}, ErrNoToken
	}
	if err != nil {
		return DeviceCredential{}, fmt.Errorf("read device credential: %w", err)
	}
	var cred DeviceCredential
	if err := json.Unmarshal(data, &cred); err != nil {
		return DeviceCredential{}, fmt.Errorf("parse device credential: %w", err)
	}
	want, err := sanitizeHost(apiURL)
	if err != nil {
		return DeviceCredential{}, err
	}
	got, err := sanitizeHost(cred.APIURL)
	if err != nil || got != want || cred.Token == "" {
		return DeviceCredential{}, ErrNoToken
	}
	return cred, nil
}

func DeleteDeviceCredential() error {
	path, err := deviceCredentialPath()
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove device credential: %w", err)
	}
	return nil
}
