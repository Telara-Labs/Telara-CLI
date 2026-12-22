package capture

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/netrule"
)

const devicePolicyDomain = "telara:device-policy:v1\x00"

type signedRules struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

func (p *Proxy) verifyRules(raw json.RawMessage) ([]byte, error) {
	var envelope signedRules
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil, errors.New("not the documented JSON object")
	}
	var root *x509.Certificate
	if p.PolicyRoot != nil {
		found, err := p.PolicyRoot()
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("pinned root: %w", err)
		}
		root = found
	}
	if len(envelope.Payload) == 0 {
		if root != nil {
			return nil, errors.New("this device is enrolled and the snapshot is not signed")
		}
		return raw, nil
	}
	if root == nil {
		return envelope.Payload, nil
	}
	signed := append([]byte(devicePolicyDomain), envelope.Payload...)
	if err := root.CheckSignature(x509.ECDSAWithSHA256, signed, envelope.Signature); err != nil {
		return nil, fmt.Errorf("signature: %w", err)
	}
	return envelope.Payload, nil
}

func (p *Proxy) rulesExpired() bool {
	p.rules.mu.RLock()
	defer p.rules.mu.RUnlock()
	return p.rules.snapshot.ExpiresAt > 0 && p.now().Unix() >= p.rules.snapshot.ExpiresAt
}

func (p *Proxy) applyExpiry(result netrule.Result) netrule.Result {
	if !result.Matched || !p.rulesExpired() {
		return result
	}
	if p.profile().Mode("other") == FailOpen {
		return netrule.Result{}
	}
	if result.Action != netrule.Tunnel {
		result.Action = netrule.Block
	}
	return result
}
