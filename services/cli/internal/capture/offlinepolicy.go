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

func (p *Proxy) verifyRules(raw json.RawMessage) ([]byte, bool, error) {
	var envelope signedRules
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil, false, errors.New("not the documented JSON object")
	}
	var root *x509.Certificate
	if p.PolicyRoot != nil {
		found, err := p.PolicyRoot()
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, false, fmt.Errorf("pinned root: %w", err)
		}
		root = found
	}
	if len(envelope.Payload) == 0 {
		if root != nil {
			return nil, false, errors.New("this device is enrolled and the snapshot is not signed")
		}
		return raw, false, nil
	}
	if root == nil {
		return envelope.Payload, false, nil
	}
	signed := append([]byte(devicePolicyDomain), envelope.Payload...)
	if err := root.CheckSignature(x509.ECDSAWithSHA256, signed, envelope.Signature); err != nil {
		return nil, false, fmt.Errorf("signature: %w", err)
	}
	return envelope.Payload, true, nil
}

func (p *Proxy) rulesExpired() bool {
	p.rules.mu.RLock()
	defer p.rules.mu.RUnlock()
	return p.rules.snapshot.staleAt(p.now().Unix())
}

func (p *Proxy) applyExpiry(result netrule.Result) netrule.Result {
	if !result.Matched || !p.rulesExpired() {
		return result
	}
	if p.profile().Mode("other") == FailOpen {
		if result.Action == netrule.Block || result.Action == netrule.ForwardToConnector {
			return result
		}
		return netrule.Result{}
	}
	if result.Action != netrule.Tunnel {
		result.Action = netrule.Block
	}
	return result
}

func (s RuleSnapshot) staleAt(now int64) bool { return s.ExpiresAt > 0 && now >= s.ExpiresAt }
