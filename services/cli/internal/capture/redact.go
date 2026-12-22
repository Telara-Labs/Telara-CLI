package capture

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"

	"github.com/Telara-Labs/TAP-Runtime/discover/redact"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/dpop"
)

const sealMagic = "TLSEAL1\n"

const (
	commandWithheld  = "command line is raw content and no policy keeps it"
	identityWithheld = "observation identity holds a secret"
)

var ErrUnredactable = errors.New(identityWithheld)

type restoreRecord []byte

var (
	privateKeyBlock = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|\z)`)
	markerToken     = regexp.MustCompile(`(?i)\b(ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|gsk_|gsk-|glpat-|sk-|xoxb-|xoxa-|xoxp-|xoxr-|xoxs-|telara_[a-z]+_)[A-Za-z0-9_-]{8,}`)
)

func redactText(s string) string {
	s = privateKeyBlock.ReplaceAllString(s, "<redacted private key>")
	s = redact.Redact(s)
	return markerToken.ReplaceAllString(s, "<redacted secret>")
}

func pairHoldsSecret(p Pair) bool {
	for _, value := range []string{p.Host, p.ProcessIdentity, p.Strength, p.ClientKind, p.Class, p.Protocol, p.ServerURL} {
		if redactText(value) != value {
			return true
		}
	}
	return false
}

func redactTexts(values []string) []string {
	if values == nil {
		return nil
	}
	out := make([]string, len(values))
	for i, value := range values {
		out[i] = redactText(value)
	}
	return out
}

func redactProcess(p ProcessInfo) ProcessInfo {
	if len(p.Command) > 0 {
		p.Command = nil
		p.Withheld = commandWithheld
	}
	p.Executable = redactText(p.Executable)
	p.Kind = redactText(p.Kind)
	p.Identity = redactText(p.Identity)
	p.Strength = redactText(p.Strength)
	p.CodeID = redactText(p.CodeID)
	p.Bundle = redactText(p.Bundle)
	p.Team = redactText(p.Team)
	p.ClientKind = redactText(p.ClientKind)
	return p
}

func redactChain(chain *ProcessChain) *ProcessChain {
	if chain == nil {
		return nil
	}
	out := ProcessChain{Process: redactProcess(chain.Process), Ancestors: []ProcessInfo{}, Complete: chain.Complete}
	for _, ancestor := range chain.Ancestors {
		out.Ancestors = append(out.Ancestors, redactProcess(ancestor))
	}
	return &out
}

func redactCaller(c recordedCaller) recordedCaller {
	c.DeviceID = redactText(c.DeviceID)
	c.ClientKind = redactText(c.ClientKind)
	c.Strength = redactText(c.Strength)
	c.ProcessKind = redactText(c.ProcessKind)
	c.ProcessIdentity = redactText(c.ProcessIdentity)
	c.ParentChain = redactTexts(c.ParentChain)
	c.Chain = redactChain(c.Chain)
	return c
}

func redactEvent(e Event) Event {
	e.Class = redactText(e.Class)
	e.Dest = redactText(e.Dest)
	e.UpstreamProxy = redactText(e.UpstreamProxy)
	e.InspectedBy = redactText(e.InspectedBy)
	e.Protocol = redactText(e.Protocol)
	e.Caller = redactCaller(e.Caller)
	return e
}

func redactRecord(record any) (any, error) {
	switch r := record.(type) {
	case observedFile:
		kept := []Observation{}
		withheld := map[string]int{}
		for reason, count := range r.Withheld {
			withheld[reason] = count
		}
		for _, obs := range r.Observations {
			if pairHoldsSecret(obs.Pair) {
				withheld[identityWithheld]++
				continue
			}
			obs.ParentChain = redactTexts(obs.ParentChain)
			obs.Chain = redactChain(obs.Chain)
			kept = append(kept, obs)
		}
		r.Observations, r.Withheld = kept, withheld
		return r, nil
	case []BypassRecord:
		out := []BypassRecord{}
		for _, item := range r {
			item.Class = redactText(item.Class)
			item.Dest = redactText(item.Dest)
			out = append(out, item)
		}
		return out, nil
	case State:
		r.Version = redactText(r.Version)
		return r, nil
	case StatusSnapshot:
		r.PinnedVersion = redactText(r.PinnedVersion)
		r.Closed = redactTexts(r.Closed)
		r.Uncovered = redactTexts(r.Uncovered)
		r.Transparent = redactTexts(r.Transparent)
		r.Certificate = redactText(r.Certificate)
		return r, nil
	case restoreRecord:
		return r, nil
	case rulesRecord:
		return r, nil
	default:
		return nil, fmt.Errorf("capture record type %T has no redaction", record)
	}
}

func sealedRecord(record any) bool {
	switch record.(type) {
	case observedFile, []BypassRecord, restoreRecord, rulesRecord:
		return true
	default:
		return false
	}
}

func writeRecord(path string, record any) error {
	clean, err := redactRecord(record)
	if err != nil {
		return err
	}
	var body []byte
	if raw, ok := clean.(restoreRecord); ok {
		body = raw
	} else if raw, ok := clean.(rulesRecord); ok {
		body = raw
	} else if body, err = json.Marshal(clean); err != nil {
		return err
	}
	if sealedRecord(clean) {
		if body, err = seal(body, filepath.Base(path)); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".record-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(body)
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func readSealed(path string) (body []byte, plain bool, err error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, false, err
	}
	if !bytes.HasPrefix(raw, []byte(sealMagic)) {
		return raw, true, nil
	}
	aead, err := deviceAEAD()
	if err != nil {
		return nil, false, err
	}
	rest := raw[len(sealMagic):]
	if len(rest) < aead.NonceSize() {
		return nil, false, fmt.Errorf("capture record %s is short", path)
	}
	body, err = aead.Open(nil, rest[:aead.NonceSize()], rest[aead.NonceSize():], []byte(sealMagic+filepath.Base(path)))
	if err != nil {
		return nil, false, fmt.Errorf("capture record %s was not sealed with this device key", path)
	}
	return body, false, nil
}

func seal(body []byte, name string) ([]byte, error) {
	aead, err := deviceAEAD()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append([]byte(sealMagic), nonce...)
	return aead.Seal(out, nonce, body, []byte(sealMagic+name)), nil
}

func deviceAEAD() (cipher.AEAD, error) {
	path, err := deviceKeyPath()
	if err != nil {
		return nil, err
	}
	key, err := dpop.LoadOrCreate(path)
	if err != nil {
		return nil, fmt.Errorf("capture storage key: %w", err)
	}
	secret, err := key.StorageKey("capture-records")
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(secret)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func WriteRestoreRecord(path string, body []byte) error {
	return writeRecord(path, restoreRecord(body))
}

func ReadRestoreRecord(path string) ([]byte, error) {
	body, plain, err := readSealed(path)
	if err != nil {
		return nil, err
	}
	if plain {
		if err := WriteRestoreRecord(path, body); err != nil {
			return nil, err
		}
	}
	return body, nil
}

type redactingWriter struct{ w io.Writer }

func RedactingWriter(w io.Writer) io.Writer { return redactingWriter{w} }

func (r redactingWriter) Write(p []byte) (int, error) {
	if _, err := io.WriteString(r.w, redactText(string(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}

type redactedError struct{ err error }

func (e redactedError) Error() string { return redactText(e.err.Error()) }
func (e redactedError) Unwrap() error { return e.err }

func RedactError(err error) error {
	if err == nil {
		return nil
	}
	return redactedError{err}
}
