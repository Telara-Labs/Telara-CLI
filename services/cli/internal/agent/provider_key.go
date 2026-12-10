package agent

import (
	"fmt"
	"strings"
)

// ProviderKeyWriter reads and writes the organization provider key setting.
// A writer that does not implement it has a subscription login, which is not sealed.
type ProviderKeyWriter interface {
	ProviderKeySetting() string
	ReadProviderKey(scope Scope) (value string, exists bool, err error)
	SetProviderKey(scope Scope, value string) (RestoreToken, error)
}

const (
	claudeProviderKey = "ANTHROPIC_API_KEY"
	codexProviderKey  = "OPENAI_API_KEY"
)

func (w *claudeCodeWriter) ProviderKeySetting() string { return claudeProviderKey }

func (w *claudeCodeWriter) ReadProviderKey(scope Scope) (string, bool, error) {
	path, err := w.settingsPath(scope)
	if err != nil {
		return "", false, err
	}
	return readJSONEnv(path, claudeProviderKey)
}

func (w *claudeCodeWriter) SetProviderKey(scope Scope, value string) (RestoreToken, error) {
	return setProviderKey(w, scope, value, func(path, key, value string) (RestoreToken, error) {
		return setJSONEnv(path, key, value)
	}, w.settingsPath)
}

func (w *codexWriter) ProviderKeySetting() string { return codexProviderKey }

func (w *codexWriter) ReadProviderKey(scope Scope) (string, bool, error) {
	path, err := w.configPath(scope)
	if err != nil {
		return "", false, err
	}
	return readTOMLValue(path, codexProviderKey)
}

func (w *codexWriter) SetProviderKey(scope Scope, value string) (RestoreToken, error) {
	return setProviderKey(w, scope, value, func(path, key, value string) (RestoreToken, error) {
		return setTOMLKey(path, key, value)
	}, w.configPath)
}

func setProviderKey(w AgentWriter, scope Scope, value string, write func(path, key, value string) (RestoreToken, error), pathOf func(Scope) (string, error)) (RestoreToken, error) {
	setter, ok := w.(ProviderKeyWriter)
	if !ok {
		return RestoreToken{}, fmt.Errorf("%s uses a subscription login, which Telara cannot seal", w.Name())
	}
	if value == "" {
		return RestoreToken{}, fmt.Errorf("capture seal handle is empty")
	}
	current, exists, err := setter.ReadProviderKey(scope)
	if err != nil {
		return RestoreToken{}, err
	}
	if exists && !strings.HasPrefix(current, "tsl_") {
		return RestoreToken{}, fmt.Errorf("%s already has a provider key and was not changed", w.Name())
	}
	path, err := pathOf(scope)
	if err != nil {
		return RestoreToken{}, err
	}
	return write(path, setter.ProviderKeySetting(), value)
}

func readJSONEnv(path, key string) (string, bool, error) {
	cfg, err := readJSONConfig(path)
	if err != nil {
		if isMissing(err) {
			return "", false, nil
		}
		return "", false, err
	}
	env, ok := cfg["env"].(map[string]interface{})
	if cfg["env"] != nil && !ok {
		return "", false, fmt.Errorf("capture seal: env in %s is not an object", path)
	}
	value, _ := env[key].(string)
	if value == "" {
		return "", false, nil
	}
	return value, true, nil
}

func readTOMLValue(path, key string) (string, bool, error) {
	cfg, err := readTOMLConfig(path)
	if err != nil {
		if isMissing(err) {
			return "", false, nil
		}
		return "", false, err
	}
	value, _ := cfg[key].(string)
	if value == "" {
		return "", false, nil
	}
	return value, true, nil
}

func isMissing(err error) bool {
	return err != nil && (strings.Contains(err.Error(), "no such file") || strings.Contains(err.Error(), "not exist"))
}

// CaptureProviderKeyLine names the provider setting without printing the key.
func CaptureProviderKeyLine(w AgentWriter) string {
	setter, ok := w.(ProviderKeyWriter)
	if !ok {
		return w.Name() + " uses a subscription login, which Telara cannot seal"
	}
	value, exists, err := setter.ReadProviderKey(ScopeGlobal)
	if err != nil {
		return err.Error()
	}
	setting := setter.ProviderKeySetting()
	if !exists || value == "" {
		return w.Name() + " " + setting + " is not set"
	}
	if strings.HasPrefix(value, "tsl_") {
		return w.Name() + " " + setting + " is sealed"
	}
	return w.Name() + " " + setting + " is unsealed"
}
