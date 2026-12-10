package agent

import (
	"fmt"
	"os"
)

const (
	claudeBaseURLEnv = "ANTHROPIC_BASE_URL"
	codexBaseURLKey  = "OPENAI_BASE_URL"
)

// SetLLMBaseURL writes env.ANTHROPIC_BASE_URL in Claude Code's settings.json.
// Other keys in that file are left in place. The returned token restores the
// previous bytes.
func (w *claudeCodeWriter) SetLLMBaseURL(scope Scope, url string) (RestoreToken, error) {
	if url == "" {
		return RestoreToken{}, fmt.Errorf("capture base URL is empty")
	}
	path, err := w.settingsPath(scope)
	if err != nil {
		return RestoreToken{}, err
	}
	return setJSONEnv(path, claudeBaseURLEnv, url)
}

// RestoreLLMBaseURL puts the Claude settings file back.
func (w *claudeCodeWriter) RestoreLLMBaseURL(token RestoreToken) error {
	return restoreConfigBytes(token)
}

// SetLLMBaseURL writes OPENAI_BASE_URL in Codex's config.toml. Other keys are
// left in place.
func (w *codexWriter) SetLLMBaseURL(scope Scope, url string) (RestoreToken, error) {
	if url == "" {
		return RestoreToken{}, fmt.Errorf("capture base URL is empty")
	}
	path, err := w.configPath(scope)
	if err != nil {
		return RestoreToken{}, err
	}
	return setTOMLKey(path, codexBaseURLKey, url)
}

// RestoreLLMBaseURL puts the Codex config file back.
func (w *codexWriter) RestoreLLMBaseURL(token RestoreToken) error {
	return restoreConfigBytes(token)
}

func setJSONEnv(path, key, url string) (RestoreToken, error) {
	token, err := readRestoreToken(path)
	if err != nil {
		return RestoreToken{}, err
	}
	cfg, err := readJSONConfig(path)
	if err != nil {
		return RestoreToken{}, err
	}
	env, ok := cfg["env"].(map[string]interface{})
	if cfg["env"] != nil && !ok {
		return RestoreToken{}, fmt.Errorf("capture base URL: env in %s is not an object", path)
	}
	if env == nil {
		env = map[string]interface{}{}
	}
	env[key] = url
	cfg["env"] = env
	if err := writeJSONConfig(path, cfg); err != nil {
		return RestoreToken{}, err
	}
	return token, nil
}

func setTOMLKey(path, key, url string) (RestoreToken, error) {
	token, err := readRestoreToken(path)
	if err != nil {
		return RestoreToken{}, err
	}
	cfg, err := readTOMLConfig(path)
	if err != nil {
		return RestoreToken{}, err
	}
	if existing, ok := cfg[key]; ok {
		if _, isString := existing.(string); !isString {
			return RestoreToken{}, fmt.Errorf("capture base URL: %s in %s is not a string", key, path)
		}
	}
	cfg[key] = url
	if err := writeTOMLConfig(path, cfg); err != nil {
		return RestoreToken{}, err
	}
	return token, nil
}

func readRestoreToken(path string) (RestoreToken, error) {
	previous, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return RestoreToken{Path: path}, nil
		}
		return RestoreToken{}, err
	}
	return RestoreToken{Path: path, Existed: true, Previous: previous}, nil
}

func restoreConfigBytes(token RestoreToken) error {
	if token.Path == "" {
		return fmt.Errorf("capture restore token has no path")
	}
	if !token.Existed {
		if err := removeIfPresent(token.Path); err != nil {
			return err
		}
		return removeIfPresent(token.Path + ".bak")
	}
	if err := os.WriteFile(token.Path, token.Previous, 0o600); err != nil {
		return err
	}
	return removeIfPresent(token.Path + ".bak")
}

func removeIfPresent(path string) error {
	err := os.Remove(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// CaptureBaseURLLine says whether a writer can point model traffic at the
// proxy. The decision is the interface, not the writer's name.
func CaptureBaseURLLine(w AgentWriter) string {
	if _, ok := w.(LLMBaseURLWriter); ok {
		return w.Name() + " base URL set"
	}
	return w.Name() + " not covered, no documented base URL setting"
}
