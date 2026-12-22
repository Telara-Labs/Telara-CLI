package agent

import (
	"fmt"
	"os"
	"strings"
)

const (
	claudeBaseURLEnv = "ANTHROPIC_BASE_URL"
	codexBaseURLKey  = "openai_base_url"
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
	token, err := setJSONEnv(path, claudeBaseURLEnv, url)
	if err != nil {
		return token, err
	}
	return token, setBedrockBaseURLs(path, url)
}

func setBedrockBaseURLs(path, url string) error {
	cfg, err := readJSONConfig(path)
	if err != nil {
		return err
	}
	env, _ := cfg["env"].(map[string]interface{})
	value := func(name string) string {
		text, _ := env[name].(string)
		return strings.TrimSpace(text)
	}
	on := func(name string) bool { return value(name) == "1" || strings.EqualFold(value(name), "true") }
	region := value("AWS_REGION")
	if region == "" {
		return nil
	}
	changed := false
	for _, client := range []struct{ use, skipAuth, endpoint, route string }{
		{"CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_SKIP_BEDROCK_AUTH", "ANTHROPIC_BEDROCK_BASE_URL", "/mediated/bedrock/"},
		{"CLAUDE_CODE_USE_MANTLE", "CLAUDE_CODE_SKIP_MANTLE_AUTH", "ANTHROPIC_BEDROCK_MANTLE_BASE_URL", "/mediated/mantle/"},
	} {
		if !on(client.use) || (!on(client.skipAuth) && value("AWS_BEARER_TOKEN_BEDROCK") == "") {
			continue
		}
		target := url + client.route + region
		if current := value(client.endpoint); current != "" && !strings.HasPrefix(current, url+"/") {
			continue
		}
		env[client.endpoint] = target
		changed = true
	}
	if !changed {
		return nil
	}
	return writeJSONConfig(path, cfg)
}

// RestoreLLMBaseURL puts the Claude settings file back.
func (w *claudeCodeWriter) RestoreLLMBaseURL(token RestoreToken) error {
	return restoreConfigBytes(token)
}

func (w *codexWriter) SetLLMBaseURL(scope Scope, url string) (RestoreToken, error) {
	if url == "" {
		return RestoreToken{}, fmt.Errorf("capture base URL is empty")
	}
	path, err := w.configPath(scope)
	if err != nil {
		return RestoreToken{}, err
	}
	return setTOMLKey(path, codexBaseURLKey, strings.TrimRight(url, "/")+"/v1")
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
