package mcpwire

import (
	"bytes"
	"mime"
	"net/http"
	"strings"
)

func JSONPost(r *http.Request) bool {
	if r.Method != http.MethodPost {
		return false
	}
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && contentType == "application/json"
}

func Streamable(r *http.Request) bool {
	if !JSONPost(r) {
		return false
	}
	accept := strings.ToLower(strings.Join(r.Header.Values("Accept"), ","))
	return strings.Contains(accept, "application/json") && strings.Contains(accept, "text/event-stream")
}

func SessionMethods(body []byte) bool {
	if !bytes.Contains(body, []byte(`"jsonrpc"`)) {
		return false
	}
	messages, err := Parse(body)
	if err != nil {
		return false
	}
	for _, message := range messages {
		if message.Method == "initialize" {
			return true
		}
		for _, family := range []string{"tools/", "resources/", "prompts/"} {
			if strings.HasPrefix(message.Method, family) {
				return true
			}
		}
	}
	return false
}

func ServerURL(host, path string) string {
	return "https://" + strings.ToLower(host) + strings.TrimRight(path, "/")
}
