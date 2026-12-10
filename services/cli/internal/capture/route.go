package capture

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// forwardedPaths are the only paths the capture proxy sends to Telara.
// Anything else is refused and is not sent upstream.
func routeClass(path string) (string, bool) {
	switch path {
	case "/mediated/v1/messages", "/mediated/v1/chat/completions":
		return "llm", true
	case "/mcp", "/mcp/sse", "/mcp/message":
		return "mcp", true
	default:
		return "", false
	}
}

// forwardOnce sends one request to the Telara base URL. The client's
// Authorization header is copied and never replaced. X-Telara-Api-Key is
// added only for an LLM call that did not already send one. The body is
// copied upstream and is not stored on the event. dst receives the upstream
// status and body when it is set. The body is still not stored on the event.
func forwardOnce(now time.Time, base string, req *http.Request, mcpKey string, dst http.ResponseWriter) (Event, error) {
	return forwardWith(now, base, req, mcpKey, dst, http.DefaultClient)
}

func forwardWith(now time.Time, base string, req *http.Request, mcpKey string, dst http.ResponseWriter, client *http.Client) (Event, error) {
	class, ok := routeClass(req.URL.Path)
	if !ok {
		return Event{}, fmt.Errorf("capture path %s is not forwarded", req.URL.Path)
	}
	if err := refuseOversize(req.ContentLength); err != nil {
		return Event{}, err
	}
	upstream, err := http.NewRequestWithContext(req.Context(), req.Method, strings.TrimRight(base, "/")+req.URL.Path, req.Body)
	if err != nil {
		return Event{}, err
	}
	if auth := req.Header.Get("Authorization"); auth != "" {
		upstream.Header.Set("Authorization", auth)
	}
	if class == "llm" && req.Header.Get("X-Telara-Api-Key") == "" && mcpKey != "" {
		upstream.Header.Set("X-Telara-Api-Key", mcpKey)
	}
	if sent := req.Header.Get("X-Telara-Api-Key"); sent != "" {
		upstream.Header.Set("X-Telara-Api-Key", sent)
	}
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(upstream)
	if err != nil {
		return Event{}, err
	}
	defer resp.Body.Close()
	var n int64
	if dst == nil {
		n, err = io.Copy(io.Discard, resp.Body)
	} else {
		if ct := resp.Header.Get("Content-Type"); ct != "" {
			dst.Header().Set("Content-Type", ct)
		}
		dst.WriteHeader(resp.StatusCode)
		n, err = io.Copy(dst, resp.Body)
	}
	if err != nil {
		return Event{}, err
	}
	return Event{
		Time:   now,
		Class:  class,
		Dest:   req.URL.Path,
		Status: resp.StatusCode,
		Bytes:  req.ContentLength + n,
	}, nil
}
