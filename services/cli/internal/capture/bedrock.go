package capture

import (
	"net"
	"net/http"
	"regexp"
	"strings"
)

var (
	bedrockRuntimeHost = regexp.MustCompile(`^bedrock-runtime\.([a-z]{2}(?:-gov)?-[a-z]+-[0-9]{1,2})\.amazonaws\.com$`)
	bedrockMantleHost  = regexp.MustCompile(`^bedrock-mantle\.([a-z]{2}(?:-gov)?-[a-z]+-[0-9]{1,2})\.api\.aws$`)
	bedrockModelPath   = regexp.MustCompile(`^/model/[^/]+/(invoke|invoke-with-response-stream|converse|converse-stream)$`)
)

func bedrockMediatedPath(host, escapedPath string) (string, bool) {
	if strings.HasPrefix(escapedPath, "/mediated/bedrock/") || strings.HasPrefix(escapedPath, "/mediated/mantle/") {
		return escapedPath, true
	}
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	host = normalizeHost(host)
	if match := bedrockRuntimeHost.FindStringSubmatch(host); match != nil && bedrockModelPath.MatchString(escapedPath) {
		return "/mediated/bedrock/" + match[1] + escapedPath, true
	}
	if match := bedrockMantleHost.FindStringSubmatch(host); match != nil &&
		(escapedPath == "/anthropic/v1/messages" || escapedPath == "/v1/messages") {
		return "/mediated/mantle/" + match[1] + "/v1/messages", true
	}
	return "", false
}

func requestRoute(req *http.Request) (class, upstreamPath string, ok bool) {
	if path, bedrock := bedrockMediatedPath(req.Host, req.URL.EscapedPath()); bedrock {
		return "llm", path, true
	}
	class, ok = routeClass(req.URL.Path)
	return class, upstreamPathOf(req.URL.Path), ok
}
