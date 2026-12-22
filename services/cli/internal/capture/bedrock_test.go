package capture

import (
	"net/http/httptest"
	"testing"
)

func TestBedrockRoute(t *testing.T) {
	for url, want := range map[string]string{
		"https://bedrock-runtime.us-east-1.amazonaws.com/model/us.anthropic.claude-sonnet-4-6/invoke-with-response-stream": "/mediated/bedrock/us-east-1/model/us.anthropic.claude-sonnet-4-6/invoke-with-response-stream",
		"https://bedrock-runtime.eu-west-1.amazonaws.com/model/anthropic.claude-v1%3A0/converse":                           "/mediated/bedrock/eu-west-1/model/anthropic.claude-v1%3A0/converse",
		"https://bedrock-mantle.us-west-2.api.aws/anthropic/v1/messages":                                                   "/mediated/mantle/us-west-2/v1/messages",
		"http://127.0.0.1:9/mediated/mantle/us-west-2/v1/messages":                                                         "/mediated/mantle/us-west-2/v1/messages",
		"https://api.anthropic.com/v1/messages":                                                                            "/mediated/v1/messages",
	} {
		class, path, ok := requestRoute(httptest.NewRequest("POST", url, nil))
		if !ok || class != "llm" || path != want {
			t.Fatalf("%s: %q %q %v", url, class, path, ok)
		}
	}
	for _, url := range []string{
		"https://bedrock-runtime.us-east-1.amazonaws.com/model/x/count-tokens",
		"https://evil.example.com/model/x/invoke",
	} {
		if _, _, ok := requestRoute(httptest.NewRequest("POST", url, nil)); ok {
			t.Fatal(url)
		}
	}
}
