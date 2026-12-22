package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

const EvaluateMaxBody = 1 << 20

func Evaluate(ctx context.Context, client *http.Client, endpoint Endpoint, call Call) (Verdict, error) {
	var v Verdict
	body, err := json.Marshal(call)
	if err != nil {
		return v, err
	}
	if len(body) > EvaluateMaxBody {
		return v, fmt.Errorf("the call is %d bytes, larger than the %d the check accepts", len(body), EvaluateMaxBody)
	}
	ctx, cancel := context.WithTimeout(ctx, CheckTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.URL, bytes.NewReader(body))
	if err != nil {
		return v, err
	}
	req.Header.Set("Authorization", "Bearer "+endpoint.Bearer)
	req.Header.Set("Content-Type", "application/json")
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return v, err
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(resp.Body)
	if err != nil {
		return v, fmt.Errorf("read the answer: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		var failure struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(answer, &failure) != nil || failure.Error == "" {
			failure.Error = http.StatusText(resp.StatusCode)
		}
		if resp.StatusCode == http.StatusUnauthorized {
			return v, ErrNotSignedIn
		}
		return v, fmt.Errorf("%s (HTTP %d)", failure.Error, resp.StatusCode)
	}
	if err := json.Unmarshal(answer, &v); err != nil {
		return v, fmt.Errorf("the answer is not readable: %w", err)
	}
	switch v.Decision {
	case "allow", "deny", "approval_required":
		return v, nil
	}
	return v, fmt.Errorf("unknown decision %q", v.Decision)
}

func ToolServerName(name string) string { return toolServerName(name) }
