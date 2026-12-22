package capture

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDetectAndReport(t *testing.T) {
	saved := runningProcessNames
	t.Cleanup(func() { runningProcessNames = saved })
	runningProcessNames = func(context.Context) ([]string, error) {
		return []string{"/usr/local/bin/tailscaled", `C:\Program Files\Zscaler\ZSATunnel.exe`, "/bin/zsh"}, nil
	}
	clients, err := DetectCoexisting(context.Background())
	require.NoError(t, err)
	require.Len(t, clients, 2)
	lines := CoexistSentences(clients, nil)
	assert.Contains(t, lines, "Tailscale is running, traffic inside the Tailscale tunnel is not captured")
	assert.Contains(t, lines, "not enforced")

	runningProcessNames = func(context.Context) ([]string, error) { return []string{"tailscaled"}, nil }
	clients, err = DetectCoexisting(context.Background())
	require.NoError(t, err)
	assert.NotContains(t, CoexistSentences(clients, nil), "not enforced")

	runningProcessNames = func(context.Context) ([]string, error) { return nil, errors.New("no ps") }
	_, err = DetectCoexisting(context.Background())
	require.Error(t, err)
	assert.Contains(t, CoexistSentences(nil, err)[0], "not confirmed")
}
