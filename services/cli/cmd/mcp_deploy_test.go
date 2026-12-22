package cmd

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadSecretLines(t *testing.T) {
	secrets, err := readSecretLines(strings.NewReader("A=1\n\nB=x=y\n"))
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"A": "1", "B": "x=y"}, secrets)
	for _, bad := range []string{"novalue\n", "=v\n", "A=1\nA=2\n"} {
		_, err := readSecretLines(strings.NewReader(bad))
		assert.Error(t, err, bad)
	}
}
