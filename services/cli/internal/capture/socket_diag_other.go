//go:build !linux

package capture

import (
	"fmt"
	"net"
)

func scopedSocketInodes(_, _ *net.TCPAddr) ([]string, error) {
	return nil, fmt.Errorf("capture scoped socket diagnostics require Linux")
}
