//go:build !linux

package capture

import (
	"errors"
	"net"
)

func RedirectedDestination(net.Conn) (net.IP, int, error) {
	return nil, 0, errors.New("transparent redirect is Linux only")
}
