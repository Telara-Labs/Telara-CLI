package listeners

import (
	"fmt"
	"net"
	"strconv"
)

func SnowflakeClientSettings(address string) (string, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", err
	}
	if _, err := strconv.Atoi(port); err != nil {
		return "", fmt.Errorf("invalid port %q", port)
	}
	return fmt.Sprintf("protocol=http\nhost=%s\nport=%s\naccount=telara\nuser=telara\npassword=telara\n", host, port), nil
}
