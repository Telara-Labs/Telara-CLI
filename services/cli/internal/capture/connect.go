package capture

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// DialTarget decides the single address a CONNECT tunnel may use. The port
// must be 443. A blocked host is refused. A name is resolved once, and the
// returned address is that IP, so a later dial cannot follow a different
// answer. A private, loopback, link-local or unspecified address is refused.
func DialTarget(host string, port int, blocked []string, resolve func(string) ([]net.IP, error)) (string, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" || port <= 0 {
		return "", fmt.Errorf("connect target is not a host and port")
	}
	if port != 443 {
		return "", fmt.Errorf("connect port %d is not allowed", port)
	}
	if hostBlocked(host, blocked) {
		return "", fmt.Errorf("connect destination %q is blocked", host)
	}
	if ip := net.ParseIP(host); ip != nil {
		if !publicIP(ip) {
			return "", fmt.Errorf("connect address %s is not public", ip)
		}
		return net.JoinHostPort(ip.String(), strconv.Itoa(port)), nil
	}
	if resolve == nil {
		return "", fmt.Errorf("connect host %q was not resolved", host)
	}
	ips, err := resolve(host)
	if err != nil {
		return "", fmt.Errorf("connect host %q was not resolved: %w", host, err)
	}
	if len(ips) == 0 {
		return "", fmt.Errorf("connect host %q was not resolved", host)
	}
	for _, ip := range ips {
		if !publicIP(ip) {
			return "", fmt.Errorf("connect address %s is not public", ip)
		}
	}
	return net.JoinHostPort(ips[0].String(), strconv.Itoa(port)), nil
}

func hostBlocked(host string, blocked []string) bool {
	for _, pattern := range blocked {
		pattern = strings.ToLower(strings.TrimSpace(pattern))
		if pattern == "" {
			continue
		}
		if strings.HasPrefix(pattern, "*.") {
			suffix := strings.TrimPrefix(pattern, "*")
			if host == strings.TrimPrefix(suffix, ".") || strings.HasSuffix(host, suffix) {
				return true
			}
			continue
		}
		if host == pattern {
			return true
		}
	}
	return false
}

func publicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	return !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() && !ip.IsUnspecified() && !ip.IsMulticast()
}
