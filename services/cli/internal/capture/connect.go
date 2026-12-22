package capture

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/netrule"
)

// defaultResolve is the DNS resolver the real commands wire into Proxy.
// It resolves a name once with the system resolver, bounded by a context
// deadline, so DialTarget can dial the returned IP instead of the name.
func defaultResolve(host string) ([]net.IP, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return net.DefaultResolver.LookupIP(ctx, "ip", host)
}

// destinationBlockedBody is the only CONNECT refusal body the plan names.
const destinationBlockedBody = `{"error":{"code":"destination_blocked"}}`

type destinationBlocked struct{ host string }

func (e *destinationBlocked) Error() string {
	return fmt.Sprintf("connect destination %q is blocked", e.host)
}

// DestinationBlocked reports a refusal that must be the destination_blocked body.
func DestinationBlocked(err error) bool {
	var blocked *destinationBlocked
	return errors.As(err, &blocked)
}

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
		return "", &destinationBlocked{host: host}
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

func tunnelTarget(host string, port int, resolve func(string) ([]net.IP, error)) (string, error) {
	if host == "" || port <= 0 || port > 65535 {
		return "", fmt.Errorf("connect target is not a host and port")
	}
	ips := []net.IP{net.ParseIP(host)}
	if ips[0] == nil {
		if resolve == nil {
			return "", fmt.Errorf("connect host %q was not resolved", host)
		}
		resolved, err := resolve(host)
		if err != nil {
			return "", fmt.Errorf("connect host %q was not resolved: %w", host, err)
		}
		if len(resolved) == 0 {
			return "", fmt.Errorf("connect host %q was not resolved", host)
		}
		ips = resolved
	}
	for _, ip := range ips {
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
			return "", fmt.Errorf("connect address %s is not allowed", ip)
		}
	}
	return net.JoinHostPort(ips[0].String(), strconv.Itoa(port)), nil
}

func redirectedTarget(original string) (string, error) {
	host, _, err := net.SplitHostPort(original)
	if err != nil {
		return "", fmt.Errorf("redirected destination %q: %w", original, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return "", fmt.Errorf("connect address %s is not allowed", host)
	}
	return original, nil
}

func (p *Proxy) unreportedTarget(ctx context.Context, host string, port int, decision netrule.Result, refusal error) (string, error) {
	if hostBlocked(host, p.profile().BlockedDestinations) {
		return "", &destinationBlocked{host: host}
	}
	if original, ok := ctx.Value(redirectKey{}).(string); ok {
		return redirectedTarget(original)
	}
	if !p.namesDestination(host, decision) {
		return "", fmt.Errorf("no network rule or profile entry names %s: %w", host, refusal)
	}
	return tunnelTarget(host, port, p.Resolve)
}

func (p *Proxy) namesDestination(host string, decision netrule.Result) bool {
	profile := p.profile()
	for _, list := range [][]string{profile.Intercept, profile.KnownAIDestinations, profile.MetadataOnlyHosts} {
		if hostBlocked(host, list) {
			return true
		}
	}
	if !decision.Matched || (decision.Action != netrule.Tunnel && decision.Action != netrule.Intercept) {
		return false
	}
	expression := p.connectExpression(decision.RuleID)
	if hosts, err := netrule.HostLiterals(expression); err == nil && hostBlocked(host, hosts) {
		return true
	}
	prefixes, err := netrule.CIDRLiterals(expression)
	if err != nil || len(prefixes) == 0 {
		return false
	}
	address := net.ParseIP(host)
	if address == nil && p.Resolve != nil {
		if resolved, err := p.Resolve(host); err == nil && len(resolved) == 1 {
			address = resolved[0]
		}
	}
	parsed, ok := netip.AddrFromSlice(address)
	if !ok {
		return false
	}
	for _, prefix := range prefixes {
		if prefix.Contains(parsed.Unmap()) {
			return true
		}
	}
	return false
}

// WriteConnect answers a CONNECT. A blocked host gets HTTP 403 and the
// destination_blocked body, and is not resolved. Any other refusal is returned
// without that body. A permitted host is not written here. The caller dials
// the returned address, which is an IP and a port, never the hostname.
func WriteConnect(w http.ResponseWriter, host string, port int, blocked []string, resolve func(string) ([]net.IP, error)) (string, error) {
	addr, err := DialTarget(host, port, blocked, resolve)
	if DestinationBlocked(err) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		if _, writeErr := io.WriteString(w, destinationBlockedBody); writeErr != nil {
			return "", writeErr
		}
		return "", err
	}
	return addr, err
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
