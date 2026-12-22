package nftrules

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

const Table = "telara_capture"

const containerInterfaces = `{ "docker0", "br-*", "cni0", "podman0" }`

const (
	QUICQueue   = 7443
	QUICRefused = 0x7e1a
)

type Config struct {
	ServiceUID         int
	Port               int
	AllowQUIC          bool
	Enforce            bool
	InterceptLocalhost bool
}

func Render(c Config) (string, error) {
	if c.ServiceUID < 0 {
		return "", errors.New("nftables rules need the capture service uid")
	}
	if c.Port <= 0 || c.Port > 65535 {
		return "", fmt.Errorf("nftables rules need a listener port, got %d", c.Port)
	}
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	line("add table inet %s", Table)
	line("delete table inet %s", Table)
	line("table inet %s {", Table)
	line("\tchain output {")
	line("\t\ttype nat hook output priority -100; policy accept;")
	line("\t\tmeta skuid %d return", c.ServiceUID)
	if !c.InterceptLocalhost {
		line("\t\tip daddr 127.0.0.0/8 return")
		line("\t\tip6 daddr ::1 return")
	}
	line("\t\tmeta l4proto tcp redirect to :%d", c.Port)
	line("\t}")
	line("\tchain prerouting {")
	line("\t\ttype nat hook prerouting priority -100; policy accept;")
	line("\t\tiifname %s meta l4proto tcp redirect to :%d", containerInterfaces, c.Port)
	line("\t}")
	if !c.AllowQUIC {
		decide := fmt.Sprintf("udp dport 443 ct state new queue num %d", QUICQueue)
		if !c.Enforce {
			decide += " bypass"
		}
		line("\tchain quic {")
		line("\t\ttype filter hook output priority 0; policy accept;")
		line("\t\tmeta skuid %d return", c.ServiceUID)
		line("\t\tmeta mark %#x udp dport 443 reject", QUICRefused)
		line("\t\t%s", decide)
		line("\t}")
		line("\tchain quic_forward {")
		line("\t\ttype filter hook forward priority 0; policy accept;")
		line("\t\tiifname %s meta mark %#x udp dport 443 reject", containerInterfaces, QUICRefused)
		line("\t\tiifname %s %s", containerInterfaces, decide)
		line("\t}")
	}
	line("}")
	return b.String(), nil
}

var ErrNotPermitted = errors.New("transparent capture needs CAP_NET_ADMIN")

var run = func(ctx context.Context, script string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	return cmd.CombinedOutput()
}

var permitted = hasNetAdmin

func Apply(ctx context.Context, c Config) error {
	script, err := Render(c)
	if err != nil {
		return err
	}
	return load(ctx, script)
}

func Remove(ctx context.Context) error {
	return load(ctx, fmt.Sprintf("add table inet %s\ndelete table inet %s\n", Table, Table))
}

func load(ctx context.Context, script string) error {
	ok, err := permitted()
	if err != nil {
		return err
	}
	if !ok {
		return ErrNotPermitted
	}
	if out, err := run(ctx, script); err != nil {
		return fmt.Errorf("nft: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

const capNetAdmin = 12

func parseCapEff(status string) (bool, error) {
	for _, line := range strings.Split(status, "\n") {
		if value, found := strings.CutPrefix(line, "CapEff:"); found {
			var mask uint64
			if _, err := fmt.Sscanf(strings.TrimSpace(value), "%x", &mask); err != nil {
				return false, fmt.Errorf("read capabilities: %w", err)
			}
			return mask&(1<<capNetAdmin) != 0, nil
		}
	}
	return false, errors.New("read capabilities: no CapEff line")
}

func hasNetAdmin() (bool, error) {
	body, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false, fmt.Errorf("transparent capture is Linux only: %w", err)
	}
	return parseCapEff(string(body))
}
