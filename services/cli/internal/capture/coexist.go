package capture

import (
	"context"
	"fmt"
	"os/exec"
	"path"
	"runtime"
	"sort"
	"strings"
)

type CoexistClient struct {
	Name        string
	Hides       bool
	NotCaptured string
}

type coexistSignature struct {
	name      string
	processes []string
	hides     bool
	leaves    string
}

var coexistSignatures = []coexistSignature{
	{"Tailscale", []string{"tailscaled", "tailscale", "ipnextension"}, false, "traffic inside the Tailscale tunnel"},
	{"Cloudflare WARP", []string{"warp-svc", "cloudflarewarp", "cloudflare warp"}, true, "traffic WARP sends before it reaches this device's proxy"},
	{"Zscaler", []string{"zscalertunnel", "zscaler", "zsatunnel", "zsaservice"}, true, "traffic Zscaler tunnels"},
	{"Netskope", []string{"nsclient", "netskope client", "stagentd", "stagentsvc"}, true, "traffic Netskope steers"},
	{"GlobalProtect", []string{"globalprotect", "pangps", "pangpa"}, true, "traffic inside the GlobalProtect tunnel"},
	{"Cisco Secure Client", []string{"vpnagentd", "cisco secure client", "cisco anyconnect", "vpnui", "acumbrellaagent", "csc_umbrellaagent"}, true, "traffic inside the Cisco tunnel or sent to Umbrella"},
}

const localDiscoveryExclusion = "mDNS and AirDrop are not captured"

var runningProcessNames = func(ctx context.Context) ([]string, error) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.CommandContext(ctx, "powershell", "-NoProfile", "-Command", "Get-Process | ForEach-Object { $_.ProcessName }")
	default:
		cmd = exec.CommandContext(ctx, "ps", "-axo", "comm=")
	}
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("list processes: %w", err)
	}
	return strings.Split(string(out), "\n"), nil
}

func DetectCoexisting(ctx context.Context) ([]CoexistClient, error) {
	names, err := runningProcessNames(ctx)
	if err != nil {
		return nil, err
	}
	running := map[string]bool{}
	for _, name := range names {
		base := strings.ToLower(path.Base(strings.ReplaceAll(strings.TrimSpace(name), `\`, "/")))
		base = strings.TrimSuffix(base, ".exe")
		if base != "" && base != "." {
			running[base] = true
		}
	}
	var found []CoexistClient
	for _, signature := range coexistSignatures {
		for _, process := range signature.processes {
			if running[process] {
				found = append(found, CoexistClient{Name: signature.name, Hides: signature.hides, NotCaptured: signature.leaves})
				break
			}
		}
	}
	sort.Slice(found, func(i, j int) bool { return found[i].Name < found[j].Name })
	return found, nil
}

func CoexistSentences(clients []CoexistClient, err error) []string {
	if err != nil {
		return []string{"other network clients could not be read, so enforcement is not confirmed: " + err.Error()}
	}
	lines := []string{localDiscoveryExclusion}
	enforced := true
	for _, client := range clients {
		lines = append(lines, client.Name+" is running, "+client.NotCaptured+" is not captured")
		if client.Hides {
			enforced = false
		}
	}
	if !enforced {
		lines = append(lines, "not enforced")
	}
	return lines
}
