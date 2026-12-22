package listeners

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	sshMarker  = "# Managed by telara connect. Removed by telara disconnect.\n"
	sshInclude = "Include telara/*.conf\n"
)

type SSHEntry struct {
	Name         string
	Hosts        []string
	ProxyCommand string
	Port         int
}

func sshWord(value string) bool {
	return value != "" && !strings.ContainsAny(value, " \t\r\n\"'#*?!,")
}

func hostPatterns(config string) []string {
	var out []string
	for _, line := range strings.Split(config, "\n") {
		fields := strings.Fields(strings.ReplaceAll(line, "=", " "))
		if len(fields) > 1 && strings.EqualFold(fields[0], "host") {
			out = append(out, fields[1:]...)
		}
	}
	return out
}

func AddSSHHost(dir string, e SSHEntry) error {
	if !sshWord(e.Name) || strings.ContainsAny(e.Name, `/\`) {
		return fmt.Errorf("%q cannot name an ssh configuration file", e.Name)
	}
	if len(e.Hosts) == 0 {
		return errors.New("name at least one host")
	}
	for _, h := range e.Hosts {
		if !sshWord(h) {
			return fmt.Errorf("%q is not a host name", h)
		}
	}
	if strings.ContainsAny(e.ProxyCommand, "\r\n") {
		return errors.New("the proxy command must be one line")
	}
	configPath := filepath.Join(dir, "config")
	config, err := os.ReadFile(configPath)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for _, existing := range hostPatterns(string(config)) {
		if slices.ContainsFunc(e.Hosts, func(h string) bool { return strings.EqualFold(h, existing) }) {
			return fmt.Errorf("%s already configures host %q; it is not overwritten", configPath, existing)
		}
	}
	managed := filepath.Join(dir, "telara", e.Name+".conf")
	if old, err := os.ReadFile(managed); err == nil && !strings.HasPrefix(string(old), sshMarker) {
		return fmt.Errorf("%s was not written by telara; it is not overwritten", managed)
	}
	block := sshMarker + "Host " + strings.Join(e.Hosts, " ") + "\n"
	if e.Port != 0 {
		block += fmt.Sprintf("    Port %d\n", e.Port)
	}
	block += "    ProxyCommand " + e.ProxyCommand + " %h %p\n" +
		"    ForwardAgent no\n" +
		"    ControlMaster no\n"
	if err := replaceFile(managed, []byte(block)); err != nil {
		return err
	}
	if strings.Contains(string(config), sshInclude) {
		return nil
	}
	return replaceFile(configPath, append([]byte(sshInclude), config...))
}

func RemoveSSHHost(dir, name string) error {
	managed := filepath.Join(dir, "telara", name+".conf")
	old, err := os.ReadFile(managed)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !strings.HasPrefix(string(old), sshMarker) {
		return fmt.Errorf("%s was not written by telara; it is left in place", managed)
	}
	if err := os.Remove(managed); err != nil {
		return err
	}
	left, err := filepath.Glob(filepath.Join(dir, "telara", "*.conf"))
	if err != nil || len(left) > 0 {
		return err
	}
	configPath := filepath.Join(dir, "config")
	config, err := os.ReadFile(configPath)
	if err != nil {
		return err
	}
	return replaceFile(configPath, []byte(strings.Replace(string(config), sshInclude, "", 1)))
}
