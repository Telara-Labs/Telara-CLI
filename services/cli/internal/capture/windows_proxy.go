package capture

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"unicode/utf16"
)

const (
	WindowsProxyRegistryPath = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	ProxySettingsIgnoredGap  = "apps that ignore proxy settings are not covered"

	windowsPolicyPath    = `SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings`
	windowsWinHTTPPath   = `SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections`
	windowsWinHTTP32Path = `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Internet Settings\Connections`
	windowsEnvPath       = `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`

	CaptureServiceName = "TelaraCapture"
	CaptureServiceSDDL = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"
)

const (
	windowsRegString uint32 = 1
	windowsRegExpand uint32 = 2
	windowsRegBinary uint32 = 3
	windowsRegDWORD  uint32 = 4
)

type WindowsProxyPush struct {
	RegistryPath  string
	ProxyEnable   uint32
	ProxyServer   string
	ProxyOverride string
	WinHTTPProxy  string
	Uncovered     string
}

// WindowsProxySettings builds the push for a loopback proxy. It writes nothing.
func WindowsProxySettings(host string, port int) (WindowsProxyPush, error) {
	if host != "127.0.0.1" {
		return WindowsProxyPush{}, fmt.Errorf("capture windows proxy host must be 127.0.0.1")
	}
	if port < 1 || port > 65535 {
		return WindowsProxyPush{}, fmt.Errorf("capture windows proxy port is invalid")
	}
	server := fmt.Sprintf("127.0.0.1:%d", port)
	return WindowsProxyPush{
		RegistryPath:  WindowsProxyRegistryPath,
		ProxyEnable:   1,
		ProxyServer:   server,
		ProxyOverride: "<local>",
		WinHTTPProxy:  server,
		Uncovered:     ProxySettingsIgnoredGap,
	}, nil
}

type windowsSetting struct {
	Path   string `json:"path"`
	Name   string `json:"name"`
	Exists bool   `json:"exists"`
	Type   uint32 `json:"type,omitempty"`
	Data   []byte `json:"data,omitempty"`
}

type windowsRegistry interface {
	Read(path, name string) (windowsSetting, error)
	Write(value windowsSetting) error
}

func windowsStringValue(path, name string, kind uint32, text string) windowsSetting {
	var data []byte
	for _, r := range utf16.Encode([]rune(text)) {
		data = binary.LittleEndian.AppendUint16(data, r)
	}
	return windowsSetting{Path: path, Name: name, Exists: true, Type: kind, Data: append(data, 0, 0)}
}

func windowsDWORDValue(path, name string, n uint32) windowsSetting {
	return windowsSetting{Path: path, Name: name, Exists: true, Type: windowsRegDWORD,
		Data: binary.LittleEndian.AppendUint32(nil, n)}
}

func winHTTPBlob(proxy, bypass string) []byte {
	const size, direct, named = 0x28, 1, 2
	var out []byte
	for _, n := range []uint32{size, 0, direct | named} {
		out = binary.LittleEndian.AppendUint32(out, n)
	}
	for _, text := range []string{proxy, bypass} {
		out = binary.LittleEndian.AppendUint32(out, uint32(len(text)))
		out = append(out, text...)
	}
	return out
}

func windowsProxyValues(push WindowsProxyPush, caFile string) []windowsSetting {
	url := "http://" + push.ProxyServer
	values := []windowsSetting{
		windowsDWORDValue(windowsPolicyPath, "ProxySettingsPerUser", 0),
		windowsDWORDValue(push.RegistryPath, "ProxyEnable", push.ProxyEnable),
		windowsStringValue(push.RegistryPath, "ProxyServer", windowsRegString, push.ProxyServer),
		windowsStringValue(push.RegistryPath, "ProxyOverride", windowsRegString, push.ProxyOverride),
		{Path: push.RegistryPath, Name: "AutoConfigURL"},
		{Path: windowsWinHTTPPath, Name: "WinHttpSettings", Exists: true, Type: windowsRegBinary, Data: winHTTPBlob(push.WinHTTPProxy, push.ProxyOverride)},
		{Path: windowsWinHTTP32Path, Name: "WinHttpSettings", Exists: true, Type: windowsRegBinary, Data: winHTTPBlob(push.WinHTTPProxy, push.ProxyOverride)},
		windowsStringValue(windowsEnvPath, "HTTP_PROXY", windowsRegExpand, url),
		windowsStringValue(windowsEnvPath, "HTTPS_PROXY", windowsRegExpand, url),
		windowsStringValue(windowsEnvPath, "NO_PROXY", windowsRegExpand, "localhost,127.0.0.1,::1"),
	}
	if caFile != "" {
		values = append(values, windowsStringValue(windowsEnvPath, "NODE_EXTRA_CA_CERTS", windowsRegExpand, caFile))
	}
	return values
}

type windowsProxyRecord struct {
	Previous []windowsSetting `json:"previous"`
}

func readWindowsProxyRecord(path string) (windowsProxyRecord, error) {
	var record windowsProxyRecord
	body, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return record, nil
	}
	if err != nil {
		return record, err
	}
	if err := json.Unmarshal(body, &record); err != nil {
		return record, fmt.Errorf("capture windows proxy record %s is not valid JSON: %w", path, err)
	}
	return record, nil
}

func applyWindowsProxy(registry windowsRegistry, recordPath string, values []windowsSetting) error {
	record, err := readWindowsProxyRecord(recordPath)
	if err != nil {
		return err
	}
	recorded := map[string]bool{}
	for _, value := range record.Previous {
		recorded[value.Path+"\x00"+value.Name] = true
	}
	for _, value := range values {
		if recorded[value.Path+"\x00"+value.Name] {
			continue
		}
		previous, err := registry.Read(value.Path, value.Name)
		if err != nil {
			return fmt.Errorf("read %s\\%s: %w", value.Path, value.Name, err)
		}
		if (value.Name == "AutoConfigURL" || value.Name == "ProxyServer" || value.Name == "HTTPS_PROXY") && previous.Exists {
			fmt.Fprintf(os.Stderr, "capture: replacing the configured %s; a network that needs it requires the capture profile's chain mode\n", value.Name)
		}
		record.Previous = append(record.Previous, previous)
	}
	body, err := json.Marshal(record)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(recordPath), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(recordPath, body, 0o600); err != nil {
		return err
	}
	for _, value := range values {
		if err := registry.Write(value); err != nil {
			return errors.Join(fmt.Errorf("write %s\\%s: %w", value.Path, value.Name, err), restoreWindowsProxy(registry, recordPath))
		}
	}
	return nil
}

func restoreWindowsProxy(registry windowsRegistry, recordPath string) error {
	record, err := readWindowsProxyRecord(recordPath)
	if err != nil {
		return err
	}
	var failed []error
	for _, value := range record.Previous {
		if err := registry.Write(value); err != nil {
			failed = append(failed, fmt.Errorf("restore %s\\%s: %w", value.Path, value.Name, err))
		}
	}
	if len(failed) > 0 {
		return errors.Join(failed...)
	}
	if err := os.Remove(recordPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
