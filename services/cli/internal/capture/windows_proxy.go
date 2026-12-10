package capture

import "fmt"

// Windows proxy settings are data an administrator pushes with Intune or GPO.
// This process does not write the registry and does not run netsh.
// Whether an app honors the settings is unverified. That is the spike.
const (
	WindowsProxyRegistryPath = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	WindowsProxyUnverified   = "whether Windows apps honor WinHTTP and registry proxy settings is unverified"
	ProxySettingsIgnoredGap  = "apps that ignore proxy settings are not covered"
)

// WindowsProxyPush is the WinHTTP value and the Internet Settings values.
// ProxyOverride keeps loopback off the proxy. It is not a bypass of policy.
type WindowsProxyPush struct {
	RegistryPath  string
	ProxyEnable   uint32
	ProxyServer   string
	ProxyOverride string
	WinHTTPProxy  string
	Unverified    string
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
		Unverified:    WindowsProxyUnverified,
		Uncovered:     ProxySettingsIgnoredGap,
	}, nil
}

// ApplyWindowsProxy refuses. Intune or GPO writes these settings. This process does not.
func ApplyWindowsProxy(WindowsProxyPush) error {
	return fmt.Errorf("capture windows proxy settings are pushed by Intune or GPO, not by this process")
}
