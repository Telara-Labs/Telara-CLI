package capture

import "testing"

func TestWindowsProxy_BuildsThePushAndAppliesNothing(t *testing.T) {
	push, err := WindowsProxySettings("127.0.0.1", 18437)
	if err != nil {
		t.Fatal(err)
	}
	if push.RegistryPath != `Software\Microsoft\Windows\CurrentVersion\Internet Settings` {
		t.Fatal(push.RegistryPath)
	}
	if push.ProxyEnable != 1 || push.ProxyServer != "127.0.0.1:18437" || push.WinHTTPProxy != "127.0.0.1:18437" {
		t.Fatalf("%+v", push)
	}
	if push.ProxyOverride != "<local>" {
		t.Fatal(push.ProxyOverride)
	}
	if push.Unverified != "whether Windows apps honor WinHTTP and registry proxy settings is unverified" {
		t.Fatal(push.Unverified)
	}
	if push.Uncovered != "apps that ignore proxy settings are not covered" {
		t.Fatal(push.Uncovered)
	}
	if err := ApplyWindowsProxy(push); err == nil || err.Error() != "capture windows proxy settings are pushed by Intune or GPO, not by this process" {
		t.Fatal(err)
	}
	if _, err := WindowsProxySettings("10.0.0.1", 18437); err == nil || err.Error() != "capture windows proxy host must be 127.0.0.1" {
		t.Fatal(err)
	}
	if _, err := WindowsProxySettings("127.0.0.1", 0); err == nil || err.Error() != "capture windows proxy port is invalid" {
		t.Fatal(err)
	}
}
