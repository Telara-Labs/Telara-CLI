package capture

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type fakeRegistry map[string]windowsSetting

func (f fakeRegistry) Read(path, name string) (windowsSetting, error) {
	if value, ok := f[path+"|"+name]; ok {
		return value, nil
	}
	return windowsSetting{Path: path, Name: name}, nil
}

func (f fakeRegistry) Write(value windowsSetting) error {
	key := value.Path + "|" + value.Name
	if !value.Exists {
		delete(f, key)
		return nil
	}
	f[key] = value
	return nil
}

func TestWindowsProxyApplyRestore(t *testing.T) {
	push, err := WindowsProxySettings("127.0.0.1", 18437)
	if err != nil {
		t.Fatal(err)
	}
	earlier := windowsStringValue(push.RegistryPath, "AutoConfigURL", windowsRegString, "http://pac.corp/proxy.pac")
	registry := fakeRegistry{earlier.Path + "|" + earlier.Name: earlier}
	before := map[string]windowsSetting{earlier.Path + "|" + earlier.Name: earlier}
	record := filepath.Join(t.TempDir(), "windows-proxy.json")

	for range 2 {
		if err := applyWindowsProxy(registry, record, windowsProxyValues(push, `C:\ProgramData\Telara\capture-root.pem`)); err != nil {
			t.Fatal(err)
		}
	}
	if _, pac := registry[earlier.Path+"|AutoConfigURL"]; pac {
		t.Fatal("the automatic configuration script still overrides the proxy")
	}
	blob := registry[windowsWinHTTPPath+"|WinHttpSettings"].Data
	if !strings.Contains(string(blob), "127.0.0.1:18437") {
		t.Fatalf("%x", blob)
	}
	if _, ok := registry[windowsEnvPath+"|HTTPS_PROXY"]; !ok {
		t.Fatal("no proxy environment")
	}
	if err := restoreWindowsProxy(registry, record); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(map[string]windowsSetting(registry), before) {
		t.Fatalf("restored %+v", registry)
	}
	if err := restoreWindowsProxy(registry, record); err != nil {
		t.Fatal(err)
	}
	if _, err := WindowsProxySettings("10.0.0.1", 18437); err == nil {
		t.Fatal("accepted a remote proxy")
	}
}

func TestServiceStopRequiresAdmin(t *testing.T) {
	for _, ace := range strings.Split(strings.TrimPrefix(CaptureServiceSDDL, "D:"), ")") {
		fields := strings.Split(strings.TrimPrefix(ace, "("), ";")
		if len(fields) != 6 {
			continue
		}
		rights, who := fields[2], fields[5]
		var granted []string
		for i := 0; i+1 < len(rights); i += 2 {
			granted = append(granted, rights[i:i+2])
		}
		for _, right := range granted {
			switch right {
			case "WP", "DC", "SD", "WD", "WO":
				if who != "SY" && who != "BA" {
					t.Fatalf("%s is granted %s", who, right)
				}
			}
		}
	}
}
