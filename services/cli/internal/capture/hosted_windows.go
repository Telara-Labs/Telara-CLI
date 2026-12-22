//go:build windows

package capture

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/capture/ca"
)

var hosted struct {
	mu      sync.Mutex
	service bool
	port    int
}

func programDataDir() string {
	base := os.Getenv("ProgramData")
	if base == "" {
		base = `C:\ProgramData`
	}
	return filepath.Join(base, "Telara")
}

func windowsProxyRecordPath() string {
	return filepath.Join(programDataDir(), "capture-proxy-restore.json")
}

type captureService struct {
	ctx context.Context
	run func(context.Context) error
	err error
}

func (s *captureService) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.run(ctx) }()
	accepts := svc.AcceptStop | svc.AcceptShutdown
	status <- svc.Status{State: svc.Running, Accepts: accepts}
	for {
		select {
		case s.err = <-done:
			s.err = errors.Join(s.err, RestoreWindowsProxy())
			status <- svc.Status{State: svc.StopPending}
			if s.err != nil {
				return true, 1
			}
			return false, 0
		case request := <-requests:
			switch request.Cmd {
			case svc.Interrogate:
				status <- request.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				s.err = errors.Join(<-done, RestoreWindowsProxy())
				if errors.Is(s.err, context.Canceled) {
					s.err = nil
				}
				return false, 0
			}
		}
	}
}

func runHosted(ctx context.Context, run func(context.Context) error) error {
	isService, err := svc.IsWindowsService()
	if err != nil || !isService {
		if err != nil {
			return fmt.Errorf("capture cannot tell whether it runs as a service: %w", err)
		}
		return run(ctx)
	}
	if err := os.MkdirAll(programDataDir(), 0o755); err != nil {
		return err
	}
	file, err := os.OpenFile(filepath.Join(programDataDir(), "capture.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer file.Close()
	os.Stderr = file
	log.SetOutput(RedactingWriter(file))
	hosted.mu.Lock()
	hosted.service = true
	hosted.mu.Unlock()
	service := &captureService{ctx: ctx, run: run}
	if err := svc.Run(CaptureServiceName, service); err != nil {
		return err
	}
	return service.err
}

func hostServing(port int) error {
	hosted.mu.Lock()
	hosted.port = port
	hosted.mu.Unlock()
	return hostEnrolled()
}

func hostEnrolled() error {
	hosted.mu.Lock()
	defer hosted.mu.Unlock()
	if !hosted.service || hosted.port == 0 {
		return nil
	}
	push, err := WindowsProxySettings("127.0.0.1", hosted.port)
	if err != nil {
		return err
	}
	caFile := ""
	dir, err := deviceCADir()
	if err != nil {
		return err
	}
	rootPEM, err := os.ReadFile(filepath.Join(dir, "root.pem"))
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return err
	default:
		root, err := parseCertPEM(rootPEM)
		if err != nil {
			return err
		}
		if err := ca.InstallRoot(root); err != nil {
			return err
		}
		caFile = filepath.Join(programDataDir(), "capture-root.pem")
		if err := os.MkdirAll(programDataDir(), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(caFile, rootPEM, 0o644); err != nil {
			return err
		}
	}
	return applyWindowsProxy(machineRegistry{}, windowsProxyRecordPath(), windowsProxyValues(push, caFile))
}

func RestoreWindowsProxy() error {
	if err := restoreWindowsProxy(machineRegistry{}, windowsProxyRecordPath()); err != nil {
		return err
	}
	return notifyEnvironment()
}

func RemoveWindowsSettings() error {
	if err := RestoreWindowsProxy(); err != nil {
		return err
	}
	dir, err := deviceCADir()
	if err != nil {
		return err
	}
	rootPEM, err := os.ReadFile(filepath.Join(dir, "root.pem"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	root, err := parseCertPEM(rootPEM)
	if err != nil {
		return err
	}
	if err := ca.RemoveRoot(root); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(programDataDir(), "capture-root.pem")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func notifyEnvironment() error {
	name, err := windows.UTF16PtrFromString("Environment")
	if err != nil {
		return err
	}
	const broadcast, settingChange, abortIfHung = 0xffff, 0x001a, 0x0002
	send := windows.NewLazySystemDLL("user32.dll").NewProc("SendMessageTimeoutW")
	_, _, _ = send.Call(broadcast, settingChange, 0, uintptr(unsafe.Pointer(name)), abortIfHung, 5000, 0)
	return nil
}

type machineRegistry struct{}

func (machineRegistry) Read(path, name string) (windowsSetting, error) {
	value := windowsSetting{Path: path, Name: name}
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if errors.Is(err, registry.ErrNotExist) {
		return value, nil
	}
	if err != nil {
		return value, err
	}
	defer key.Close()
	size, kind, err := key.GetValue(name, nil)
	if errors.Is(err, registry.ErrNotExist) {
		return value, nil
	}
	if err != nil {
		return value, err
	}
	data := make([]byte, size)
	read, kind, err := key.GetValue(name, data)
	if err != nil {
		return value, err
	}
	value.Exists, value.Type, value.Data = true, kind, data[:read]
	return value, nil
}

func (machineRegistry) Write(value windowsSetting) error {
	key, _, err := registry.CreateKey(registry.LOCAL_MACHINE, value.Path, registry.SET_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return err
	}
	defer key.Close()
	if !value.Exists {
		if err := key.DeleteValue(value.Name); err != nil && !errors.Is(err, registry.ErrNotExist) {
			return err
		}
		return nil
	}
	name, err := windows.UTF16PtrFromString(value.Name)
	if err != nil {
		return err
	}
	var data *byte
	if len(value.Data) > 0 {
		data = &value.Data[0]
	}
	set := windows.NewLazySystemDLL("advapi32.dll").NewProc("RegSetValueExW")
	status, _, _ := set.Call(uintptr(key), uintptr(unsafe.Pointer(name)), 0, uintptr(value.Type), uintptr(unsafe.Pointer(data)), uintptr(len(value.Data)))
	if status != 0 {
		return windows.Errno(status)
	}
	return nil
}
