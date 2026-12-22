package capture

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	procInfoCallPIDInfo = 2
	procPIDPathInfo     = 11
	procPIDPathSize     = 4096
)

type darwinView struct{}

func hostProcessView() (processView, error) { return darwinView{}, nil }

func (darwinView) lineage(pid int) (int, uint64, error) {
	info, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return 0, 0, fmt.Errorf("capture process %d: %w", pid, err)
	}
	if int(info.Proc.P_pid) != pid {
		return 0, 0, fmt.Errorf("capture process %d is gone", pid)
	}
	started := uint64(info.Proc.P_starttime.Sec)*1_000_000 + uint64(info.Proc.P_starttime.Usec)
	return int(info.Eproc.Ppid), started, nil
}

func (darwinView) executable(pid int) (string, error) {
	buf := make([]byte, procPIDPathSize)
	_, _, errno := syscall.Syscall6(syscall.SYS_PROC_INFO, procInfoCallPIDInfo, uintptr(pid), procPIDPathInfo, 0,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if errno != 0 {
		return "", fmt.Errorf("capture process %d path: %w", pid, errno)
	}
	end := bytes.IndexByte(buf, 0)
	if end <= 0 || buf[0] != '/' {
		return "", fmt.Errorf("capture process %d has no path", pid)
	}
	return string(buf[:end]), nil
}

func (darwinView) command(pid int) ([]string, error) {
	raw, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil {
		return nil, fmt.Errorf("capture process %d command line: %w", pid, err)
	}
	return parseProcArgs(raw)
}

func (darwinView) isInit() bool { return true }

type signatureKey struct {
	path              string
	dev, ino, size    uint64
	modified, changed int64
}

var signatureCache sync.Map

func (darwinView) identify(_ int, path string) (codeIdentity, error) {
	key, err := executableKey(path)
	if err != nil {
		return codeIdentity{}, err
	}
	if cached, ok := signatureCache.Load(key); ok {
		return cached.(codeIdentity), nil
	}
	id, err := signExecutable(path)
	if err != nil {
		return codeIdentity{}, err
	}
	after, err := executableKey(path)
	if err != nil || key != after {
		return codeIdentity{}, fmt.Errorf("capture executable %s changed while identifying it", path)
	}
	signatureCache.Store(key, id)
	return id, nil
}

func executableKey(path string) (signatureKey, error) {
	var stat syscall.Stat_t
	if err := syscall.Stat(path, &stat); err != nil {
		return signatureKey{}, fmt.Errorf("capture executable %s: %w", path, err)
	}
	return signatureKey{
		path: path, dev: uint64(stat.Dev), ino: stat.Ino, size: uint64(stat.Size),
		modified: stat.Mtimespec.Nano(), changed: stat.Ctimespec.Nano(),
	}, nil
}

func codesign(path string, run peerCommand) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := run(ctx, "/usr/bin/codesign", "-d", "--verbose=2", path)
	if err != nil && !strings.Contains(string(out), "code object is not signed at all") {
		return "", fmt.Errorf("capture codesign failed: %w", err)
	}
	return string(out), nil
}

func signExecutable(path string) (codeIdentity, error) {
	return signExecutableWith(path, runPeerCommand)
}

func signExecutableWith(path string, run peerCommand) (codeIdentity, error) {
	text, err := codesign(path, run)
	if err != nil {
		return codeIdentity{}, err
	}
	signed := identityFromCodesign(text, "")
	if signed.Strength == "signed" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if _, err := run(ctx, "/usr/bin/codesign", "--verify", "--strict", path); err != nil {
			return codeIdentity{}, fmt.Errorf("capture signature verification failed: %w", err)
		}
	}
	if signed.Strength != "signed" {
		hash, err := hashFile(path)
		if err != nil {
			return codeIdentity{}, err
		}
		signed = identityFromCodesign(text, hash)
	}
	id := codeIdentity{
		Kind: signed.ProcessKind, Identity: signed.ProcessIdentity, Strength: signed.Strength,
		CodeID: codesignField(text, "Identifier"), Team: codesignTeam(text),
	}
	if i := strings.LastIndex(path, ".app/Contents/"); i >= 0 {
		bundle, err := codesign(path[:i+len(".app")], run)
		if err != nil {
			return codeIdentity{}, err
		}
		id.Bundle = codesignField(bundle, "Identifier")
	}
	return id, nil
}
