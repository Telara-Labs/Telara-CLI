package capture

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const protectedCaptureBinary = "/usr/local/libexec/telara-capture-owner"

func verifyOwnerServicePeer(peer *ownerPeerProcess) error {
	if peer == nil || peer.uid == 0 {
		return fmt.Errorf("protected capture service requires a non-root user")
	}
	if err := peer.validate(); err != nil {
		return err
	}
	proc := filepath.Join("/proc", strconv.Itoa(peer.pid))
	status, err := os.ReadFile(filepath.Join(proc, "status"))
	if err != nil {
		return fmt.Errorf("capture service status unavailable: %w", err)
	}
	if err := protectedCaptureStatus(string(status), peer.uid); err != nil {
		return err
	}
	ptrace, err := os.ReadFile("/proc/sys/kernel/yama/ptrace_scope")
	if err != nil || !protectedPtraceScope(string(ptrace)) {
		return fmt.Errorf("protected capture service requires restricted same-user tracing")
	}
	for _, name := range []string{"pid", "user", "net", "cgroup"} {
		var current, target unix.Stat_t
		if err := unix.Stat(filepath.Join("/proc/self/ns", name), &current); err != nil {
			return fmt.Errorf("capture service %s namespace unavailable: %w", name, err)
		}
		if err := unix.Stat(filepath.Join(proc, "ns", name), &target); err != nil || current.Dev != target.Dev || current.Ino != target.Ino {
			return fmt.Errorf("capture service %s namespace mismatch", name)
		}
	}
	group, err := os.ReadFile(filepath.Join(proc, "cgroup"))
	if err != nil {
		return fmt.Errorf("capture service cgroup unavailable: %w", err)
	}
	serviceDir, err := protectedCaptureGroupPath(peer.uid)
	if err != nil {
		return err
	}
	if err := protectedCaptureCgroupPath(string(group), serviceDir); err != nil {
		return err
	}
	cgroupRoot := "/sys/fs/cgroup"
	var fs unix.Statfs_t
	if err := unix.Statfs(cgroupRoot, &fs); err != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return fmt.Errorf("capture service requires host cgroup v2")
	}
	for _, path := range []string{cgroupRoot, filepath.Join(cgroupRoot, "system.slice"), serviceDir, filepath.Join(serviceDir, "cgroup.procs"), "/", "/usr", "/usr/local", "/usr/local/libexec", protectedCaptureBinary} {
		if err := protectedRootOwnedPath(path); err != nil {
			return err
		}
	}
	installed, err := os.Stat(protectedCaptureBinary)
	if err != nil || !installed.Mode().IsRegular() {
		return fmt.Errorf("protected capture executable unavailable")
	}
	exe, err := os.Stat(filepath.Join(proc, "exe"))
	if err != nil || !os.SameFile(installed, exe) {
		return fmt.Errorf("capture service executable does not match protected binary")
	}
	args, err := os.ReadFile(filepath.Join(proc, "cmdline"))
	sandbox, valid := protectedCaptureCommand(string(args), peer.uid)
	if err != nil || !valid {
		return fmt.Errorf("capture service command does not match protected unit")
	}
	if sandbox {
		for _, path := range []string{"/etc", "/etc/telara", protectedSandboxConfigPath(peer.uid)} {
			if err := protectedRootOwnedPath(path); err != nil {
				return err
			}
		}
		info, err := os.Stat(protectedSandboxConfigPath(peer.uid))
		if err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("protected sandbox config is unavailable")
		}
	}
	if err := peer.validate(); err != nil {
		return err
	}
	status, err = os.ReadFile(filepath.Join(proc, "status"))
	if err != nil {
		return fmt.Errorf("capture service status unavailable: %w", err)
	}
	if err := protectedCaptureStatus(string(status), peer.uid); err != nil {
		return err
	}
	return nil
}

func protectedSandboxConfigPath(uid uint32) string {
	return fmt.Sprintf("/etc/telara/capture-sandbox-%d.json", uid)
}

func protectedCaptureCommand(args string, uid uint32) (bool, bool) {
	prefix := protectedCaptureBinary + "\x00capture\x00run\x00"
	if args == prefix {
		return false, true
	}
	if uid != 0 && args == prefix+"--config-file\x00"+protectedSandboxConfigPath(uid)+"\x00" {
		return true, true
	}
	return false, false
}

func protectedCaptureStatus(status string, uid uint32) error {
	fields := make(map[string][]string)
	for _, line := range strings.Split(status, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok || (key != "Uid" && key != "NoNewPrivs" && key != "CapEff" && key != "CapPrm" && key != "CapInh" && key != "CapAmb" && key != "TracerPid") {
			continue
		}
		if _, exists := fields[key]; exists {
			return fmt.Errorf("capture service status has duplicate %s", key)
		}
		fields[key] = strings.Fields(value)
	}
	uids := fields["Uid"]
	if len(uids) != 4 {
		return fmt.Errorf("capture service user identity incomplete")
	}
	for _, value := range uids {
		if value != strconv.FormatUint(uint64(uid), 10) {
			return fmt.Errorf("capture service user identity mismatch")
		}
	}
	if len(fields["NoNewPrivs"]) != 1 || fields["NoNewPrivs"][0] != "1" || len(fields["TracerPid"]) != 1 || fields["TracerPid"][0] != "0" {
		return fmt.Errorf("capture service process restrictions unavailable")
	}
	for _, name := range []string{"CapEff", "CapPrm", "CapInh", "CapAmb"} {
		values := fields[name]
		if len(values) != 1 {
			return fmt.Errorf("capture service %s unavailable", name)
		}
		caps, err := strconv.ParseUint(values[0], 16, 64)
		if err != nil || caps != 0 {
			return fmt.Errorf("capture service must have no %s capabilities", name)
		}
	}
	return nil
}

func protectedPtraceScope(raw string) bool {
	return raw == "2" || raw == "2\n" || raw == "3" || raw == "3\n"
}

func protectedCaptureCgroup(raw string, uid uint32) error {
	return protectedCaptureCgroupPath(raw, filepath.Join("/sys/fs/cgroup/system.slice", fmt.Sprintf("telara-capture-user@%d.service", uid)))
}

func protectedCaptureCgroupPath(raw, path string) error {
	rel, err := filepath.Rel("/sys/fs/cgroup", path)
	if err != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return fmt.Errorf("capture service cgroup path is invalid")
	}
	want := "0::/" + rel
	if strings.TrimSuffix(raw, "\n") != want {
		return fmt.Errorf("capture service cgroup is not the protected per-user unit")
	}
	return nil
}

func protectedRootOwnedPath(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("protected capture path %s unavailable: %w", path, err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("protected capture path %s is not root controlled", path)
	}
	return nil
}
