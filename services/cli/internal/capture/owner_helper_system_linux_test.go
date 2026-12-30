package capture

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestRootSandboxOwnerWorkerRealSocket(t *testing.T) {
	if len(os.Args) > 0 && os.Args[len(os.Args)-1] == "root-sandbox-owner-child" {
		if err := RunRootSandboxOwnerWorker(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		t.Skip("root is required")
	}
	if err := ownerVisibilityPreflight(); err != nil {
		t.Skipf("host process visibility unavailable: %v", err)
	}
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialTCP("tcp", nil, listener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	accepted, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer accepted.Close()
	file, err := accepted.File()
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := requireSocketNetworkNamespace(int(file.Fd())); err != nil {
		t.Skipf("socket namespace evidence unavailable: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), ownerRequestDeadline)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRootSandboxOwnerWorkerRealSocket$", "--", "root-sandbox-owner-child")
	cmd.ExtraFiles = []*os.File{file}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	body, err := cmd.Output()
	if err != nil {
		t.Fatalf("root owner worker: %v: %s", err, stderr.String())
	}
	uid, caller, err := decodeRootSandboxEvidence(body)
	if err != nil || uid != 0 || !caller.Reported {
		t.Fatalf("uid %d caller %+v: %v", uid, caller, err)
	}
}

func TestStandaloneRecoveryRemovesEmptyPendingCgroup(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root is required")
	}
	root := "/sys/fs/cgroup/system.slice"
	var fs unix.Statfs_t
	if err := unix.Statfs(root, &fs); err != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		t.Skip("host cgroup v2 system slice unavailable")
	}
	if err := protectedRootOwnedPath(root); err != nil {
		t.Skipf("protected cgroup parent unavailable: %v", err)
	}
	runDir := t.TempDir()
	lease, err := acquireStandaloneLeaseAt(runDir, 1000)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.file.Close()
	lease.state.GroupName = fmt.Sprintf("telara-capture-sandbox-1000-%032x", os.Getpid())
	group := filepath.Join(root, lease.state.GroupName)
	if err := lease.beginResource(group, &lease.state.GroupPending); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(group, 0700); err != nil {
		if os.IsPermission(err) || errors.Is(err, syscall.EROFS) {
			t.Skipf("cannot create a host cgroup: %v", err)
		}
		t.Fatal(err)
	}
	defer os.Remove(group)
	if err := recoverStandaloneLeaseAt(lease, runDir, root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(group); !os.IsNotExist(err) {
		t.Fatalf("pending cgroup remains: %v", err)
	}
}

func TestStandaloneCaptureSocketLifecycle(t *testing.T) {
	args := os.Args
	if len(args) > 0 && strings.HasPrefix(args[len(args)-1], "standalone-socket=") {
		path := strings.TrimPrefix(args[len(args)-1], "standalone-socket=")
		listener, err := listenStandaloneCaptureSocket(path, 0600)
		if err != nil {
			t.Fatal(err)
		}
		info, err := os.Lstat(path)
		if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0600 {
			t.Fatalf("socket permissions %v: %v", info, err)
		}
		if _, err := listenStandaloneCaptureSocket(path, 0600); err == nil {
			t.Fatal("replaced active socket")
		}
		if err := listener.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("socket remained after close: %v", err)
		}
		return
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "private.sock")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestStandaloneCaptureSocketLifecycle$", "--", "standalone-socket="+path)
	if body, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("standalone socket lifecycle: %v: %s", err, body)
	}
}

func TestGlobalOwnerSlotPersistsInChild(t *testing.T) {
	if len(os.Args) > 0 && os.Args[len(os.Args)-1] == "owner-global-slot-child" {
		if _, err := unix.FcntlInt(3, unix.F_GETFD, 0); err != nil {
			t.Fatal(err)
		}
		fmt.Println("ready")
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("root ownership is required")
	}
	root := t.TempDir()
	slot, err := acquireGlobalOwnerSlotAt(root, "evidence")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestGlobalOwnerSlotPersistsInChild$", "--", "owner-global-slot-child")
	cmd.ExtraFiles = []*os.File{slot}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		stdin.Close()
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || line != "ready\n" {
		t.Fatalf("worker readiness %q: %v", line, err)
	}
	if err := slot.Close(); err != nil {
		t.Fatal(err)
	}
	var others []*os.File
	defer func() {
		for _, file := range others {
			file.Close()
		}
	}()
	for i := 1; i < ownerMaxConnections; i++ {
		file, err := acquireGlobalOwnerSlotAt(root, "evidence")
		if err != nil {
			t.Fatalf("slot %d: %v", i, err)
		}
		others = append(others, file)
	}
	if _, err := acquireGlobalOwnerSlotAt(root, "evidence"); err == nil {
		t.Fatal("child-held slot was released with parent descriptor")
	}
	if err := stdin.Close(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	replacement, err := acquireGlobalOwnerSlotAt(root, "evidence")
	if err != nil {
		t.Fatalf("reaped worker slot was not released: %v", err)
	}
	replacement.Close()
}

func TestFairOwnerSlotsAcrossProcesses(t *testing.T) {
	if len(os.Args) > 0 && strings.HasPrefix(os.Args[len(os.Args)-1], "fair-owner-root=") {
		root := strings.TrimPrefix(os.Args[len(os.Args)-1], "fair-owner-root=")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		slot, err := acquireFairOwnerSlotAt(ctx, root, "evidence")
		if err != nil {
			t.Fatal(err)
		}
		defer slot.Close()
		fmt.Println("acquired")
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("root ownership is required")
	}
	root := t.TempDir()
	requireFairOwnerAdmission(t, root)
	var slots []*os.File
	defer func() {
		for _, slot := range slots {
			if slot != nil {
				slot.Close()
			}
		}
	}()
	for i := 0; i < ownerMaxConnections; i++ {
		slot, err := acquireGlobalOwnerSlotAt(root, "evidence")
		if err != nil {
			t.Fatal(err)
		}
		slots = append(slots, slot)
	}
	type waiter struct {
		cmd    *exec.Cmd
		input  io.WriteCloser
		output io.ReadCloser
		waited bool
	}
	var waiters []*waiter
	defer func() {
		for _, w := range waiters {
			if !w.waited {
				_ = w.input.Close()
				_ = w.cmd.Process.Kill()
				_ = w.cmd.Wait()
			}
		}
	}()
	start := func() *waiter {
		cmd := exec.Command(os.Args[0], "-test.run=^TestFairOwnerSlotsAcrossProcesses$", "--", "fair-owner-root="+root)
		input, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		output, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		w := &waiter{cmd: cmd, input: input, output: output}
		waiters = append(waiters, w)
		return w
	}
	waitTickets := func(want int) {
		dir := filepath.Join(root, "telara-capture-owner-evidence-slots")
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			count := 0
			for _, entry := range entries {
				if strings.HasPrefix(entry.Name(), "q-") {
					count++
				}
			}
			if count == want {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("queue never reached %d tickets", want)
	}
	first := start()
	waitTickets(1)
	second := start()
	waitTickets(2)
	slots[0].Close()
	slots[0] = nil
	line, err := bufio.NewReader(first.output).ReadString('\n')
	if err != nil || line != "acquired\n" {
		t.Fatalf("first waiter %q: %v", line, err)
	}
	secondReady := make(chan string, 1)
	go func() { line, _ := bufio.NewReader(second.output).ReadString('\n'); secondReady <- line }()
	select {
	case line := <-secondReady:
		t.Fatalf("second waiter acquired too early: %q", line)
	case <-time.After(100 * time.Millisecond):
	}
	first.input.Close()
	if err := first.cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	first.waited = true
	select {
	case line := <-secondReady:
		if line != "acquired\n" {
			t.Fatalf("second waiter output %q", line)
		}
	case <-time.After(time.Second):
		t.Fatal("second waiter did not progress")
	}
	second.input.Close()
	if err := second.cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	second.waited = true
}

func TestStandaloneSandboxRealSupervision(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root is required")
	}
	if err := ownerVisibilityPreflight(); err != nil {
		t.Skipf("host process visibility unavailable: %v", err)
	}
	initName, err := os.ReadFile("/proc/1/comm")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(initName)) == "systemd" {
		t.Skip("requires a non-systemd host")
	}
	account, err := user.Lookup("telara-capture-test")
	if err != nil {
		var missing user.UnknownUserError
		if errors.As(err, &missing) {
			t.Skip("dedicated telara-capture-test account is not installed")
		}
		t.Fatal(err)
	}
	uid, err := strconv.ParseUint(account.Uid, 10, 32)
	if err != nil || uid == 0 {
		t.Fatal("dedicated capture test UID is invalid")
	}
	gid, err := strconv.ParseUint(account.Gid, 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	configPath := protectedSandboxConfigPath(uint32(uid))
	if _, err := os.Lstat(configPath); os.IsNotExist(err) {
		t.Skip("dedicated protected sandbox profile is not installed")
	} else if err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadSandboxConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(protectedCaptureBinary); os.IsNotExist(err) {
		t.Skip("protected capture binary is not installed")
	} else if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{standaloneOwnerSocketPath(uint32(uid)), fmt.Sprintf("/run/telara-capture-user-%d.sock", uid), fmt.Sprintf("/sys/fs/cgroup/system.slice/telara-capture-user@%d.service", uid)} {
		if _, err := os.Lstat(path); err == nil {
			t.Skipf("dedicated capture path is already in use: %s", path)
		} else if !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	exe, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("/tmp", "capture-standalone-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	probe := filepath.Join(dir, "probe")
	if err := os.WriteFile(probe, exe, 0755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(protectedCaptureBinary, "capture", "sandbox-supervise", account.Uid)
	cmd.Env = []string{}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	wait := make(chan error, 1)
	go func() { wait <- cmd.Wait() }()
	exited := false
	defer func() {
		if !exited {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			<-wait
		}
	}()
	deadline := time.Now().Add(30 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		select {
		case err := <-wait:
			exited = true
			t.Fatalf("supervisor exited before readiness: %v: %s", err, stderr.String())
		default:
		}
		probeCtx, stop := context.WithTimeout(context.Background(), 2*time.Second)
		p := exec.CommandContext(probeCtx, probe, "-test.run=^TestProtectedServiceLiveReadiness$", "--", "owner-live-probe="+strconv.Itoa(cfg.ListenPort))
		p.Env = []string{}
		p.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
		err := p.Run()
		stop()
		if err == nil {
			ready = true
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("stop supervisor: %v", err)
	}
	err = <-wait
	exited = true
	if !ready {
		t.Fatalf("standalone sandbox never became ready: %v: %s", err, stderr.String())
	}
}

func TestStandaloneSandboxRealMultiuserSupervision(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root is required")
	}
	if err := ownerVisibilityPreflight(); err != nil {
		t.Skipf("host process visibility unavailable: %v", err)
	}
	initName, err := os.ReadFile("/proc/1/comm")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(initName)) == "systemd" {
		t.Skip("requires a non-systemd host")
	}
	if _, err := os.Lstat(protectedCaptureBinary); os.IsNotExist(err) {
		t.Skip("protected capture binary is not installed")
	} else if err != nil {
		t.Fatal(err)
	}
	type fixture struct {
		account  *user.User
		uid, gid uint32
		port     int
	}
	var fixtures []fixture
	ports := map[int]bool{}
	for _, name := range []string{"telara-capture-test", "telara-capture-test-2"} {
		account, err := user.Lookup(name)
		if err != nil {
			var missing user.UnknownUserError
			if errors.As(err, &missing) {
				t.Skipf("dedicated account %s is not installed", name)
			}
			t.Fatal(err)
		}
		uid, err := strconv.ParseUint(account.Uid, 10, 32)
		if err != nil || uid == 0 {
			t.Fatalf("invalid UID for %s", name)
		}
		gid, err := strconv.ParseUint(account.Gid, 10, 32)
		if err != nil {
			t.Fatal(err)
		}
		path := protectedSandboxConfigPath(uint32(uid))
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			t.Skipf("dedicated profile is not installed: %s", path)
		} else if err != nil {
			t.Fatal(err)
		}
		cfg, err := LoadSandboxConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		if ports[cfg.ListenPort] {
			t.Fatal("dedicated profiles must use different loopback ports")
		}
		ports[cfg.ListenPort] = true
		for _, path := range []string{standaloneOwnerSocketPath(uint32(uid)), fmt.Sprintf("/run/telara-capture-user-%d.sock", uid), fmt.Sprintf("/sys/fs/cgroup/system.slice/telara-capture-user@%d.service", uid)} {
			if _, err := os.Lstat(path); err == nil {
				t.Skipf("dedicated capture path is in use: %s", path)
			} else if !os.IsNotExist(err) {
				t.Fatal(err)
			}
		}
		fixtures = append(fixtures, fixture{account: account, uid: uint32(uid), gid: uint32(gid), port: cfg.ListenPort})
	}
	exe, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("/tmp", "capture-multiuser-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	probe := filepath.Join(dir, "probe")
	if err := os.WriteFile(probe, exe, 0755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(protectedCaptureBinary, "capture", "sandbox-supervise", fixtures[0].account.Uid, fixtures[1].account.Uid)
	cmd.Env = []string{}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	wait := make(chan error, 1)
	go func() { wait <- cmd.Wait() }()
	exited := false
	defer func() {
		if !exited {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			<-wait
		}
	}()
	for _, f := range fixtures {
		ready := false
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			select {
			case err := <-wait:
				exited = true
				t.Fatalf("supervisor exited before readiness: %v: %s", err, stderr.String())
			default:
			}
			probeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			p := exec.CommandContext(probeCtx, probe, "-test.run=^TestProtectedServiceLiveReadiness$", "--", "owner-live-probe="+strconv.Itoa(f.port))
			p.Env = []string{}
			p.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: f.uid, Gid: f.gid}}
			err := p.Run()
			cancel()
			if err == nil {
				ready = true
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		if !ready {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			err := <-wait
			exited = true
			t.Fatalf("user %d never became ready: %v: %s", f.uid, err, stderr.String())
		}
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	err = <-wait
	exited = true
	if err != nil {
		t.Fatalf("supervisor shutdown: %v: %s", err, stderr.String())
	}
	for _, f := range fixtures {
		for _, path := range []string{standaloneOwnerSocketPath(f.uid), fmt.Sprintf("/run/telara-capture-user-%d.sock", f.uid), fmt.Sprintf("/sys/fs/cgroup/system.slice/telara-capture-user@%d.service", f.uid)} {
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatalf("capture path remains after shutdown %s: %v", path, err)
			}
		}
	}
	type runningSupervisor struct {
		cmd    *exec.Cmd
		wait   chan error
		exited bool
		stderr strings.Builder
	}
	processes := make([]*runningSupervisor, 0, len(fixtures))
	defer func() {
		for _, process := range processes {
			if !process.exited {
				_ = process.cmd.Process.Signal(syscall.SIGTERM)
				<-process.wait
				process.exited = true
			}
		}
	}()
	for _, f := range fixtures {
		process := &runningSupervisor{cmd: exec.Command(protectedCaptureBinary, "capture", "sandbox-supervise", f.account.Uid), wait: make(chan error, 1)}
		process.cmd.Env = []string{}
		process.cmd.Stderr = &process.stderr
		if err := process.cmd.Start(); err != nil {
			t.Fatal(err)
		}
		processes = append(processes, process)
		go func(p *runningSupervisor) { p.wait <- p.cmd.Wait() }(process)
	}
	probeUser := func(f fixture) error {
		probeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		p := exec.CommandContext(probeCtx, probe, "-test.run=^TestProtectedServiceLiveReadiness$", "--", "owner-live-probe="+strconv.Itoa(f.port))
		p.Env = []string{}
		p.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: f.uid, Gid: f.gid}}
		return p.Run()
	}
	for i, f := range fixtures {
		ready := false
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			select {
			case err := <-processes[i].wait:
				processes[i].exited = true
				t.Fatalf("independent supervisor %d exited: %v: %s", f.uid, err, processes[i].stderr.String())
			default:
			}
			if err := probeUser(f); err == nil {
				ready = true
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		if !ready {
			t.Fatalf("independent supervisor %d never became ready", f.uid)
		}
	}
	if err := processes[0].cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := <-processes[0].wait; err != nil {
		processes[0].exited = true
		t.Fatal(err)
	}
	processes[0].exited = true
	if err := probeUser(fixtures[1]); err != nil {
		t.Fatalf("stopping one supervisor affected the other: %v", err)
	}
	if err := processes[1].cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := <-processes[1].wait; err != nil {
		processes[1].exited = true
		t.Fatal(err)
	}
	processes[1].exited = true
}

func TestProtectedServiceLiveReadiness(t *testing.T) {
	args := os.Args
	if len(args) > 0 && strings.HasPrefix(args[len(args)-1], "owner-live-probe=") {
		port, err := strconv.ParseUint(strings.TrimPrefix(args[len(args)-1], "owner-live-probe="), 10, 16)
		if err != nil || port == 0 {
			t.Fatal("invalid probe port")
		}
		path, err := ownerReadinessSocketPath(uint32(os.Getuid()))
		if err != nil {
			t.Fatal(err)
		}
		conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(ownerRequestDeadline))
		peer, err := ownerPeerCredentials(conn)
		if err != nil || peer.Uid != 0 {
			t.Fatalf("helper peer is not root: %v", err)
		}
		var request [3]byte
		binary.BigEndian.PutUint16(request[1:], uint16(port))
		if n, err := conn.Write(request[:]); err != nil || n != len(request) {
			t.Fatalf("probe write %d: %v", n, err)
		}
		if err := conn.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		var result ownerEvidenceResponse
		if err := json.NewDecoder(conn).Decode(&result); err != nil || !result.Ready || result.Error != "" {
			t.Fatalf("probe response %+v: %v", result, err)
		}
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("requires root to exercise protected per-user service")
	}
	if err := ownerVisibilityPreflight(); err != nil {
		t.Skipf("protected helper preflight unavailable: %v", err)
	}
	entries, err := os.ReadDir("/sys/fs/cgroup/system.slice")
	if os.IsNotExist(err) {
		t.Skip("no protected capture service cgroups")
	}
	if err != nil {
		t.Fatal(err)
	}
	var groups []string
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "telara-capture-user@") && strings.HasSuffix(entry.Name(), ".service") {
			if !entry.IsDir() {
				t.Fatalf("protected service cgroup is not a directory: %s", entry.Name())
			}
			groups = append(groups, filepath.Join("/sys/fs/cgroup/system.slice", entry.Name()))
		}
	}
	if len(groups) == 0 {
		t.Skip("no protected capture service is installed and running")
	}
	exeBytes, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("/tmp", "capture-readiness-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	probeExe := filepath.Join(dir, "probe")
	if err := os.WriteFile(probeExe, exeBytes, 0755); err != nil {
		t.Fatal(err)
	}
	for _, group := range groups {
		name := filepath.Base(group)
		uidText := strings.TrimSuffix(strings.TrimPrefix(name, "telara-capture-user@"), ".service")
		uid, err := strconv.ParseUint(uidText, 10, 32)
		if err != nil || uid == 0 || strconv.FormatUint(uid, 10) != uidText {
			t.Fatalf("malformed protected service %q", name)
		}
		account, err := user.LookupId(uidText)
		if err != nil {
			t.Fatal(err)
		}
		gid, err := strconv.ParseUint(account.Gid, 10, 32)
		if err != nil {
			t.Fatal(err)
		}
		state, err := readStateFile(filepath.Join(account.HomeDir, ".telara", "capture", "state.json"))
		if err != nil {
			t.Fatal(err)
		}
		if state.Port <= 0 || state.Port > 65535 {
			t.Fatalf("protected service %s has invalid port", name)
		}
		cmd := exec.Command(probeExe, "-test.run=^TestProtectedServiceLiveReadiness$", "--", "owner-live-probe="+strconv.Itoa(state.Port))
		cmd.Env = []string{}
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("protected service %s readiness: %v\n%s", name, err, output)
		}
	}
}

func TestOwnerAdmissionPeerProcess(t *testing.T) {
	args := os.Args
	if len(args) < 2 || !strings.HasPrefix(args[len(args)-1], "owner-admission=") {
		return
	}
	conn, err := net.Dial("unix", strings.TrimPrefix(args[len(args)-1], "owner-admission="))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Println("connected")
	_, _ = io.Copy(io.Discard, os.Stdin)
}

func TestOwnerAdmissionGlobalSaturationRealUIDs(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to create peers with distinct real UIDs")
	}
	dir, err := os.MkdirTemp("/tmp", "owner-capacity-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	exe, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	peerExe := filepath.Join(dir, "peer")
	if err := os.WriteFile(peerExe, exe, 0755); err != nil {
		t.Fatal(err)
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "owner.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(listener.Addr().String(), 0777); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	started := make(chan struct{}, ownerMaxConnections)
	go func() {
		done <- serveOwnerEvidence(ctx, listener, func(c *net.UnixConn) error {
			started <- struct{}{}
			var b [1]byte
			_, err := c.Read(b[:])
			return err
		})
	}()
	var peers []*exec.Cmd
	defer func() {
		cancel()
		<-done
		for _, peer := range peers {
			_ = peer.Process.Kill()
			_ = peer.Wait()
		}
	}()
	for i := 0; i < ownerMaxConnections; i++ {
		uid := uint32(20000 + i/ownerMaxConnectionsPerUID)
		cmd := exec.Command(peerExe, "-test.run=^TestOwnerAdmissionPeerProcess$", "--", "owner-admission="+listener.Addr().String())
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		stdin, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		defer stdin.Close()
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		peers = append(peers, cmd)
		ready := make(chan string, 1)
		go func() { line, _ := bufio.NewReader(out).ReadString('\n'); ready <- line }()
		select {
		case line := <-ready:
			if line != "connected\n" {
				t.Fatalf("peer %d: %q", i, line)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("peer %d did not connect", i)
		}
		select {
		case <-started:
		case <-time.After(3 * time.Second):
			t.Fatalf("peer %d not admitted", i)
		}
	}
	extra, err := net.DialUnix("unix", nil, listener.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer extra.Close()
	_ = extra.SetDeadline(time.Now().Add(time.Second))
	var response ownerEvidenceResponse
	if err := json.NewDecoder(extra).Decode(&response); err != nil || response.Error == "" {
		t.Fatalf("saturation response %+v: %v", response, err)
	}
}

func TestOwnerEvidencePeerProcess(t *testing.T) {
	args := os.Args
	if len(args) < 2 || !strings.HasPrefix(args[len(args)-1], "owner-peer=") {
		return
	}
	conn, err := net.Dial("tcp", strings.TrimPrefix(args[len(args)-1], "owner-peer="))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Println("owner-peer-ready")
	_, _ = io.Copy(io.Discard, os.Stdin)
}

func TestOwnerEvidenceRealSocketTransfer(t *testing.T) {
	if err := ownerVisibilityPreflight(); err != nil {
		t.Skipf("host owner-evidence preflight unavailable: %v", err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("/tmp", "capture-owner-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	peerExe := filepath.Join(dir, "peer-test")
	if err := os.WriteFile(peerExe, body, 0755); err != nil {
		t.Fatal(err)
	}
	t.Run("readiness probe", func(t *testing.T) {
		path := filepath.Join(dir, "probe.sock")
		server, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		result := make(chan error, 1)
		go func() {
			c, err := server.AcceptUnix()
			if err != nil {
				result <- err
				return
			}
			defer c.Close()
			result <- handleOwnerEvidence(c)
		}()
		client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		client.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := client.Write([]byte{0}); err != nil {
			t.Fatal(err)
		}
		var response ownerEvidenceResponse
		if err := json.NewDecoder(client).Decode(&response); err != nil || !response.Ready {
			t.Fatalf("response %+v error %v", response, err)
		}
		if err := <-result; err != nil {
			t.Fatal(err)
		}
	})
	t.Run("readiness refuses lost service proof", func(t *testing.T) {
		path := filepath.Join(dir, "untrusted.sock")
		listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		result := make(chan error, 1)
		go func() {
			c, err := listener.AcceptUnix()
			if err != nil {
				result <- err
				return
			}
			defer c.Close()
			result <- handleOwnerEvidenceWithProof(context.Background(), c, func() error { return fmt.Errorf("service proof lost") })
		}()
		client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		if _, err := client.Write([]byte{0}); err != nil {
			t.Fatal(err)
		}
		if err := <-result; err == nil || !strings.Contains(err.Error(), "service proof lost") {
			t.Fatalf("proof error = %v", err)
		}
	})
	for _, tc := range []struct {
		name  string
		uid   uint32
		allow bool
	}{{"same user", 0, true}, {"other user", 65534, false}} {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			child := exec.Command(peerExe, "-test.run=^TestOwnerEvidencePeerProcess$", "--", "owner-peer="+listener.Addr().String())
			if tc.uid != 0 {
				child.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: tc.uid, Gid: tc.uid}}
			}
			stdin, err := child.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			stdout, err := child.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := child.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { stdin.Close(); child.Wait() }()
			if err := listener.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
				t.Fatal(err)
			}
			accepted, err := listener.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			defer accepted.Close()
			if line, err := bufio.NewReader(stdout).ReadString('\n'); err != nil || strings.TrimSpace(line) != "owner-peer-ready" {
				t.Fatalf("child readiness %q: %v", line, err)
			}
			unixPath := filepath.Join(dir, tc.name+".sock")
			server, err := net.ListenUnix("unix", &net.UnixAddr{Name: unixPath, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			result := make(chan error, 1)
			go func() {
				c, err := server.AcceptUnix()
				if err != nil {
					result <- err
					return
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(10 * time.Second))
				result <- handleOwnerEvidence(c)
			}()
			client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: unixPath, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			client.SetDeadline(time.Now().Add(10 * time.Second))
			file, err := accepted.File()
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			if _, _, err := client.WriteMsgUnix([]byte{1}, unix.UnixRights(int(file.Fd())), nil); err != nil {
				t.Fatal(err)
			}
			if err := client.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if tc.allow {
				var response ownerEvidenceResponse
				if err := json.NewDecoder(client).Decode(&response); err != nil || response.Caller == nil || !response.Caller.Reported {
					t.Fatalf("response %+v: %v", response, err)
				}
			}
			err = <-result
			if tc.allow && err != nil {
				t.Fatal(err)
			}
			if !tc.allow && (err == nil || !strings.Contains(err.Error(), "not the connection owner")) {
				t.Fatalf("cross-user request: %v", err)
			}
		})
	}
}
