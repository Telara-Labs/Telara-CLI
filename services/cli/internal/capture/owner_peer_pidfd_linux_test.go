package capture

import (
	"bufio"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestOwnerMessageIdentityIsKernelBound(t *testing.T) {
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(t.TempDir(), "owner-message.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialUnix("unix", nil, listener.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	raw, err := server.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var optionErr error
	if err := raw.Control(func(fd uintptr) {
		optionErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PASSPIDFD, 1)
		if optionErr == nil {
			optionErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PASSCRED, 1)
		}
	}); err != nil {
		t.Fatal(err)
	}
	if errors.Is(optionErr, unix.ENOPROTOOPT) || errors.Is(optionErr, unix.EINVAL) {
		t.Skipf("kernel lacks message pidfds: %v", optionErr)
	}
	if optionErr != nil {
		t.Fatal(optionErr)
	}
	if _, err := client.Write([]byte{42}); err != nil {
		t.Fatal(err)
	}
	marker, peer, err := readOwnerMessagePeer(server)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.close()
	if marker != 42 || peer.pid != os.Getpid() || peer.uid != uint32(os.Getuid()) {
		t.Fatalf("marker %d peer %+v", marker, peer)
	}
}

func TestOwnerMessageIdentityRejectsPassedDescriptors(t *testing.T) {
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(t.TempDir(), "owner-rights.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialUnix("unix", nil, listener.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	raw, err := server.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var optionErr error
	if err := raw.Control(func(fd uintptr) {
		optionErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PASSPIDFD, 1)
		if optionErr == nil {
			optionErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PASSCRED, 1)
		}
	}); err != nil {
		t.Fatal(err)
	}
	if errors.Is(optionErr, unix.ENOPROTOOPT) || errors.Is(optionErr, unix.EINVAL) {
		t.Skipf("kernel lacks message pidfds: %v", optionErr)
	}
	if optionErr != nil {
		t.Fatal(optionErr)
	}
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, _, err := client.WriteMsgUnix([]byte{1}, unix.UnixRights(int(f.Fd())), nil); err != nil {
		t.Fatal(err)
	}
	_, peer, err := readOwnerMessagePeer(server)
	if peer != nil {
		peer.close()
		t.Fatal("accepted descriptor-bearing identity message")
	}
	if err == nil {
		t.Fatal("accepted descriptor-bearing identity message")
	}
}

func TestOwnerPeerReferenceBindsActualUnixPeer(t *testing.T) {
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(t.TempDir(), "owner.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialUnix("unix", nil, listener.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	peer, err := pinOwnerPeer(server)
	if errors.Is(err, unix.ENOPROTOOPT) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP) {
		t.Skipf("kernel lacks socket-bound pidfd: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	if peer.pid != os.Getpid() || peer.uid != uint32(os.Getuid()) {
		t.Fatalf("peer pid %d uid %d", peer.pid, peer.uid)
	}
	if err := peer.validate(); err != nil {
		t.Fatal(err)
	}
	if err := peer.close(); err != nil {
		t.Fatal(err)
	}
	if err := peer.validate(); err == nil {
		t.Fatal("closed peer reference remained valid")
	}
}

func TestUnprotectedSameUIDPeerIsRefused(t *testing.T) {
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(t.TempDir(), "owner.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialUnix("unix", nil, listener.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	peer, err := pinOwnerPeer(server)
	if errors.Is(err, unix.ENOPROTOOPT) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	defer peer.close()
	if err := verifyOwnerServicePeer(peer); err == nil {
		t.Fatal("ordinary same-UID peer was accepted as protected capture service")
	}
}

func TestOwnerPeerReferenceDetectsExitedProcess(t *testing.T) {
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(t.TempDir(), "owner.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	child := exec.Command(os.Args[0], "-test.run=^TestOwnerAdmissionPeerProcess$", "--", "owner-admission="+listener.Addr().String())
	stdin, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = child.Process.Kill(); _, _ = child.Process.Wait() }()
	_ = listener.SetDeadline(time.Now().Add(3 * time.Second))
	server, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if line, err := bufio.NewReader(stdout).ReadString('\n'); err != nil || line != "connected\n" {
		t.Fatalf("peer readiness %q: %v", line, err)
	}
	peer, err := pinOwnerPeer(server)
	if errors.Is(err, unix.ENOPROTOOPT) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP) {
		t.Skipf("kernel lacks socket-bound pidfd: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer peer.close()
	if peer.pid != child.Process.Pid {
		t.Fatalf("pinned PID %d, child %d", peer.pid, child.Process.Pid)
	}
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := child.Wait(); err == nil {
		t.Fatal("terminated child succeeded")
	}
	if err := peer.validate(); err == nil {
		t.Fatal("exited peer remained valid")
	}
}

func TestOwnerPeerFDInfoRequiresOnePositivePID(t *testing.T) {
	if pid, err := ownerPIDFromFDInfo("flags:\t02\nPid:\t42\nNSpid:\t42\n"); err != nil || pid != 42 {
		t.Fatalf("pid %d: %v", pid, err)
	}
	for _, value := range []string{"", "Pid:\t-1\n", "Pid:\t0\n", "Pid:\t4\nPid:\t5\n", "Pid:\t4 5\n"} {
		if _, err := ownerPIDFromFDInfo(value); err == nil {
			t.Fatalf("accepted %q", value)
		}
	}
}
