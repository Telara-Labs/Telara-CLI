package capture

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestProtectedPrivateListenerRejectsOtherUnixSocket(t *testing.T) {
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	path := filepath.Join(t.TempDir(), "other.sock")
	if err := unix.Bind(fd, &unix.SockaddrUnix{Name: path}); err != nil {
		t.Fatal(err)
	}
	if err := unix.Listen(fd, 1); err != nil {
		t.Fatal(err)
	}
	if matched, _, err := protectedPrivateListenerFD(fd, uint32(os.Getuid())); err != nil || matched {
		t.Fatalf("unexpected private listener match %v: %v", matched, err)
	}
}

func TestProtectedListenerRequiresExactLoopbackTCPListener(t *testing.T) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	addr, err := unix.Getsockname(fd)
	if err != nil {
		t.Fatal(err)
	}
	port := addr.(*unix.SockaddrInet4).Port
	if matched, _, err := protectedListenerFD(fd, port); err != nil || matched {
		t.Fatalf("non-listener matched: %v, %v", matched, err)
	}
	if err := unix.Listen(fd, 4); err != nil {
		t.Fatal(err)
	}
	if matched, _, err := protectedListenerFD(fd, port); err != nil || !matched {
		t.Fatalf("listener mismatch: %v, %v", matched, err)
	}
	if matched, _, err := protectedListenerFD(fd, port+1); err != nil || matched {
		t.Fatalf("wrong port matched: %v, %v", matched, err)
	}
	if protectedLoopbackAddress(&unix.SockaddrInet4{Addr: [4]byte{0, 0, 0, 0}, Port: port}, port) {
		t.Fatal("accepted wildcard listener")
	}
	f, err := os.CreateTemp(t.TempDir(), "regular")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if matched, _, err := protectedListenerFD(int(f.Fd()), port); err != nil || matched {
		t.Fatalf("regular file matched: %v, %v", matched, err)
	}
}

func TestProtectedDescriptorNamesAreCanonical(t *testing.T) {
	for _, name := range []string{"0", "1", "100"} {
		if !protectedDescriptorName(name) {
			t.Fatalf("refused %q", name)
		}
	}
	for _, name := range []string{"", "01", "-1", "1/2", "abc"} {
		if protectedDescriptorName(name) {
			t.Fatalf("accepted %q", name)
		}
	}
}
