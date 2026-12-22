package capture

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestState_FileModeIs0600(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "capture", "state.json")
	want := State{Port: 18437, PID: 4121, StartedAt: time.Unix(1_700_000_000, 0).UTC(), Version: "0.9.0"}
	if err := writeStateFile(path, want); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}
	dirInfo, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %o", dirInfo.Mode().Perm())
	}
	got, err := readStateFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Port != want.Port || got.PID != want.PID || got.Version != want.Version {
		t.Fatalf("%+v", got)
	}
}

func TestListen_BindsLoopbackAndRefusesATakenPort(t *testing.T) {
	first, err := listenCapture(0)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	addr, ok := first.Addr().(*net.TCPAddr)
	if !ok || !addr.IP.IsLoopback() || addr.Port == 0 {
		t.Fatalf("%v", first.Addr())
	}
	second, err := listenCapture(addr.Port)
	if second != nil {
		second.Close()
		t.Fatal("a taken port was bound again")
	}
	want := fmt.Sprintf("port %d is in use; run telara capture install to choose a new one", addr.Port)
	if err == nil || err.Error() != want {
		t.Fatalf("%v", err)
	}
}

func TestAdmitPeer_ClosesAnotherUser(t *testing.T) {
	closeConn, unreported := admitPeer(20, 501, nil, FailClosed)
	if !closeConn || unreported {
		t.Fatalf("close %v unreported %v", closeConn, unreported)
	}
	closeConn, unreported = admitPeer(501, 501, nil, FailClosed)
	if closeConn || unreported {
		t.Fatalf("same user close %v unreported %v", closeConn, unreported)
	}
}

func TestAdmitPeer_UnattributableAlwaysRefused(t *testing.T) {
	closeConn, unreported := admitPeer(0, 501, errors.New("lookup"), FailClosed)
	if !closeConn || unreported {
		t.Fatalf("closed %v %v", closeConn, unreported)
	}
	closeConn, unreported = admitPeer(0, 501, errors.New("lookup"), FailOpen)
	if !closeConn || unreported {
		t.Fatalf("refused %v %v", closeConn, unreported)
	}
}
