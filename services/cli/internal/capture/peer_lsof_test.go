package capture

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
)

func TestLsofPeer_PicksTheOtherProcessAndItsUID(t *testing.T) {
	out := "p10\ncnode\nf5\nn127.0.0.1:54000->127.0.0.1:18437\np99\nctelara\nf7\nn127.0.0.1:18437->127.0.0.1:54000\n"
	recs, err := parseLsofRecords(out)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := peerPID(recs, 99)
	if err != nil || pid != 10 {
		t.Fatalf("pid %d %v", pid, err)
	}
	same := "p10\ncnode\nnone\np10\ncnode\nntwo\n"
	recs, err = parseLsofRecords(same)
	if err != nil {
		t.Fatal(err)
	}
	pid, err = peerPID(recs, 99)
	if err != nil || pid != 10 {
		t.Fatalf("repeated pid %d %v", pid, err)
	}
	uid, err := parsePSUID("  501\n")
	if err != nil || uid != 501 {
		t.Fatalf("uid %d %v", uid, err)
	}
}

func TestLsofPeer_RefusesAmbiguousOrBrokenOutput(t *testing.T) {
	for _, incomplete := range []string{"p10\ncnode\n", "p10\nnx\np11\n", "p10\nnx"} {
		if _, err := parseLsofRecords(incomplete); err == nil {
			t.Fatalf("accepted incomplete lsof output %q", incomplete)
		}
	}
	recs, err := parseLsofRecords("p10\nnx\np11\nny\n")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := peerPID(recs, 99); err == nil || !strings.Contains(err.Error(), "found 2 processes") {
		t.Fatal(err)
	}
	pid, err := peerPID(recs, 10)
	if err != nil || pid != 11 {
		t.Fatalf("the remaining process is 11, got %d %v", pid, err)
	}
	onlySelf, err := parseLsofRecords("p99\nctelara\nnlocal\n")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := peerPID(onlySelf, 99); err == nil || err.Error() != "capture peer was not found" {
		t.Fatal(err)
	}
	if _, err := parseLsofRecords("n127.0.0.1:1\n"); err == nil || err.Error() != "lsof name before pid" {
		t.Fatal(err)
	}
	if _, err := parseLsofRecords("p10\nu501\n"); err == nil || !strings.Contains(err.Error(), "not p, c, f, or n") {
		t.Fatal(err)
	}
	if _, err := parsePSUID("501 502"); err == nil || err.Error() != "capture peer uid is not one number" {
		t.Fatal(err)
	}
}

func TestLookupPeerUID_UsesLsofThenPSAndDoesNotGuess(t *testing.T) {
	var calls []string
	run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if name == "/usr/sbin/lsof" {
			return []byte("p10\ncnode\nn127.0.0.1:54000->127.0.0.1:18437\np99\nctelara\nn127.0.0.1:18437\n"), nil
		}
		if args[len(args)-1] != "10" {
			t.Fatalf("ps pid %v", args)
		}
		return []byte("501\n"), nil
	}
	uid, err := lookupPeerUID(context.Background(), 54000, 99, run)
	if err != nil || uid != 501 {
		t.Fatalf("uid %d %v", uid, err)
	}
	if len(calls) != 2 || !strings.Contains(calls[0], "/usr/sbin/lsof") || !strings.Contains(calls[0], "-Fpcn") || !strings.Contains(calls[0], "127.0.0.1:54000") {
		t.Fatal(calls)
	}
	if !strings.HasPrefix(calls[1], "/bin/ps ") {
		t.Fatal(calls[1])
	}
	boom := errors.New("exit 1")
	run = func(context.Context, string, ...string) ([]byte, error) { return nil, boom }
	if _, err := lookupPeerUID(context.Background(), 54000, 99, run); err == nil || !strings.Contains(err.Error(), "capture peer lookup failed") {
		t.Fatal(err)
	}
	if _, err := lookupPeerUID(context.Background(), 54000, 99, nil); err == nil || err.Error() != "capture peer lookup is not configured" {
		t.Fatal(err)
	}
}

func TestLookupPeerTupleReadsTheRealLsofOutput(t *testing.T) {
	if _, err := os.Stat("/usr/sbin/lsof"); err != nil {
		t.Skip("/usr/sbin/lsof is not on this system")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	accepted, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer accepted.Close()
	pid, uid, err := lookupPeerTuple(context.Background(), accepted.LocalAddr().(*net.TCPAddr), accepted.RemoteAddr().(*net.TCPAddr), 0, defaultPeerCommand)
	if err != nil || pid != os.Getpid() || uid != os.Getuid() {
		t.Fatalf("pid %d uid %d err %v", pid, uid, err)
	}
}

func TestLookupPeerTupleMatchesBothEndpoints(t *testing.T) {
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "/usr/sbin/lsof" {
			return []byte("p10\nn127.0.0.1:54000->127.0.0.1:18437\np11\nn127.0.0.1:54000->127.0.0.1:9999\n"), nil
		}
		return []byte("501\n"), nil
	}
	pid, uid, err := lookupPeerTuple(context.Background(), testTCP(18437), testTCP(54000), 99, run)
	if err != nil || pid != 10 || uid != 501 {
		t.Fatalf("pid %d uid %d err %v", pid, uid, err)
	}
	bad := func(context.Context, string, ...string) ([]byte, error) {
		return []byte("p10\nn127.0.0.1:54000\n"), nil
	}
	if _, _, err := lookupPeerTuple(context.Background(), testTCP(18437), testTCP(54000), 99, bad); err == nil {
		t.Fatal("accepted incomplete tuple")
	}
}

func TestLookupPeerTupleIPv6AndNonLoopback(t *testing.T) {
	for _, tc := range []struct{ local, remote, output, query string }{
		{"[::1]:18437", "[::1]:54000", "p10\nn[::1]:54000->[::1]:18437\n", "[::1]:54000"},
		{"[fe80::1%en0]:18437", "[fe80::2%en0]:54000", "p10\nn[fe80::2%en0]:54000->[fe80::1%en0]:18437\n", "[fe80::2%en0]:54000"},
		{"192.0.2.10:18437", "192.0.2.20:54000", "p10\nn192.0.2.20:54000->192.0.2.10:18437\n", "192.0.2.20:54000"},
	} {
		local, err := numericTCPEndpoint(tc.local)
		if err != nil {
			t.Fatal(err)
		}
		remote, err := numericTCPEndpoint(tc.remote)
		if err != nil {
			t.Fatal(err)
		}
		run := func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "/usr/sbin/lsof" {
				if !strings.Contains(strings.Join(args, " "), tc.query) {
					t.Fatalf("args %v", args)
				}
				return []byte(tc.output), nil
			}
			return []byte("501\n"), nil
		}
		pid, _, err := lookupPeerTuple(context.Background(), local, remote, 99, run)
		if err != nil || pid != 10 {
			t.Fatalf("pid %d err %v", pid, err)
		}
	}
}
