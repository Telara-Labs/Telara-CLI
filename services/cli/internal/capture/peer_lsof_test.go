package capture

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestLsofPeer_PicksTheOtherProcessAndItsUID(t *testing.T) {
	out := "p10\ncnode\nn127.0.0.1:54000->127.0.0.1:18437\np99\nctelara\nn127.0.0.1:18437->127.0.0.1:54000\n"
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
	if _, err := parseLsofRecords("p10\nu501\n"); err == nil || !strings.Contains(err.Error(), "not p, c, or n") {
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
