package capture

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func fairOwnerListener(t *testing.T) *net.UnixListener {
	t.Helper()
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(t.TempDir(), "owner.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	return listener
}

func dialFairOwner(t *testing.T, listener *net.UnixListener) *net.UnixConn {
	t.Helper()
	conn, err := net.DialUnix("unix", nil, listener.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func dialFairOwnerReady(t *testing.T, listener *net.UnixListener) *net.UnixConn {
	t.Helper()
	conn := dialFairOwner(t, listener)
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var challenge [1]byte
	if _, err := io.ReadFull(conn, challenge[:]); err != nil || challenge[0] != 0x52 {
		t.Fatalf("readiness challenge %x: %v", challenge, err)
	}
	_ = conn.SetReadDeadline(time.Time{})
	return conn
}

func TestProtectedSchedulerPreservesCapacityAcrossUsers(t *testing.T) {
	listener := fairOwnerListener(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan uint32, 4)
	release := make(chan struct{})
	defer close(release)
	scheduler := newProtectedOwnerScheduler(func(ctx context.Context, _ *net.UnixConn, uid uint32) error {
		started <- uid
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	submit := func(uid uint32) {
		_ = dialFairOwner(t, listener)
		server, err := listener.AcceptUnix()
		if err != nil {
			t.Fatal(err)
		}
		if err := scheduler.submit(ctx, server, uid); err != nil {
			server.Close()
			t.Fatal(err)
		}
	}
	for i := 0; i < ownerMaxConnectionsPerUID; i++ {
		submit(1001)
		select {
		case uid := <-started:
			if uid != 1001 {
				t.Fatalf("started UID %d", uid)
			}
		case <-time.After(time.Second):
			t.Fatal("worker did not start")
		}
	}
	submit(1001)
	submit(1002)
	select {
	case uid := <-started:
		if uid != 1002 {
			t.Fatalf("saturated user ran before another user: %d", uid)
		}
	case <-time.After(time.Second):
		t.Fatal("other user did not progress")
	}
}

func TestAdmissionDisplacesIdleConnectionFromSamePinnedClient(t *testing.T) {
	first, second, other := &net.UnixConn{}, &net.UnixConn{}, &net.UnixConn{}
	now := time.Now()
	s := &ownerAdmission{
		authPeers: map[*net.UnixConn]*ownerPeerProcess{
			first:  {uid: 1000, pid: 10},
			second: {uid: 1000, pid: 10},
			other:  {uid: 1000, pid: 11},
		},
		authIdle: map[*net.UnixConn]time.Time{
			other:  now.Add(-3 * time.Second),
			first:  now.Add(-2 * time.Second),
			second: now.Add(-time.Second),
		},
	}
	if got := s.oldestClientIdleLocked(ownerAdmissionClient{uid: 1000, pid: 10}); got != first {
		t.Fatal("admission displaced another client's connection")
	}
}

func TestFairOwnerIdleSamePrincipalDoesNotOccupyWorkers(t *testing.T) {
	listener := fairOwnerListener(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serveFairOwnerEvidence(ctx, listener, func(context.Context, *net.UnixConn) (string, error) { return "same", nil }, func(_ context.Context, conn *net.UnixConn) error {
			var b [1]byte
			if _, err := conn.Read(b[:]); err != nil {
				return err
			}
			return json.NewEncoder(conn).Encode(ownerEvidenceResponse{Ready: true})
		}, nil)
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	_ = dialFairOwnerReady(t, listener)
	_ = dialFairOwnerReady(t, listener)
	ready := dialFairOwnerReady(t, listener)
	_ = ready.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := ready.Write([]byte{1, 0}); err != nil {
		t.Fatal(err)
	}
	var response ownerEvidenceResponse
	if err := json.NewDecoder(ready).Decode(&response); err != nil || !response.Ready {
		t.Fatalf("ready peer: %+v, %v", response, err)
	}
}

func TestFairOwnerDisplacesIdleSameUIDAtAdmissionLimit(t *testing.T) {
	listener := fairOwnerListener(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serveFairOwnerEvidence(ctx, listener, func(context.Context, *net.UnixConn) (string, error) { return "same", nil }, func(_ context.Context, conn *net.UnixConn) error {
			var b [1]byte
			if _, err := conn.Read(b[:]); err != nil {
				return err
			}
			return json.NewEncoder(conn).Encode(ownerEvidenceResponse{Ready: true})
		}, nil)
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	idle := make([]*net.UnixConn, 0, ownerMaxQueuedPerPrincipal)
	for i := 0; i < ownerMaxQueuedPerPrincipal; i++ {
		idle = append(idle, dialFairOwnerReady(t, listener))
	}
	ready := dialFairOwnerReady(t, listener)
	_ = ready.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := ready.Write([]byte{1, 0}); err != nil {
		t.Fatal(err)
	}
	var response ownerEvidenceResponse
	if err := json.NewDecoder(ready).Decode(&response); err != nil || !response.Ready {
		t.Fatalf("ready response %+v: %v", response, err)
	}
	_ = idle[0].SetDeadline(time.Now().Add(2 * time.Second))
	var refused ownerEvidenceResponse
	if err := json.NewDecoder(idle[0]).Decode(&refused); err != nil || refused.Error == "" {
		t.Fatalf("displaced peer %+v: %v", refused, err)
	}
}

func TestFairOwnerRefusesUnverifiedPrincipal(t *testing.T) {
	listener := fairOwnerListener(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	called := make(chan struct{}, 1)
	go func() {
		done <- serveFairOwnerEvidence(ctx, listener, func(context.Context, *net.UnixConn) (string, error) { return "", fmt.Errorf("unverified") }, func(context.Context, *net.UnixConn) error { called <- struct{}{}; return nil }, nil)
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	conn := dialFairOwnerReady(t, listener)
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	if _, err := conn.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	var response ownerEvidenceResponse
	if err := json.NewDecoder(conn).Decode(&response); err != nil || response.Error == "" {
		t.Fatalf("refusal %+v: %v", response, err)
	}
	select {
	case <-called:
		t.Fatal("unverified peer reached worker")
	default:
	}
}

func TestPublicOwnerSocketRejectsEvidenceAndStillServesReadiness(t *testing.T) {
	listener := fairOwnerListener(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serveFairOwnerEvidence(ctx, listener, refusePublicOwnerEvidence,
			func(context.Context, *net.UnixConn) error {
				return fmt.Errorf("public evidence reached the worker")
			},
			func(_ context.Context, conn *net.UnixConn) error {
				return json.NewEncoder(conn).Encode(ownerEvidenceResponse{Ready: true})
			})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	for i := 0; i < ownerMaxConnections*2; i++ {
		conn := dialFairOwnerReady(t, listener)
		if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		var response ownerEvidenceResponse
		if err := json.NewDecoder(conn).Decode(&response); err != nil || response.Error == "" {
			t.Fatalf("public evidence response %+v: %v", response, err)
		}
		conn.Close()
	}
	ready := dialFairOwnerReady(t, listener)
	if err := ready.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := ready.Write([]byte{0, 0, 80}); err != nil {
		t.Fatal(err)
	}
	if err := ready.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	var response ownerEvidenceResponse
	if err := json.NewDecoder(ready).Decode(&response); err != nil || !response.Ready {
		t.Fatalf("readiness response %+v: %v", response, err)
	}
}

func TestReadinessRejectsPassedSocketMessageSender(t *testing.T) {
	if len(os.Args) > 0 && os.Args[len(os.Args)-1] == "passed-readiness-sender" {
		file := os.NewFile(3, "passed-readiness-socket")
		if _, err := file.Write([]byte{0}); err != nil {
			os.Exit(2)
		}
		os.Exit(0)
	}
	listener := fairOwnerListener(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serveFairOwnerEvidence(ctx, listener, refusePublicOwnerEvidence,
			func(context.Context, *net.UnixConn) error { return nil },
			func(context.Context, *net.UnixConn) error {
				t.Error("passed socket sender reached readiness")
				return nil
			})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	conn := dialFairOwnerReady(t, listener)
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	file, err := conn.File()
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestReadinessRejectsPassedSocketMessageSender$", "--", "passed-readiness-sender")
	cmd.ExtraFiles = []*os.File{file}
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sender: %v: %s", err, output)
	}
	var response ownerEvidenceResponse
	if err := json.NewDecoder(conn).Decode(&response); err != nil || response.Error == "" {
		t.Fatalf("passed sender response %+v: %v", response, err)
	}
}

func TestReadinessRejectsPassedSocketForPortBytes(t *testing.T) {
	if len(os.Args) > 0 && os.Args[len(os.Args)-1] == "passed-port-sender" {
		file := os.NewFile(3, "passed-readiness-socket")
		if _, err := file.Write([]byte{0, 80}); err != nil {
			os.Exit(2)
		}
		os.Exit(0)
	}
	listener := fairOwnerListener(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serveFairOwnerEvidence(ctx, listener, refusePublicOwnerEvidence,
			func(context.Context, *net.UnixConn) error { return nil },
			func(context.Context, *net.UnixConn) error {
				t.Error("passed port sender reached readiness")
				return nil
			})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	conn := dialFairOwnerReady(t, listener)
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	file, err := conn.File()
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestReadinessRejectsPassedSocketForPortBytes$", "--", "passed-port-sender")
	cmd.ExtraFiles = []*os.File{file}
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sender: %v: %s", err, output)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	var response ownerEvidenceResponse
	if err := json.NewDecoder(conn).Decode(&response); err != nil || response.Error == "" {
		t.Fatalf("passed port response %+v: %v", response, err)
	}
}

func TestReadinessRejectsDataQueuedBeforeChallenge(t *testing.T) {
	listener := fairOwnerListener(t)
	conn := dialFairOwner(t, listener)
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte{0, 0, 80}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serveFairOwnerEvidence(ctx, listener, refusePublicOwnerEvidence,
			func(context.Context, *net.UnixConn) error { return nil },
			func(context.Context, *net.UnixConn) error {
				t.Error("prequeued request reached readiness")
				return nil
			})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	var response ownerEvidenceResponse
	if err := json.NewDecoder(conn).Decode(&response); err != nil || response.Error == "" {
		t.Fatalf("prequeued response %+v: %v", response, err)
	}
}

func TestReadinessSocketRefusesAnotherUID(t *testing.T) {
	listener := fairOwnerListener(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	expected := uint32(os.Getuid()) + 1
	if expected == 0 {
		t.Skip("cannot construct a distinct non-root UID")
	}
	go func() {
		done <- serveFairOwnerEvidence(ctx, listener, func(context.Context, *net.UnixConn) (string, error) { return "", nil }, func(context.Context, *net.UnixConn) error { return nil }, func(context.Context, *net.UnixConn) error { t.Error("cross-user readiness reached worker"); return nil }, expected)
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	conn := dialFairOwner(t, listener)
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	var response ownerEvidenceResponse
	if err := json.NewDecoder(conn).Decode(&response); err != nil || !strings.Contains(response.Error, "user mismatch") {
		t.Fatalf("response %+v: %v", response, err)
	}
}

func TestFairOwnerRefusesSameProcessAuthenticationSaturation(t *testing.T) {
	listener := fairOwnerListener(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	var calls atomic.Int64
	go func() {
		done <- serveFairOwnerEvidence(ctx, listener, func(context.Context, *net.UnixConn) (string, error) {
			if calls.Add(1) <= 2 {
				started <- struct{}{}
				<-release
				return "", fmt.Errorf("identity unavailable")
			}
			return "protected-user", nil
		}, func(_ context.Context, conn *net.UnixConn) error {
			var b [1]byte
			if _, err := conn.Read(b[:]); err != nil {
				return err
			}
			return json.NewEncoder(conn).Encode(ownerEvidenceResponse{Ready: true})
		}, nil)
	}()
	defer func() {
		close(release)
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	for i := 0; i < 2; i++ {
		conn := dialFairOwnerReady(t, listener)
		if _, err := conn.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("blocked authentication did not start")
		}
	}
	second := dialFairOwner(t, listener)
	_ = second.SetDeadline(time.Now().Add(2 * time.Second))
	var response ownerEvidenceResponse
	if err := json.NewDecoder(second).Decode(&response); err != nil || !strings.Contains(response.Error, "capacity") {
		t.Fatalf("second response %+v: %v", response, err)
	}
}

func TestFairOwnerGlobalWorkersScheduleQueuedPrincipal(t *testing.T) {
	listener := fairOwnerListener(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	started := make(chan struct{}, ownerMaxConnections+1)
	release := make(chan struct{}, ownerMaxConnections+1)
	var sequence atomic.Int64
	go func() {
		done <- serveFairOwnerEvidence(ctx, listener, func(context.Context, *net.UnixConn) (string, error) {
			return fmt.Sprintf("principal-%d", sequence.Add(1)), nil
		}, func(_ context.Context, conn *net.UnixConn) error {
			var b [1]byte
			if _, err := conn.Read(b[:]); err != nil {
				return err
			}
			started <- struct{}{}
			select {
			case <-release:
				return json.NewEncoder(conn).Encode(ownerEvidenceResponse{Ready: true})
			case <-ctx.Done():
				return ctx.Err()
			}
		}, nil)
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	for i := 0; i < ownerMaxConnections; i++ {
		conn := dialFairOwnerReady(t, listener)
		if _, err := conn.Write([]byte{1, 0}); err != nil {
			t.Fatal(err)
		}
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatalf("worker %d not started", i)
		}
	}
	queued := dialFairOwnerReady(t, listener)
	if _, err := queued.Write([]byte{1, 0}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
		t.Fatal("worker started over global limit")
	case <-time.After(50 * time.Millisecond):
	}
	release <- struct{}{}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("queued principal did not progress after capacity returned")
	}
}
