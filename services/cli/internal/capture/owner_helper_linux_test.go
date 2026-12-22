package capture

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProtectedCaptureStoppedStateRequiresCompleteDisabledStatus(t *testing.T) {
	if err := protectedCaptureStoppedState("LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n"); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{
		"", "LoadState=loaded\nActiveState=active\nUnitFileState=disabled\n",
		"LoadState=loaded\nActiveState=inactive\nUnitFileState=enabled\n",
		"LoadState=not-found\nActiveState=inactive\nUnitFileState=disabled\n",
		"LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\nActiveState=inactive\n",
		"LoadState=loaded\nActiveState=inactive\n",
	} {
		if err := protectedCaptureStoppedState(value); err == nil {
			t.Fatalf("accepted %q", value)
		}
	}
}

func TestProtectedRestartSnapshotsAllActiveUnits(t *testing.T) {
	pattern := "telara-capture-user@*.service"
	body := []byte(`[{"unit":"telara-capture-user@11.service","active":"active"},{"unit":"telara-capture-user@12.service","active":"inactive"},{"unit":"telara-capture-user@13.service","active":"active"}]`)
	units, err := activeProtectedUnitNames(body, pattern)
	if err != nil || len(units) != 2 || units[0] != "telara-capture-user@11.service" || units[1] != "telara-capture-user@13.service" {
		t.Fatalf("active units %v: %v", units, err)
	}
	for _, invalid := range []string{
		`null`, `[{"unit":"telara-capture-user@01.service","active":"active"}]`,
		`[{"unit":"telara-capture-user@11.service","active":"deactivating"}]`,
		`[{"unit":"telara-capture-user@11.service","active":"active"},{"unit":"telara-capture-user@11.service","active":"active"}]`,
	} {
		if _, err := activeProtectedUnitNames([]byte(invalid), pattern); err == nil {
			t.Fatalf("accepted %s", invalid)
		}
	}
}

func TestGlobalOwnerSlotsBoundWorkersAndSeparateReadiness(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root ownership is required")
	}
	root := t.TempDir()
	slots := make([]*os.File, 0, ownerMaxConnections)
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
			t.Fatalf("slot %d: %v", i, err)
		}
		slots = append(slots, slot)
	}
	if _, err := acquireGlobalOwnerSlotAt(root, "evidence"); err == nil {
		t.Fatal("accepted a worker beyond global capacity")
	}
	readiness, err := acquireGlobalOwnerSlotAt(root, "readiness")
	if err != nil {
		t.Fatalf("evidence saturation blocked readiness pool: %v", err)
	}
	readiness.Close()
	slots[0].Close()
	slots[0] = nil
	replacement, err := acquireGlobalOwnerSlotAt(root, "evidence")
	if err != nil {
		t.Fatalf("released slot was not reusable: %v", err)
	}
	replacement.Close()
}

func TestFairOwnerSlotsQueueInArrivalOrderAndRecoverStaleTickets(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root ownership is required")
	}
	root := t.TempDir()
	requireFairOwnerAdmission(t, root)
	slots := make([]*os.File, 0, ownerMaxConnections)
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
	dir := filepath.Join(root, "telara-capture-owner-evidence-slots")
	stale := filepath.Join(dir, "q-00000000000000000001-000")
	if err := os.WriteFile(stale, nil, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	type outcome struct {
		id   int
		slot *os.File
		err  error
	}
	results := make(chan outcome, 2)
	start := func(id int) {
		go func() { slot, err := acquireFairOwnerSlotAt(ctx, root, "evidence"); results <- outcome{id, slot, err} }()
	}
	waitTickets := func(want int) {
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
			_, staleErr := os.Lstat(stale)
			if count == want && os.IsNotExist(staleErr) {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("queue never reached %d live tickets", want)
	}
	start(1)
	waitTickets(1)
	if _, err := os.Lstat(stale); !os.IsNotExist(err) {
		t.Fatalf("stale ticket remains: %v", err)
	}
	start(2)
	waitTickets(2)
	slots[0].Close()
	slots[0] = nil
	first := <-results
	if first.err != nil || first.id != 1 {
		t.Fatalf("first result %+v", first)
	}
	first.slot.Close()
	second := <-results
	if second.err != nil || second.id != 2 {
		t.Fatalf("second result %+v", second)
	}
	second.slot.Close()
}

func requireFairOwnerAdmission(t *testing.T, root string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	slot, err := acquireFairOwnerSlotAt(ctx, root, "evidence")
	if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EINVAL) {
		t.Skipf("anonymous admission tickets unavailable: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	slot.Close()
}

func TestProtectedUpgradeAttemptsRecoveryAfterPartialInstall(t *testing.T) {
	called := false
	err := applyProtectedCaptureUpgrade(func() error { return fmt.Errorf("asset failed") }, func() error { called = true; return fmt.Errorf("restart failed") })
	if !called || err == nil || !strings.Contains(err.Error(), "asset failed") || !strings.Contains(err.Error(), "restart failed") {
		t.Fatalf("recovery called %v, error %v", called, err)
	}
}

func TestProtectedServiceEnrollmentRefusesRootUID(t *testing.T) {
	if err := ConfigureProtectedCaptureService(context.Background(), 0, true); err == nil {
		t.Fatal("accepted root as capture user")
	}
}

func TestStandaloneCaptureChildRejectsRootServiceIdentity(t *testing.T) {
	if err := RunStandaloneCaptureChild(0); err == nil {
		t.Fatal("accepted root service identity")
	}
	if err := validateStandaloneCaptureListener(-1, 1000); err == nil {
		t.Fatal("accepted invalid listener descriptor")
	}
	if err := validateStandaloneCaptureListener(3, 0); err == nil {
		t.Fatal("accepted root listener identity")
	}
	if err := runStandaloneCaptureChild(context.Background(), 1000, nil, -1, nil); err == nil {
		t.Fatal("accepted incomplete standalone launch")
	}
}

func TestStandaloneLeasePreventsConcurrentOwnerAndRetainsRecoveryRecord(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root ownership is required")
	}
	root := t.TempDir()
	lease, err := acquireStandaloneLeaseAt(root, 1000)
	if err != nil {
		t.Fatal(err)
	}
	flags, err := unix.FcntlInt(lease.file.Fd(), unix.F_GETFL, 0)
	if err != nil || flags&unix.O_ACCMODE != unix.O_RDONLY {
		t.Fatalf("lease descriptor flags %d: %v", flags, err)
	}
	lease.state.Private = &standaloneResourceID{Dev: 7, Ino: 11}
	if err := lease.write(); err != nil {
		t.Fatal(err)
	}
	if other, err := acquireStandaloneLeaseAt(root, 1000); err == nil {
		other.file.Close()
		t.Fatal("accepted simultaneous supervisor")
	}
	if err := lease.file.Close(); err != nil {
		t.Fatal(err)
	}
	recovered, err := acquireStandaloneLeaseAt(root, 1000)
	if err != nil {
		t.Fatal(err)
	}
	defer recovered.file.Close()
	if recovered.state.Private == nil || recovered.state.Private.Dev != 7 || recovered.state.Private.Ino != 11 {
		t.Fatalf("recovery record %+v", recovered.state)
	}
}

func TestStandaloneRecoveryRequiresExactResourceIdentity(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root ownership is required")
	}
	path := filepath.Join(t.TempDir(), "private.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	id, err := standaloneResource(path)
	if err != nil {
		t.Fatal(err)
	}
	if exists, err := validateStandaloneRecoveryPath(path, id, os.ModeSocket, 0600); err != nil || !exists {
		t.Fatalf("recorded socket exists %v: %v", exists, err)
	}
	if _, err := validateStandaloneRecoveryPath(path, nil, os.ModeSocket, 0600); err == nil {
		t.Fatal("accepted unrecorded socket")
	}
	wrong := *id
	wrong.Ino++
	if _, err := validateStandaloneRecoveryPath(path, &wrong, os.ModeSocket, 0600); err == nil {
		t.Fatal("accepted replaced socket")
	}
}

func TestStandaloneRecoveryRemovesOnlyRecordedStaleSocket(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root ownership is required")
	}
	root := t.TempDir()
	lease, err := acquireStandaloneLeaseAt(root, 1000)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.file.Close()
	path := filepath.Join(root, "telara-capture-user-1000.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	listener.SetUnlinkOnClose(false)
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	lease.state.Private, err = standaloneResource(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := lease.write(); err != nil {
		t.Fatal(err)
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	if err := recoverStandaloneLeaseAt(lease, root, filepath.Join(root, "groups")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("recorded socket remains: %v", err)
	}
	unknown, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer unknown.Close()
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := recoverStandaloneLeaseAt(lease, root, filepath.Join(root, "groups")); err == nil {
		t.Fatal("removed an unrecorded socket")
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("unrecorded socket was removed: %v", err)
	}
}

func TestStandaloneRecoveryRefusesUnrecordedPendingSocket(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root ownership is required")
	}
	root := t.TempDir()
	lease, err := acquireStandaloneLeaseAt(root, 1000)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "telara-capture-user-1000.sock")
	if err := lease.beginResource(path, &lease.state.PrivatePending); err != nil {
		t.Fatal(err)
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	listener.SetUnlinkOnClose(false)
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	if err := lease.file.Close(); err != nil {
		t.Fatal(err)
	}
	lease, err = acquireStandaloneLeaseAt(root, 1000)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.file.Close()
	if err := recoverStandaloneLeaseAt(lease, root, filepath.Join(root, "groups")); err == nil {
		t.Fatal("recovery accepted a pending socket with no recorded identity")
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("unrecorded socket was removed: %v", err)
	}
}

func TestRenamedUnixListenerRetainsBoundAddress(t *testing.T) {
	dir := t.TempDir()
	staged := filepath.Join(dir, "staged.sock")
	published := filepath.Join(dir, "published.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: staged, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := os.Rename(staged, published); err != nil {
		t.Fatal(err)
	}
	file, err := listener.File()
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	address, err := unix.Getsockname(int(file.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	bound, ok := address.(*unix.SockaddrUnix)
	if !ok || bound.Name != staged {
		t.Fatalf("bound address after rename: %v", address)
	}
	client, err := net.DialTimeout("unix", published, time.Second)
	if err != nil {
		t.Fatalf("published socket is not reachable: %v", err)
	}
	client.Close()
}

func TestStandaloneSocketRefusesSharedParent(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "capture.sock")
	listener, err := listenStandaloneCaptureSocket(path, 0600)
	if err == nil {
		listener.Close()
		t.Fatal("created a socket in a shared directory")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("socket path exists after refusal: %v", err)
	}
}

func TestStandaloneReadinessStagingRecovery(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root ownership is required")
	}
	for _, recorded := range []bool{false, true} {
		t.Run(fmt.Sprintf("recorded_%t", recorded), func(t *testing.T) {
			root := t.TempDir()
			lease, err := acquireStandaloneLeaseAt(root, 1000)
			if err != nil {
				t.Fatal(err)
			}
			public := filepath.Join(root, "telara-capture-owner-1000.sock")
			if err := lease.beginResource(public, &lease.state.PublicPending); err != nil {
				t.Fatal(err)
			}
			stage := standaloneReadinessStage(lease)
			listener, err := listenStandaloneCaptureSocket(stage, 0666)
			if err != nil {
				t.Fatal(err)
			}
			listener.SetUnlinkOnClose(false)
			if recorded {
				lease.state.Public, err = standaloneResource(stage)
				if err != nil {
					t.Fatal(err)
				}
				lease.state.PublicPending = false
				if err := lease.write(); err != nil {
					t.Fatal(err)
				}
			}
			listener.Close()
			lease.file.Close()
			lease, err = acquireStandaloneLeaseAt(root, 1000)
			if err != nil {
				t.Fatal(err)
			}
			defer lease.file.Close()
			if err := recoverStandaloneLeaseAt(lease, root, filepath.Join(root, "groups")); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Lstat(stage); !os.IsNotExist(err) {
				t.Fatalf("staged socket remains: %v", err)
			}
		})
	}
}

func TestStandaloneReadinessRecoveryRejectsReplacedStagingSocket(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root ownership is required")
	}
	root := t.TempDir()
	lease, err := acquireStandaloneLeaseAt(root, 1000)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.file.Close()
	public := filepath.Join(root, "telara-capture-owner-1000.sock")
	if err := lease.beginResource(public, &lease.state.PublicPending); err != nil {
		t.Fatal(err)
	}
	stage := standaloneReadinessStage(lease)
	first, err := listenStandaloneCaptureSocket(stage, 0666)
	if err != nil {
		t.Fatal(err)
	}
	lease.state.Public, err = standaloneResource(stage)
	if err != nil {
		t.Fatal(err)
	}
	lease.state.PublicPending = false
	if err := lease.write(); err != nil {
		t.Fatal(err)
	}
	first.SetUnlinkOnClose(false)
	if err := os.Rename(stage, stage+".old"); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	replacement, err := listenStandaloneCaptureSocket(stage, 0666)
	if err != nil {
		t.Fatal(err)
	}
	defer replacement.Close()
	if err := recoverStandaloneLeaseAt(lease, root, filepath.Join(root, "groups")); err == nil {
		t.Fatal("recovery accepted a replaced staging socket")
	}
	if _, err := os.Lstat(stage); err != nil {
		t.Fatalf("replacement socket was removed: %v", err)
	}
}

func TestStandalonePrivatePublicationRecordsBothIdentities(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root ownership is required")
	}
	root := t.TempDir()
	lease, err := acquireStandaloneLeaseAt(root, 1000)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.file.Close()
	path := filepath.Join(root, "telara-capture-user-1000.sock")
	listener, err := publishStandalonePrivateSocket(lease, path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if lease.state.Private == nil || lease.state.PrivateKernel == nil || lease.state.PrivatePending {
		t.Fatal("listener identities were not recorded")
	}
	file, err := listener.File()
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	var socket unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &socket); err != nil {
		t.Fatal(err)
	}
	if uint64(socket.Dev) != lease.state.PrivateKernel.Dev || socket.Ino != lease.state.PrivateKernel.Ino {
		t.Fatal("listener descriptor identity differs from lease")
	}
	if err := validateStagedPrivateListenerAt(int(file.Fd()), 1000, root); err != nil {
		t.Fatalf("recorded listener rejected: %v", err)
	}
	other, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(root, "other.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	otherFile, err := other.File()
	if err != nil {
		t.Fatal(err)
	}
	defer otherFile.Close()
	if err := validateStagedPrivateListenerAt(int(otherFile.Fd()), 1000, root); err == nil {
		t.Fatal("accepted a different listener descriptor")
	}
	published, err := standaloneResource(path)
	if err != nil || *published != *lease.state.Private {
		t.Fatalf("published identity differs from lease: %v", err)
	}
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	replacement, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := validateStagedPrivateListenerAt(int(file.Fd()), 1000, root); err == nil {
		t.Fatal("accepted a replacement published socket")
	}
	if err := replacement.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".old", path); err != nil {
		t.Fatal(err)
	}
	if err := recoverStandaloneLeaseAt(lease, root, filepath.Join(root, "groups")); err != nil {
		t.Fatal(err)
	}
}

func TestProtectedCaptureGroupLeaseIdentity(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root ownership is required")
	}
	root := t.TempDir()
	groups := filepath.Join(root, "groups")
	if err := os.Mkdir(groups, 0700); err != nil {
		t.Fatal(err)
	}
	lease, err := acquireStandaloneLeaseAt(root, 1000)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.file.Close()
	lease.state.GroupName = "telara-capture-sandbox-1000-00112233445566778899aabbccddeeff"
	group := filepath.Join(groups, lease.state.GroupName)
	if err := lease.beginResource(group, &lease.state.GroupPending); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(group, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := protectedCaptureGroupPathAt(1000, root, groups); err == nil {
		t.Fatal("accepted an unrecorded cgroup")
	}
	procs := filepath.Join(group, "cgroup.procs")
	if err := os.WriteFile(procs, []byte("123\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := recoverStandaloneLeaseAt(lease, root, groups); err == nil {
		t.Fatal("recovery accepted a populated pending cgroup")
	}
	if _, err := os.Lstat(group); err != nil {
		t.Fatalf("populated cgroup was removed: %v", err)
	}
	if err := os.Remove(procs); err != nil {
		t.Fatal(err)
	}
	lease.state.Group, err = standaloneResource(group)
	if err != nil {
		t.Fatal(err)
	}
	lease.state.GroupPending = false
	if err := lease.write(); err != nil {
		t.Fatal(err)
	}
	if got, err := protectedCaptureGroupPathAt(1000, root, groups); err != nil || got != group {
		t.Fatalf("group = %q, %v", got, err)
	}
	if err := os.Rename(group, group+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(group, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := protectedCaptureGroupPathAt(1000, root, groups); err == nil {
		t.Fatal("accepted a replacement cgroup")
	}
	if err := protectedCaptureCgroupPath("0::/system.slice/telara-capture-sandbox-1000-00112233445566778899aabbccddeeff\n", filepath.Join("/sys/fs/cgroup/system.slice", lease.state.GroupName)); err != nil {
		t.Fatal(err)
	}
	if err := protectedCaptureCgroupPath("0::/system.slice/telara-capture-sandbox-1001-00112233445566778899aabbccddeeff\n", filepath.Join("/sys/fs/cgroup/system.slice", lease.state.GroupName)); err == nil {
		t.Fatal("accepted a different cgroup membership")
	}
}

func TestStandaloneGroupNameRequiresUserAndCanonicalNonce(t *testing.T) {
	good := "telara-capture-sandbox-1000-00112233445566778899aabbccddeeff"
	if !validStandaloneGroupName(good, 1000) {
		t.Fatal("valid standalone group rejected")
	}
	for _, candidate := range []string{
		"telara-capture-sandbox-1001-00112233445566778899aabbccddeeff",
		"telara-capture-sandbox-1000-00112233445566778899AABBCCDDEEFF",
		"telara-capture-sandbox-1000-00112233445566778899aabbccddee",
		"telara-capture-sandbox-1000-00112233445566778899aabbccddeeff/other",
	} {
		if validStandaloneGroupName(candidate, 1000) {
			t.Fatalf("accepted invalid group %q", candidate)
		}
	}
}

func TestStandaloneCaptureStopsAndReapsChildOnHelperFailure(t *testing.T) {
	ctx := context.Background()
	cancelled := false
	cancel := func() { cancelled = true }
	child := make(chan error, 1)
	helper := make(chan error, 2)
	helper <- fmt.Errorf("broker failed")
	closed := false
	err := waitStandaloneComponents(ctx, cancel, func() { closed = true; child <- fmt.Errorf("child stopped"); helper <- nil }, child, helper)
	if !closed || !cancelled || err == nil || !strings.Contains(err.Error(), "broker failed") || !strings.Contains(err.Error(), "child stopped") {
		t.Fatalf("closed %v, cancelled %v, error %v", closed, cancelled, err)
	}
}

func TestStandaloneGroupReapsEveryChildOnHelperFailure(t *testing.T) {
	children := make(chan error, 3)
	helpers := make(chan error, 2)
	helpers <- fmt.Errorf("broker failed")
	cancelled := false
	err := waitStandaloneGroup(context.Background(), func() { cancelled = true }, func() {
		for i := 0; i < 3; i++ {
			children <- fmt.Errorf("child %d stopped", i)
		}
		helpers <- nil
	}, children, 3, helpers, 2)
	if !cancelled || err == nil || !strings.Contains(err.Error(), "broker failed") {
		t.Fatalf("cancelled %v error %v", cancelled, err)
	}
	for i := 0; i < 3; i++ {
		if !strings.Contains(err.Error(), fmt.Sprintf("child %d stopped", i)) {
			t.Fatalf("missing child %d in %v", i, err)
		}
	}
}

func TestStandaloneSandboxPortRejectsIncompleteConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sandbox.json")
	if err := os.WriteFile(path, []byte(`{"listen":"127.0.0.1:19001"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if port, err := standaloneSandboxPort(path); err != nil || port != 19001 {
		t.Fatalf("port %d error %v", port, err)
	}
	if err := os.WriteFile(path, []byte(`{"listen":"127.0.0.1:19001"}{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := standaloneSandboxPort(path); err == nil {
		t.Fatal("accepted trailing config")
	}
}

func TestProtectedSandboxReadinessRejectsInvalidPorts(t *testing.T) {
	for _, port := range []int{-1, 0, 65536} {
		if err := CheckOwnerHelperSocketForPort(port); err == nil || !strings.Contains(err.Error(), "port invalid") {
			t.Fatalf("port %d error %v", port, err)
		}
	}
}

func TestRootSandboxEvidenceRequiresExplicitRootAndReportedCaller(t *testing.T) {
	for _, body := range []string{
		`{}`, `{"uid":1,"caller":{"Reported":true,"ProcessIdentity":"x"}}`,
		`{"uid":0,"caller":{"Reported":false,"ProcessIdentity":"x"}}`,
		`{"uid":0,"caller":{"Reported":true}}`,
		`{"uid":0,"caller":{"Reported":true,"ProcessIdentity":"x","Chain":{"process":{"identity":"x"},"complete":false}}}`,
	} {
		if _, _, err := decodeRootSandboxEvidence([]byte(body)); err == nil {
			t.Fatalf("accepted %s", body)
		}
	}
	uid, caller, err := decodeRootSandboxEvidence([]byte(`{"uid":0,"caller":{"Reported":true,"ProcessIdentity":"sha256:abc","Chain":{"process":{"identity":"sha256:abc"},"ancestors":[],"complete":true}}}`))
	if err != nil || uid != 0 || !caller.Reported || caller.ProcessIdentity != "sha256:abc" {
		t.Fatalf("uid %d caller %+v error %v", uid, caller, err)
	}
	var output boundedOwnerOutput
	if _, err := output.Write(make([]byte, (1<<20)+1)); err == nil {
		t.Fatal("accepted oversized worker response")
	}
}

func TestOwnerServiceWorkerRejectsInvalidIdentity(t *testing.T) {
	for _, tc := range []struct {
		uid uint32
		pid int
	}{{0, 1}, {1, 0}, {1, -1}} {
		if err := RunOwnerServiceWorker(tc.uid, tc.pid); err == nil {
			t.Fatalf("accepted uid %d pid %d", tc.uid, tc.pid)
		}
	}
}

func TestMessageBoundOwnerRequestRejectsWrongMarker(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("the protected service must be non-root")
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(t.TempDir(), "protected.sock"), Net: "unix"})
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
	done := make(chan error, 1)
	go func() {
		defer server.Close()
		done <- serveMessageBoundOwnerRequest(context.Background(), server, uint32(os.Getuid()))
	}()
	_ = client.SetDeadline(time.Now().Add(time.Second))
	var challenge [1]byte
	if _, err := client.Read(challenge[:]); err != nil {
		workerErr := <-done
		if errors.Is(workerErr, unix.ENOPROTOOPT) || errors.Is(workerErr, unix.EINVAL) {
			t.Skipf("kernel lacks message pidfds: %v", workerErr)
		}
		t.Fatalf("challenge: %v, worker: %v", err, workerErr)
	}
	if challenge[0] != 1 {
		t.Fatalf("challenge %d", challenge[0])
	}
	if _, err := client.Write([]byte{2}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("worker error %v", err)
	}
}

func TestProtectedCapturePeerTransfersSocketAndEvidence(t *testing.T) {
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(t.TempDir(), "channel.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	helper, err := net.DialUnix("unix", nil, listener.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer helper.Close()
	peer, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	tcpListener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer tcpListener.Close()
	tcpClient, err := net.DialTCP("tcp", nil, tcpListener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer tcpClient.Close()
	tcpServer, err := tcpListener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer tcpServer.Close()
	channel := &protectedCaptureChannel{requests: make(chan protectedCaptureRequest, 1), done: make(chan struct{})}
	result := make(chan protectedCaptureResult, 1)
	channel.requests <- protectedCaptureRequest{conn: tcpServer, result: result, deadline: time.Now().Add(time.Second)}
	go serveProtectedCapturePeer(context.Background(), channel, peer)
	_ = helper.SetDeadline(time.Now().Add(time.Second))
	if _, err := helper.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	var marker [1]byte
	if _, err := io.ReadFull(helper, marker[:]); err != nil || marker[0] != 1 {
		t.Fatalf("service marker %v: %v", marker, err)
	}
	if _, err := helper.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	data, control := make([]byte, 1), make([]byte, unix.CmsgSpace(4))
	n, oobn, flags, _, err := helper.ReadMsgUnix(data, control)
	if err != nil || n != 1 || flags&unix.MSG_CTRUNC != 0 {
		t.Fatalf("socket transfer: %d %v %v", n, flags, err)
	}
	messages, err := unix.ParseSocketControlMessage(control[:oobn])
	if err != nil || len(messages) != 1 {
		t.Fatalf("control messages: %v", err)
	}
	fds, err := unix.ParseUnixRights(&messages[0])
	if err != nil || len(fds) != 1 {
		t.Fatalf("socket descriptors: %v", err)
	}
	defer unix.Close(fds[0])
	if err := json.NewEncoder(helper).Encode(ownerEvidenceResponse{Caller: &recordedCaller{Reported: true, ProcessIdentity: "reported", Chain: &ProcessChain{Process: ProcessInfo{Identity: "reported"}, Ancestors: []ProcessInfo{}, Complete: true}}}); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-result:
		if got.err != nil || !got.caller.Reported || got.caller.ProcessIdentity != "reported" {
			t.Fatalf("result %+v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("evidence result unavailable")
	}
}

func TestProtectedCaptureReadinessDoesNotConsumeRequest(t *testing.T) {
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(t.TempDir(), "ready.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	helper, err := net.DialUnix("unix", nil, listener.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer helper.Close()
	service, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	channel := &protectedCaptureChannel{requests: make(chan protectedCaptureRequest, 1), done: make(chan struct{})}
	go serveProtectedCapturePeer(context.Background(), channel, service)
	_ = helper.SetDeadline(time.Now().Add(time.Second))
	if _, err := helper.Write([]byte{2}); err != nil {
		t.Fatal(err)
	}
	var response [1]byte
	if _, err := io.ReadFull(helper, response[:]); err != nil || response[0] != 1 {
		t.Fatalf("readiness response %v: %v", response, err)
	}
}

func TestProtectedOwnerDiscoveryRejectsUnsafeOrMalformedEndpoints(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root ownership is required")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "telara-capture-user-1234.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	channels, err := discoverProtectedOwnerChannelsAt(dir)
	if err != nil || channels[1234] != path || len(channels) != 1 {
		t.Fatalf("channels %v: %v", channels, err)
	}
	if err := os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	if _, err := discoverProtectedOwnerChannelsAt(dir); err == nil {
		t.Fatal("accepted world-accessible channel")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "telara-capture-user-01.sock"), []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := discoverProtectedOwnerChannelsAt(dir); err == nil {
		t.Fatal("accepted malformed user identity")
	}
}

func TestProtectedChannelOrderRotatesAcrossGlobalCapacity(t *testing.T) {
	channels := make(map[uint32]string)
	for i := uint32(1); i <= 500; i++ {
		channels[i] = "socket"
	}
	first := protectedChannelOrder(channels, 1)
	if len(first) != 500 || first[0] != 1 || first[319] != 320 {
		t.Fatalf("first order %v", first)
	}
	next := protectedChannelOrder(channels, first[319]+1)
	if len(next) != 500 || next[0] != 321 || next[179] != 500 || next[180] != 1 {
		t.Fatalf("rotated order %v", next)
	}
}

func TestProtectedInstallFileRejectsEmptyAndOversizedAssets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "asset")
	if err := os.WriteFile(path, []byte("abcd"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readProtectedInstallFile(path, 3); err == nil {
		t.Fatal("accepted oversized asset")
	}
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readProtectedInstallFile(path, 3); err == nil {
		t.Fatal("accepted empty asset")
	}
	fifo := filepath.Join(t.TempDir(), "pipe")
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readProtectedInstallFile(fifo, 3); err == nil {
		t.Fatal("accepted FIFO asset")
	}
}

func TestProtectedAssetInstallUpgradesAndRejectsSymlinks(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root ownership is required")
	}
	path := filepath.Join(t.TempDir(), "asset")
	if err := installProtectedAsset(path, []byte("expected"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := installProtectedAsset(path, []byte("expected"), 0644); err != nil {
		t.Fatalf("idempotent install: %v", err)
	}
	if err := installProtectedAsset(path, []byte("replacement"), 0644); err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	body, err := os.ReadFile(path)
	if err != nil || string(body) != "replacement" {
		t.Fatalf("installed content %q: %v", body, err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if err := installProtectedAsset(link, []byte("expected"), 0644); err == nil {
		t.Fatal("accepted symlink destination")
	}
	if _, err := readProtectedInstallFile(link, 100); err == nil {
		t.Fatal("followed symlink source")
	}
}

func TestOwnerEvidenceWorkerBlockedFIFO(t *testing.T) {
	args := os.Args
	if len(args) > 0 && strings.HasPrefix(args[len(args)-1], "fifo=") {
		fmt.Println("ready")
		f, err := os.Open(strings.TrimPrefix(args[len(args)-1], "fifo="))
		if err == nil {
			f.Close()
		}
		return
	}
	fifo := filepath.Join(t.TempDir(), "blocked")
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestOwnerEvidenceWorkerBlockedFIFO$", "--", "fifo="+fifo)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ready := make(chan string, 1)
	go func() { line, _ := bufio.NewReader(stdout).ReadString('\n'); ready <- line }()
	select {
	case line := <-ready:
		if line != "ready\n" {
			t.Fatalf("worker readiness %q", line)
		}
	case <-time.After(time.Second):
		cancel()
		t.Fatal("worker did not start")
	}
	waitPath := fmt.Sprintf("/proc/%d/wchan", cmd.Process.Pid)
	deadline := time.Now().Add(time.Second)
	for {
		state, err := os.ReadFile(waitPath)
		if err == nil && strings.TrimSpace(string(state)) == "wait_for_partner" {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			_ = cmd.Wait()
			t.Fatalf("worker did not block opening FIFO: %q %v", state, err)
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	waited := make(chan error, 1)
	go func() { waited <- cmd.Wait() }()
	select {
	case err := <-waited:
		if err == nil {
			t.Fatal("blocked worker unexpectedly succeeded")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("blocked worker was not reaped")
	}
}

func TestOwnerEvidenceStalledPeerDoesNotBlockAnotherRequest(t *testing.T) {
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(t.TempDir(), "owner.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	started := make(chan struct{}, 2)
	go func() {
		done <- serveOwnerEvidence(ctx, listener, func(c *net.UnixConn) error {
			started <- struct{}{}
			var b [1]byte
			if _, err := c.Read(b[:]); err != nil {
				return err
			}
			return json.NewEncoder(c).Encode(ownerEvidenceResponse{Ready: b[0] == 0})
		})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	stalled, err := net.DialUnix("unix", nil, listener.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer stalled.Close()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("stalled peer not admitted")
	}
	second, err := net.DialUnix("unix", nil, listener.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	_ = second.SetDeadline(time.Now().Add(time.Second))
	if _, err := second.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	var response ownerEvidenceResponse
	if err := json.NewDecoder(second).Decode(&response); err != nil || !response.Ready {
		t.Fatalf("second request: %+v, %v", response, err)
	}
}

func TestOwnerEvidenceRefusesPeerCapacityAndCancelsConnections(t *testing.T) {
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(t.TempDir(), "owner.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan struct{}, ownerMaxConnectionsPerUID)
	done := make(chan error, 1)
	go func() {
		done <- serveOwnerEvidence(ctx, listener, func(c *net.UnixConn) error {
			started <- struct{}{}
			var b [1]byte
			_, err := c.Read(b[:])
			return err
		})
	}()
	var peers []*net.UnixConn
	defer func() {
		for _, p := range peers {
			p.Close()
		}
	}()
	for i := 0; i < ownerMaxConnectionsPerUID; i++ {
		peer, err := net.DialUnix("unix", nil, listener.Addr().(*net.UnixAddr))
		if err != nil {
			t.Fatal(err)
		}
		peers = append(peers, peer)
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("peer not admitted")
		}
	}
	refused, err := net.DialUnix("unix", nil, listener.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer refused.Close()
	_ = refused.SetDeadline(time.Now().Add(time.Second))
	var response ownerEvidenceResponse
	if err := json.NewDecoder(refused).Decode(&response); err != nil || response.Error == "" {
		t.Fatalf("capacity response %+v, %v", response, err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("server did not stop")
	}
	_ = peers[0].SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := peers[0].Read(b[:]); err == nil {
		t.Fatal("cancelled connection remained open")
	}
}

func TestOwnerEvidenceProcessScanRejectsCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := pidsOwningInodesContext(ctx, t.TempDir(), map[string]struct{}{"1": {}}); err == nil {
		t.Fatal("cancelled process scan succeeded")
	}
}

func TestOwnerEvidenceProcMountVisibility(t *testing.T) {
	for _, tc := range []struct {
		mount   string
		allowed bool
	}{
		{"31 22 0:1 / /proc rw - proc proc rw\n", true},
		{"31 22 0:1 / /proc rw - proc proc rw,hidepid=0\n", true},
		{"31 22 0:1 / /proc rw - proc proc rw,hidepid=2\n", false},
		{"31 22 0:1 / /proc rw - proc proc rw,subset=pid\n", false},
		{"31 22 0:1 /1 /proc rw - proc proc rw\n", false},
		{"31 22 0:1 / /proc rw - tmpfs tmpfs rw\n", false},
		{"malformed\n", false},
		{"", false},
	} {
		if err := checkProcMount(tc.mount); (err == nil) != tc.allowed {
			t.Fatalf("mount %q: %v", tc.mount, err)
		}
	}
}

func TestOwnerEvidenceAuthorizesOnlyConnectionOwner(t *testing.T) {
	if err := authorizeOwnerUID(1000, 1000); err != nil {
		t.Fatal(err)
	}
	for _, owner := range []int{-1, 0, 1001} {
		if err := authorizeOwnerUID(1000, owner); err == nil {
			t.Fatalf("authorized owner %d", owner)
		}
	}
}

func TestOwnerEvidenceRejectsUnavailableSocketNamespace(t *testing.T) {
	if err := requireSocketNetworkNamespace(-1); err == nil {
		t.Fatal("accepted an invalid socket")
	}
}

func TestOwnerEvidenceRequiresCapabilities(t *testing.T) {
	if err := requireOwnerCapabilities("CapEff:\t0000000000081004\n"); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{"", "CapEff:\t0\n", "CapEff:\tnot-hex\n"} {
		if err := requireOwnerCapabilities(status); err == nil {
			t.Fatalf("accepted %q", status)
		}
	}
}

func TestOwnerEvidenceRefusesUnknownVisibility(t *testing.T) {
	if err := requireKnownVisibility("capability\n", ""); err != nil {
		t.Fatal(err)
	}
	if err := requireKnownVisibility("lockdown,capability,yama,apparmor", "unconfined\n"); err != nil {
		t.Fatal(err)
	}
	for _, modules := range []string{"", "capability,selinux", "capability,landlock", "unknown"} {
		if err := requireKnownVisibility(modules, "unconfined"); err == nil {
			t.Fatalf("accepted %q", modules)
		}
	}
	if err := requireKnownVisibility("capability,apparmor", "confined (enforce)"); err == nil {
		t.Fatal("accepted confined AppArmor profile")
	}
}
