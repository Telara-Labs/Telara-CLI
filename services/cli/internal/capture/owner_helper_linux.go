package capture

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func RunOwnerEvidenceHelper(ctx context.Context) error {
	if err := ownerVisibilityPreflight(); err != nil {
		return err
	}
	file := os.NewFile(3, "capture-owner-listener")
	if file == nil {
		return fmt.Errorf("capture owner helper requires a socket-activated listener")
	}
	defer file.Close()
	listener, err := net.FileListener(file)
	if err != nil {
		return fmt.Errorf("capture owner helper listener: %w", err)
	}
	defer listener.Close()
	unixListener, ok := listener.(*net.UnixListener)
	if !ok || unixListener.Addr().String() != ownerSocketPath {
		return fmt.Errorf("capture owner helper listener is not the configured Unix socket")
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	errs := make(chan error, 2)
	go func() { errs <- runProtectedOwnerDiscovery(runCtx) }()
	go func() {
		errs <- serveFairOwnerEvidence(runCtx, unixListener, refusePublicOwnerEvidence, runOwnerEvidenceWorker, runOwnerReadinessWorker)
	}()
	select {
	case <-ctx.Done():
		return nil
	case err := <-errs:
		return err
	}
}

func refusePublicOwnerEvidence(context.Context, *net.UnixConn) (string, error) {
	return "", fmt.Errorf("capture owner evidence requires the protected per-user channel")
}

func discoverProtectedOwnerChannels() (map[uint32]string, error) {
	return discoverProtectedOwnerChannelsAt("/run")
}

var errProtectedChannelSetChanged = errors.New("protected capture channel set changed during discovery")

func discoverProtectedOwnerChannelsAt(dir string) (map[uint32]string, error) {
	if err := protectedRootOwnedPath(dir); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("protected capture channel discovery incomplete: %w", err)
	}
	channels := make(map[uint32]string)
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "telara-capture-user-") || !strings.HasSuffix(name, ".sock") {
			continue
		}
		id := strings.TrimSuffix(strings.TrimPrefix(name, "telara-capture-user-"), ".sock")
		parsed, err := strconv.ParseUint(id, 10, 32)
		if err != nil || parsed == 0 || strconv.FormatUint(parsed, 10) != id {
			return nil, fmt.Errorf("protected capture channel name invalid: %s", name)
		}
		path := filepath.Join(dir, name)
		info, err := os.Lstat(path)
		if err != nil {
			if os.IsNotExist(err) {
				return nil, errProtectedChannelSetChanged
			}
			return nil, fmt.Errorf("protected capture channel discovery incomplete: %w", err)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0600 {
			return nil, fmt.Errorf("protected capture channel is not root controlled: %s", path)
		}
		channels[uint32(parsed)] = path
	}
	return channels, nil
}

func runProtectedOwnerDiscovery(ctx context.Context) error {
	return runProtectedOwnerDiscoveryForUsers(ctx, nil)
}

func runProtectedOwnerDiscoveryForUsers(ctx context.Context, allowed map[uint32]bool) error {
	var workers sync.WaitGroup
	defer workers.Wait()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var peers sync.Map
	scheduler := newProtectedOwnerScheduler(func(ctx context.Context, conn *net.UnixConn, uid uint32) error {
		value, ok := peers.Load(conn)
		if !ok {
			return fmt.Errorf("protected capture message identity unavailable")
		}
		return runOwnerEvidenceServiceWorker(ctx, conn, value.(*ownerPeerProcess))
	})
	type completed struct {
		uid     uint32
		success bool
	}
	done := make(chan completed, ownerMaxQueuedRequests+ownerMaxConnections)
	active := make(map[uint32]bool)
	nextAttempt := make(map[uint32]time.Time)
	var nextUID uint32
	capacityReported := false
	changeReported := false
	// poll-exception: (b) local OS process table has no push; re-discovers protected owner channels until they settle, ended by ctx.
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		channels, err := discoverProtectedOwnerChannels()
		if err != nil {
			if errors.Is(err, errProtectedChannelSetChanged) {
				if !changeReported {
					log.Printf("protected capture channel discovery changed; retrying")
				}
				changeReported = true
				select {
				case <-ctx.Done():
					return nil
				case <-time.After(50 * time.Millisecond): // poll-exception: (d) bounded retry of a changed protected channel set inside one request.
					continue
				}
			}
			return err
		}
		changeReported = false
		for uid := range nextAttempt {
			if _, exists := channels[uid]; !exists && !active[uid] {
				delete(nextAttempt, uid)
			}
		}
		atCapacity := false
		for _, uid := range protectedChannelOrder(channels, nextUID) {
			if allowed != nil && !allowed[uid] {
				continue
			}
			path := channels[uid]
			if active[uid] || time.Now().Before(nextAttempt[uid]) {
				continue
			}
			if len(active) >= ownerMaxQueuedRequests+ownerMaxConnections {
				atCapacity = true
				break
			}
			active[uid] = true
			nextUID = uid + 1
			workers.Add(1)
			go func(uid uint32, path string) {
				defer workers.Done()
				success := false
				defer func() {
					select {
					case done <- completed{uid: uid, success: success}:
					case <-ctx.Done():
					}
				}()
				dialer := net.Dialer{Timeout: time.Second}
				conn, err := dialer.DialContext(ctx, "unix", path)
				if err != nil {
					log.Printf("protected capture channel unavailable for UID %d: %v", uid, RedactError(err))
					return
				}
				peer, ok := conn.(*net.UnixConn)
				if !ok {
					conn.Close()
					log.Printf("protected capture channel is not Unix for UID %d", uid)
					return
				}
				defer peer.Close()
				stopWatch := make(chan struct{})
				defer close(stopWatch)
				go func() {
					select {
					case <-ctx.Done():
						peer.Close()
					case <-stopWatch:
					}
				}()
				identity, err := prepareMessageBoundOwnerRequest(peer, uid)
				if err != nil {
					if ctx.Err() == nil {
						log.Printf("protected capture channel handshake failed for UID %d: %v", uid, RedactError(err))
					}
					return
				}
				defer identity.close()
				peers.Store(peer, identity)
				defer peers.Delete(peer)
				finished := make(chan error, 1)
				if err := scheduler.submitTracked(ctx, peer, uid, finished); err != nil {
					peer.Close()
					log.Printf("protected capture channel admission refused for UID %d: %v", uid, RedactError(err))
					return
				}
				err = <-finished
				if err != nil && ctx.Err() == nil {
					log.Printf("protected capture channel request failed for UID %d: %v", uid, RedactError(err))
				}
				success = err == nil
			}(uid, path)
		}
		if atCapacity && !capacityReported {
			log.Printf("protected capture channel admission at global capacity; remaining users wait for a slot")
		}
		capacityReported = atCapacity
		select {
		case <-ctx.Done():
			return nil
		case item := <-done:
			delete(active, item.uid)
			if item.success {
				delete(nextAttempt, item.uid)
			} else {
				nextAttempt[item.uid] = time.Now().Add(2 * time.Second)
			}
		case <-ticker.C:
		}
	}
}

func protectedChannelOrder(channels map[uint32]string, start uint32) []uint32 {
	uids := make([]uint32, 0, len(channels))
	for uid := range channels {
		uids = append(uids, uid)
	}
	sort.Slice(uids, func(i, j int) bool { return uids[i] < uids[j] })
	index := sort.Search(len(uids), func(i int) bool { return uids[i] >= start })
	ordered := make([]uint32, 0, len(uids))
	ordered = append(ordered, uids[index:]...)
	return append(ordered, uids[:index]...)
}

func authenticateOwnerService(ctx context.Context, conn *net.UnixConn) (string, error) {
	creds, err := ownerPeerCredentials(conn)
	if err != nil {
		return "", err
	}
	slot, err := acquireGlobalOwnerSlot(ctx, "authentication")
	if err != nil {
		return "", err
	}
	defer slot.Close()
	file, err := conn.File()
	if err != nil {
		return "", fmt.Errorf("capture owner peer descriptor: %w", err)
	}
	defer file.Close()
	cmd := exec.CommandContext(ctx, "/proc/self/exe", "capture", "owner-identity-worker")
	cmd.ExtraFiles = []*os.File{file, slot}
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("capture owner identity incomplete: %w", err)
	}
	var proof struct {
		UID uint32 `json:"uid"`
		PID int    `json:"pid"`
	}
	if err := json.Unmarshal(output.Bytes(), &proof); err != nil || proof.UID != creds.Uid || proof.PID != int(creds.Pid) {
		return "", fmt.Errorf("capture owner identity does not match peer credentials")
	}
	return strconv.FormatUint(uint64(proof.UID), 10), nil
}

func RunOwnerIdentityWorker() error {
	if err := ownerVisibilityPreflight(); err != nil {
		return err
	}
	file := os.NewFile(3, "capture-owner-identity-peer")
	if file == nil {
		return fmt.Errorf("capture owner identity descriptor unavailable")
	}
	defer file.Close()
	conn, err := net.FileConn(file)
	if err != nil {
		return err
	}
	defer conn.Close()
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return fmt.Errorf("capture owner identity requires Unix socket")
	}
	peer, err := pinOwnerPeer(unixConn)
	if err != nil {
		return err
	}
	defer peer.close()
	if err := verifyOwnerServicePeer(peer); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(struct {
		UID uint32 `json:"uid"`
		PID int    `json:"pid"`
	}{peer.uid, peer.pid})
}

func runOwnerEvidenceWorker(parent context.Context, conn *net.UnixConn) error {
	slot, err := acquireGlobalOwnerSlot(parent, "evidence")
	if err != nil {
		return err
	}
	defer slot.Close()
	file, err := conn.File()
	if err != nil {
		return fmt.Errorf("capture owner worker connection: %w", err)
	}
	defer file.Close()
	ctx, cancel := context.WithTimeout(parent, ownerRequestDeadline)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/proc/self/exe", "capture", "owner-helper-worker")
	cmd.ExtraFiles = []*os.File{file, slot}
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("capture owner worker incomplete: %w", err)
	}
	return nil
}

func runOwnerEvidenceServiceWorker(parent context.Context, conn *net.UnixConn, peer *ownerPeerProcess) error {
	if err := peer.validate(); err != nil {
		return err
	}
	slot, err := acquireGlobalOwnerSlot(parent, "evidence")
	if err != nil {
		return err
	}
	defer slot.Close()
	file, err := conn.File()
	if err != nil {
		return fmt.Errorf("capture owner worker connection: %w", err)
	}
	defer file.Close()
	duplicate, err := unix.Dup(peer.fd)
	if err != nil {
		return fmt.Errorf("capture owner service process reference: %w", err)
	}
	process := os.NewFile(uintptr(duplicate), "capture-service-pidfd")
	defer process.Close()
	ctx, cancel := context.WithTimeout(parent, ownerRequestDeadline)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/proc/self/exe", "capture", "owner-service-worker", strconv.FormatUint(uint64(peer.uid), 10), strconv.Itoa(peer.pid))
	cmd.ExtraFiles = []*os.File{file, process, slot}
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("capture owner service worker incomplete: %w", err)
	}
	return nil
}

func serveMessageBoundOwnerRequest(ctx context.Context, conn *net.UnixConn, expectedUID uint32) error {
	peer, err := prepareMessageBoundOwnerRequest(conn, expectedUID)
	if err != nil {
		return err
	}
	defer peer.close()
	return runOwnerEvidenceServiceWorker(ctx, conn, peer)
}

func prepareMessageBoundOwnerRequest(conn *net.UnixConn, expectedUID uint32) (*ownerPeerProcess, error) {
	return prepareMessageBoundOwnerRequestMode(conn, expectedUID, 1)
}

func prepareMessageBoundOwnerRequestMode(conn *net.UnixConn, expectedUID uint32, challenge byte) (*ownerPeerProcess, error) {
	if expectedUID == 0 {
		return nil, fmt.Errorf("capture service UID invalid")
	}
	if err := conn.SetDeadline(time.Now().Add(ownerRequestDeadline)); err != nil {
		return nil, err
	}
	if err := setOwnerMessageCredentials(conn, true); err != nil {
		return nil, err
	}
	if challenge != 1 && challenge != 2 {
		return nil, fmt.Errorf("capture service challenge is invalid")
	}
	if n, err := conn.Write([]byte{challenge}); err != nil || n != 1 {
		return nil, fmt.Errorf("capture service challenge incomplete")
	}
	marker, peer, err := readOwnerMessagePeer(conn)
	if err != nil {
		return nil, err
	}
	if marker != 1 || peer.uid != expectedUID {
		peer.close()
		return nil, fmt.Errorf("capture service message does not match the protected unit")
	}
	if err := setOwnerMessageCredentials(conn, false); err != nil {
		peer.close()
		return nil, err
	}
	if err := conn.SetDeadline(time.Now().Add(ownerRequestDeadline)); err != nil {
		peer.close()
		return nil, err
	}
	return peer, nil
}

func RunOwnerServiceWorker(uid uint32, pid int) error {
	if uid == 0 || pid <= 0 {
		return fmt.Errorf("capture owner service identity invalid")
	}
	file := os.NewFile(3, "capture-owner-peer")
	if file == nil {
		return fmt.Errorf("capture owner worker connection unavailable")
	}
	defer file.Close()
	process := os.NewFile(4, "capture-service-pidfd")
	if process == nil {
		return fmt.Errorf("capture service process reference unavailable")
	}
	defer process.Close()
	peer := &ownerPeerProcess{fd: int(process.Fd()), uid: uid, pid: pid}
	conn, err := net.FileConn(file)
	if err != nil {
		return fmt.Errorf("capture owner worker connection: %w", err)
	}
	defer conn.Close()
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return fmt.Errorf("capture owner worker requires a Unix peer")
	}
	if err := unixConn.SetDeadline(time.Now().Add(ownerRequestDeadline)); err != nil {
		return err
	}
	if err := ownerVisibilityPreflight(); err != nil {
		return err
	}
	if err := verifyOwnerServicePeer(peer); err != nil {
		return err
	}
	if n, err := unixConn.Write([]byte{1}); err != nil || n != 1 {
		return fmt.Errorf("capture service acknowledgement incomplete")
	}
	return handleOwnerEvidenceForService(context.Background(), unixConn, peer)
}

func RunOwnerEvidenceWorker() error {
	file := os.NewFile(3, "capture-owner-peer")
	if file == nil {
		return fmt.Errorf("capture owner worker connection unavailable")
	}
	defer file.Close()
	conn, err := net.FileConn(file)
	if err != nil {
		return fmt.Errorf("capture owner worker connection: %w", err)
	}
	defer conn.Close()
	peer, ok := conn.(*net.UnixConn)
	if !ok {
		return fmt.Errorf("capture owner worker requires a Unix peer")
	}
	_ = peer.SetDeadline(time.Now().Add(ownerRequestDeadline))
	service, err := pinOwnerPeer(peer)
	if err != nil {
		return err
	}
	defer service.close()
	if err := verifyOwnerServicePeer(service); err != nil {
		return err
	}
	if err := handleOwnerEvidenceWithProof(context.Background(), peer, func() error { return verifyOwnerServicePeer(service) }); err != nil {
		_ = json.NewEncoder(peer).Encode(ownerEvidenceResponse{Error: "owner evidence unavailable; see helper logs"})
		return err
	}
	return nil
}

const ownerMaxConnections = 64
const ownerMaxConnectionsPerUID = 2
const ownerRequestDeadline = 10 * time.Second

func acquireGlobalOwnerSlot(ctx context.Context, pool string) (*os.File, error) {
	return acquireFairOwnerSlotAt(ctx, "/run", pool)
}

func acquireFairOwnerSlotAt(ctx context.Context, root, pool string) (slotResult *os.File, result error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("capture owner admission cancelled: %w", err)
	}
	if err := ensureOwnerSlotDirectory(root, pool); err != nil {
		return nil, err
	}
	dir := filepath.Join(root, "telara-capture-owner-"+pool+"-slots")
	fd, err := unix.Open(dir, unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, fmt.Errorf("capture owner admission anonymous ticket unavailable: %w", err)
	}
	ticket := os.NewFile(uintptr(fd), "capture-owner-ticket")
	name := ""
	defer func() {
		var removeErr error
		if name != "" {
			removeErr = os.Remove(name)
		}
		closeErr := ticket.Close()
		if removeErr != nil && !os.IsNotExist(removeErr) {
			result = errors.Join(result, fmt.Errorf("capture owner admission ticket cleanup incomplete: %w", removeErr))
		}
		if closeErr != nil {
			result = errors.Join(result, fmt.Errorf("capture owner admission ticket close incomplete: %w", closeErr))
		}
		if result != nil && slotResult != nil {
			slotResult.Close()
			slotResult = nil
		}
	}()
	if err := ticket.Chmod(0600); err != nil {
		return nil, fmt.Errorf("capture owner admission ticket permissions unavailable: %w", err)
	}
	if err := unix.Flock(int(ticket.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, fmt.Errorf("capture owner admission ticket lock unavailable: %w", err)
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("capture owner admission cancelled: %w", err)
		}
		var clock unix.Timespec
		if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &clock); err != nil || clock.Sec < 0 || clock.Nsec < 0 || clock.Nsec >= 1e9 || uint64(clock.Sec) > (^uint64(0)-uint64(clock.Nsec))/1e9 {
			return nil, fmt.Errorf("capture owner admission clock unavailable")
		}
		tick := uint64(clock.Sec)*1e9 + uint64(clock.Nsec)
		published := filepath.Join(dir, fmt.Sprintf("q-%020d-000", tick))
		err := unix.Linkat(int(ticket.Fd()), "", unix.AT_FDCWD, published, unix.AT_EMPTY_PATH)
		if err == nil {
			name = published
			break
		}
		if err != unix.EEXIST {
			return nil, fmt.Errorf("capture owner admission ticket publication unavailable: %w", err)
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("capture owner admission cancelled: %w", ctx.Err())
		case <-time.After(time.Microsecond): // poll-exception: (d) bounded retry of one local admission ticket publication.
		}
	}
	gate, err := lockOwnerGate(ctx, dir)
	if err != nil {
		return nil, err
	}
	_, count, err := firstLiveOwnerTicket(dir, filepath.Base(name))
	if err != nil || count > ownerMaxQueuedRequests {
		gateErr := gate.Close()
		if err != nil {
			return nil, errors.Join(err, gateErr)
		}
		return nil, errors.Join(fmt.Errorf("capture owner global queue capacity exceeded"), gateErr)
	}
	gate.Close()
	for {
		gate, err := lockOwnerGate(ctx, dir)
		if err != nil {
			return nil, err
		}
		first, _, scanErr := firstLiveOwnerTicket(dir, filepath.Base(name))
		if scanErr != nil {
			gate.Close()
			return nil, scanErr
		}
		if first == filepath.Base(name) {
			slot, err := acquireGlobalOwnerSlotAt(root, pool)
			if err == nil {
				if ctx.Err() != nil {
					slot.Close()
					gate.Close()
					return nil, fmt.Errorf("capture owner admission cancelled: %w", ctx.Err())
				}
				gate.Close()
				return slot, nil
			}
			if !errors.Is(err, errOwnerSlotsFull) {
				gate.Close()
				return nil, err
			}
		}
		gate.Close()
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("capture owner admission deadline exceeded: %w", ctx.Err())
		case <-time.After(10 * time.Millisecond): // poll-exception: (d) bounded retry of one local admission slot check.
		}
	}
}

var errOwnerSlotsFull = errors.New("capture owner global worker capacity exceeded")

func ensureOwnerSlotDirectory(root, pool string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("capture owner admission requires root")
	}
	if err := protectedRootOwnedPath(root); err != nil {
		return err
	}
	if pool != "evidence" && pool != "readiness" && pool != "authentication" {
		return fmt.Errorf("capture owner worker pool is invalid")
	}
	dir := filepath.Join(root, "telara-capture-owner-"+pool+"-slots")
	if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
		return fmt.Errorf("capture owner slot directory unavailable: %w", err)
	}
	if err := protectedRootOwnedPath(dir); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return fmt.Errorf("capture owner slot directory is not private")
	}
	return nil
}

func lockOwnerGate(ctx context.Context, dir string) (*os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("capture owner admission cancelled: %w", err)
	}
	fd, err := unix.Open(filepath.Join(dir, "gate"), unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, fmt.Errorf("capture owner admission gate unavailable: %w", err)
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil || stat.Uid != 0 || stat.Nlink != 1 || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&07777 != 0600 {
		unix.Close(fd)
		return nil, fmt.Errorf("capture owner admission gate is not root controlled")
	}
	for {
		err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			if ctx.Err() != nil {
				unix.Close(fd)
				return nil, fmt.Errorf("capture owner admission cancelled: %w", ctx.Err())
			}
			return os.NewFile(uintptr(fd), "capture-owner-gate"), nil
		}
		if err != unix.EWOULDBLOCK && err != unix.EAGAIN {
			unix.Close(fd)
			return nil, fmt.Errorf("capture owner admission gate lock unavailable: %w", err)
		}
		select {
		case <-ctx.Done():
			unix.Close(fd)
			return nil, fmt.Errorf("capture owner admission deadline exceeded: %w", ctx.Err())
		case <-time.After(10 * time.Millisecond): // poll-exception: (d) bounded retry of one local admission gate lock.
		}
	}
}

func firstLiveOwnerTicket(dir, own string) (string, int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", 0, fmt.Errorf("capture owner queue listing incomplete: %w", err)
	}
	first := ""
	count := 0
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "q-") {
			continue
		}
		parts := strings.Split(name, "-")
		if len(parts) != 3 || len(parts[1]) != 20 || len(parts[2]) != 3 {
			return "", 0, fmt.Errorf("capture owner queue ticket is malformed")
		}
		if _, err := strconv.ParseUint(parts[1], 10, 64); err != nil {
			return "", 0, fmt.Errorf("capture owner queue ticket is malformed")
		}
		if _, err := strconv.ParseUint(parts[2], 10, 16); err != nil {
			return "", 0, fmt.Errorf("capture owner queue ticket is malformed")
		}
		if name != own {
			fd, err := unix.Open(filepath.Join(dir, name), unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
			if err == unix.ENOENT {
				continue
			}
			if err != nil {
				return "", 0, fmt.Errorf("capture owner queue ticket unavailable: %w", err)
			}
			var stat unix.Stat_t
			if err := unix.Fstat(fd, &stat); err != nil || stat.Uid != 0 || stat.Nlink != 1 || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&07777 != 0600 {
				unix.Close(fd)
				return "", 0, fmt.Errorf("capture owner queue ticket is not root controlled")
			}
			err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
			if err == nil {
				removeErr := os.Remove(filepath.Join(dir, name))
				unix.Close(fd)
				if removeErr != nil && !os.IsNotExist(removeErr) {
					return "", 0, fmt.Errorf("capture owner stale ticket cleanup incomplete: %w", removeErr)
				}
				continue
			}
			unix.Close(fd)
			if err != unix.EWOULDBLOCK && err != unix.EAGAIN {
				return "", 0, fmt.Errorf("capture owner queue ticket lock unavailable: %w", err)
			}
		}
		count++
		if first == "" || name < first {
			first = name
		}
	}
	if first == "" {
		return "", 0, fmt.Errorf("capture owner admission ticket disappeared")
	}
	return first, count, nil
}

func acquireGlobalOwnerSlotAt(root, pool string) (*os.File, error) {
	if err := ensureOwnerSlotDirectory(root, pool); err != nil {
		return nil, err
	}
	dir := filepath.Join(root, "telara-capture-owner-"+pool+"-slots")
	for i := 0; i < ownerMaxConnections; i++ {
		path := filepath.Join(dir, strconv.Itoa(i))
		fd, err := unix.Open(path, unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
		if err != nil {
			return nil, fmt.Errorf("capture owner slot unavailable: %w", err)
		}
		var stat unix.Stat_t
		if err := unix.Fstat(fd, &stat); err != nil || stat.Uid != 0 || stat.Nlink != 1 || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&07777 != 0600 {
			unix.Close(fd)
			return nil, fmt.Errorf("capture owner slot is not root controlled")
		}
		if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err == nil {
			return os.NewFile(uintptr(fd), path), nil
		} else if err != unix.EWOULDBLOCK && err != unix.EAGAIN {
			unix.Close(fd)
			return nil, fmt.Errorf("capture owner slot lock unavailable: %w", err)
		}
		unix.Close(fd)
	}
	return nil, errOwnerSlotsFull
}

var rootSandboxEvidenceState struct {
	sync.Mutex
	active bool
}
var rootSandboxEvidenceSlots = make(chan struct{}, ownerMaxConnections)

func RunStandaloneSandbox(ctx context.Context, uids []uint32) (result error) {
	if os.Getuid() != 0 || os.Geteuid() != 0 || len(uids) == 0 {
		return fmt.Errorf("standalone protected sandbox requires root and at least one non-root service user")
	}
	allowed := make(map[uint32]bool, len(uids))
	for _, uid := range uids {
		if uid == 0 || allowed[uid] {
			return fmt.Errorf("standalone protected sandbox UIDs must be distinct and non-root")
		}
		allowed[uid] = true
	}
	if err := ownerVisibilityPreflight(); err != nil {
		return err
	}
	initName, err := os.ReadFile("/proc/1/comm")
	if err != nil {
		return fmt.Errorf("standalone capture init identity unavailable: %w", err)
	}
	if strings.TrimSpace(string(initName)) == "systemd" {
		return fmt.Errorf("standalone capture requires a non-systemd host")
	}
	ptrace, err := os.ReadFile("/proc/sys/kernel/yama/ptrace_scope")
	if err != nil || !protectedPtraceScope(string(ptrace)) {
		return fmt.Errorf("standalone protected capture requires restricted same-user tracing")
	}
	for _, name := range []string{"net", "cgroup"} {
		self, err := os.Stat(filepath.Join("/proc/self/ns", name))
		if err != nil {
			return fmt.Errorf("standalone capture namespace unavailable: %w", err)
		}
		host, err := os.Stat(filepath.Join("/proc/1/ns", name))
		if err != nil || !os.SameFile(self, host) {
			return fmt.Errorf("standalone capture requires the host %s namespace", name)
		}
	}
	for _, path := range []string{"/", "/usr", "/usr/local", "/usr/local/libexec", protectedCaptureBinary, "/etc", "/etc/telara", "/run", "/sys/fs/cgroup"} {
		if err := protectedRootOwnedPath(path); err != nil {
			return err
		}
	}
	ports := make(map[int]uint32, len(uids))
	for _, uid := range uids {
		path := protectedSandboxConfigPath(uid)
		if err := protectedRootOwnedPath(path); err != nil {
			return err
		}
		port, err := standaloneSandboxPort(path)
		if err != nil {
			return err
		}
		if other, exists := ports[port]; exists {
			return fmt.Errorf("standalone capture users %d and %d share port %d", other, uid, port)
		}
		ports[port] = uid
	}
	installed, err := os.Stat(protectedCaptureBinary)
	if err != nil || !installed.Mode().IsRegular() {
		return fmt.Errorf("protected capture executable unavailable")
	}
	running, err := os.Stat("/proc/self/exe")
	if err != nil || !os.SameFile(installed, running) {
		return fmt.Errorf("standalone capture supervisor must run from the protected executable")
	}
	var fs unix.Statfs_t
	if err := unix.Statfs("/sys/fs/cgroup", &fs); err != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return fmt.Errorf("standalone capture requires cgroup v2")
	}
	parent := "/sys/fs/cgroup/system.slice"
	if err := os.Mkdir(parent, 0755); err != nil && !os.IsExist(err) {
		return fmt.Errorf("standalone capture cgroup parent unavailable: %w", err)
	}
	if err := protectedRootOwnedPath(parent); err != nil {
		return err
	}
	type sandbox struct {
		uid      uint32
		cgroupFD int
		private  *net.UnixListener
		lease    *standaloneLease
	}
	sandboxes := make([]sandbox, 0, len(uids))
	for _, uid := range uids {
		lease, err := acquireStandaloneLease(uid)
		if err != nil {
			return err
		}
		defer func() {
			if err := recoverStandaloneLease(lease); err != nil {
				result = errors.Join(result, err)
			}
			if err := lease.file.Close(); err != nil {
				result = errors.Join(result, fmt.Errorf("standalone capture lease close incomplete: %w", err))
			}
		}()
		if err := recoverStandaloneLease(lease); err != nil {
			return err
		}
		var nonce [16]byte
		if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
			return fmt.Errorf("standalone capture cgroup identity unavailable: %w", err)
		}
		lease.state.GroupName = fmt.Sprintf("telara-capture-sandbox-%d-%s", uid, hex.EncodeToString(nonce[:]))
		group := filepath.Join(parent, lease.state.GroupName)
		if err := lease.beginResource(group, &lease.state.GroupPending); err != nil {
			return err
		}
		if err := os.Mkdir(group, 0755); err != nil {
			return fmt.Errorf("standalone capture cgroup creation refused for UID %d: %w", uid, err)
		}
		defer func() {
			if err := os.Remove(group); err != nil {
				result = errors.Join(result, fmt.Errorf("standalone capture cgroup cleanup incomplete: %w", err))
			}
		}()
		lease.state.Group, err = standaloneResource(group)
		if err != nil {
			return fmt.Errorf("standalone capture cgroup identity unavailable: %w", err)
		}
		lease.state.GroupPending = false
		if err := lease.write(); err != nil {
			return err
		}
		if err := protectedRootOwnedPath(group); err != nil {
			return err
		}
		if err := protectedRootOwnedPath(filepath.Join(group, "cgroup.procs")); err != nil {
			return err
		}
		fd, err := unix.Open(group, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if err != nil {
			return fmt.Errorf("standalone capture cgroup descriptor unavailable: %w", err)
		}
		defer unix.Close(fd)
		privatePath := fmt.Sprintf("/run/telara-capture-user-%d.sock", uid)
		private, err := publishStandalonePrivateSocket(lease, privatePath)
		if err != nil {
			return err
		}
		defer private.Close()
		sandboxes = append(sandboxes, sandbox{uid: uid, cgroupFD: fd, private: private, lease: lease})
	}
	type readinessListener struct {
		uid      uint32
		listener *net.UnixListener
	}
	public := make([]readinessListener, 0, len(sandboxes))
	for _, entry := range sandboxes {
		publicPath := standaloneOwnerSocketPath(entry.uid)
		listener, err := publishStandaloneReadinessSocket(entry.lease, publicPath)
		if err != nil {
			return err
		}
		defer listener.Close()
		public = append(public, readinessListener{uid: entry.uid, listener: listener})
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	childDone := make(chan error, len(sandboxes))
	otherDone := make(chan error, 1+len(public))
	for _, entry := range sandboxes {
		go func(entry sandbox) {
			if err := runStandaloneCaptureChild(runCtx, entry.uid, entry.private, entry.cgroupFD, entry.lease.file); err != nil {
				childDone <- fmt.Errorf("sandbox UID %d: %w", entry.uid, err)
			} else {
				childDone <- nil
			}
		}(entry)
	}
	go func() { otherDone <- runProtectedOwnerDiscoveryForUsers(runCtx, allowed) }()
	for _, entry := range public {
		go func(entry readinessListener) {
			otherDone <- serveFairOwnerEvidence(runCtx, entry.listener, func(context.Context, *net.UnixConn) (string, error) {
				return "", fmt.Errorf("standalone capture evidence uses the protected channel")
			}, func(context.Context, *net.UnixConn) error {
				return fmt.Errorf("standalone capture evidence uses the protected channel")
			}, runOwnerReadinessWorker, entry.uid)
		}(entry)
	}
	result = waitStandaloneGroup(ctx, cancel, func() {
		for _, entry := range sandboxes {
			entry.private.Close()
		}
		for _, entry := range public {
			entry.listener.Close()
		}
	}, childDone, len(sandboxes), otherDone, 1+len(public))
	return result
}

func standaloneSandboxPort(path string) (int, error) {
	body, err := readProtectedInstallFile(path, 1<<20)
	if err != nil {
		return 0, err
	}
	var config struct {
		Listen string `json:"listen"`
	}
	if err := json.Unmarshal(body, &config); err != nil {
		return 0, fmt.Errorf("standalone sandbox configuration is invalid: %w", err)
	}
	listen := strings.TrimSpace(config.Listen)
	if listen == "" {
		listen = "127.0.0.1:18437"
	}
	host, text, err := net.SplitHostPort(listen)
	if err != nil || host != "127.0.0.1" {
		return 0, fmt.Errorf("standalone sandbox listener is invalid")
	}
	port, err := strconv.Atoi(text)
	if err != nil || port <= 0 || port > 65535 {
		return 0, fmt.Errorf("standalone sandbox listener port is invalid")
	}
	return port, nil
}

func waitStandaloneComponents(ctx context.Context, cancel func(), closeListeners func(), childDone, otherDone <-chan error) error {
	return waitStandaloneGroup(ctx, cancel, closeListeners, childDone, 1, otherDone, 2)
}

func waitStandaloneGroup(ctx context.Context, cancel func(), closeListeners func(), childDone <-chan error, childCount int, otherDone <-chan error, otherCount int) error {
	if childCount <= 0 || otherCount <= 0 || cancel == nil || closeListeners == nil || childDone == nil || otherDone == nil {
		return fmt.Errorf("standalone capture supervision is incomplete")
	}
	var result error
	remainingChildren := childCount
	otherReturned := false
	select {
	case <-ctx.Done():
	case err := <-childDone:
		remainingChildren--
		if err == nil {
			result = fmt.Errorf("standalone capture service exited unexpectedly")
		} else {
			result = err
		}
	case err := <-otherDone:
		otherReturned = true
		if err == nil {
			result = fmt.Errorf("standalone capture helper exited unexpectedly")
		} else {
			result = err
		}
	}
	cancel()
	closeListeners()
	for i := 0; i < remainingChildren; i++ {
		if err := <-childDone; err != nil && ctx.Err() == nil {
			result = errors.Join(result, err)
		}
	}
	remaining := otherCount
	if otherReturned {
		remaining--
	}
	for i := 0; i < remaining; i++ {
		if err := <-otherDone; err != nil && ctx.Err() == nil {
			result = errors.Join(result, err)
		}
	}
	return result
}

func listenStandaloneCaptureSocket(path string, mode os.FileMode) (*net.UnixListener, error) {
	parent, err := os.Lstat(filepath.Dir(path))
	if err != nil || !parent.IsDir() || parent.Mode().Perm() != 0700 {
		return nil, fmt.Errorf("standalone capture socket requires a private parent directory")
	}
	parentStat, ok := parent.Sys().(*syscall.Stat_t)
	if !ok || parentStat.Uid != uint32(os.Geteuid()) {
		return nil, fmt.Errorf("standalone capture socket parent is not owned by the service")
	}
	if _, err := os.Lstat(path); err == nil {
		return nil, fmt.Errorf("standalone capture socket already exists: %s", path)
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("standalone capture socket state unavailable: %w", err)
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("standalone capture socket creation failed: %w", err)
	}
	if err := os.Chmod(path, mode); err != nil {
		listener.Close()
		return nil, fmt.Errorf("standalone capture socket permissions failed: %w", err)
	}
	return listener, nil
}

func standaloneReadinessStage(l *standaloneLease) string {
	return filepath.Join(filepath.Dir(l.statePath), fmt.Sprintf("%d.readiness.sock", l.state.UID))
}

func standalonePrivateStageAt(root string, uid uint32) string {
	return filepath.Join(root, "telara-capture-leases", fmt.Sprintf("%d.private.sock", uid))
}

func publishStandalonePrivateSocket(l *standaloneLease, path string) (*net.UnixListener, error) {
	if err := l.beginResource(path, &l.state.PrivatePending); err != nil {
		return nil, err
	}
	stage := filepath.Join(filepath.Dir(l.statePath), fmt.Sprintf("%d.private.sock", l.state.UID))
	listener, err := listenStandaloneCaptureSocket(stage, 0600)
	if err != nil {
		return nil, err
	}
	listener.SetUnlinkOnClose(false)
	l.state.Private, err = standaloneResource(stage)
	if err == nil {
		var file *os.File
		file, err = listener.File()
		if err == nil {
			var stat unix.Stat_t
			err = unix.Fstat(int(file.Fd()), &stat)
			file.Close()
			if err == nil {
				l.state.PrivateKernel = &standaloneResourceID{Dev: uint64(stat.Dev), Ino: stat.Ino}
			}
		}
	}
	if err == nil {
		l.state.PrivatePending = false
		err = l.write()
	}
	if err == nil {
		err = unix.Renameat2(unix.AT_FDCWD, stage, unix.AT_FDCWD, path, unix.RENAME_NOREPLACE)
	}
	if err != nil {
		listener.Close()
		return nil, fmt.Errorf("standalone capture private publication incomplete: %w", err)
	}
	return listener, nil
}

func publishStandaloneReadinessSocket(l *standaloneLease, path string) (*net.UnixListener, error) {
	if err := l.beginResource(path, &l.state.PublicPending); err != nil {
		return nil, err
	}
	stage := standaloneReadinessStage(l)
	listener, err := listenStandaloneCaptureSocket(stage, 0666)
	if err != nil {
		return nil, err
	}
	listener.SetUnlinkOnClose(false)
	l.state.Public, err = standaloneResource(stage)
	if err == nil {
		l.state.PublicPending = false
		err = l.write()
	}
	if err == nil {
		err = unix.Renameat2(unix.AT_FDCWD, stage, unix.AT_FDCWD, path, unix.RENAME_NOREPLACE)
	}
	if err != nil {
		listener.Close()
		return nil, fmt.Errorf("standalone capture readiness publication incomplete: %w", err)
	}
	return listener, nil
}

func runStandaloneCaptureChild(ctx context.Context, uid uint32, listener *net.UnixListener, cgroupFD int, lease *os.File) error {
	if os.Geteuid() != 0 || uid == 0 || listener == nil || cgroupFD < 0 || lease == nil {
		return fmt.Errorf("standalone capture launch is incomplete")
	}
	cgroupPath, err := protectedCaptureGroupPath(uid)
	if err != nil {
		return err
	}
	if err := protectedRootOwnedPath(cgroupPath); err != nil {
		return err
	}
	var pathStat, fdStat unix.Stat_t
	if err := unix.Stat(cgroupPath, &pathStat); err != nil {
		return fmt.Errorf("standalone capture cgroup unavailable: %w", err)
	}
	if err := unix.Fstat(cgroupFD, &fdStat); err != nil || pathStat.Dev != fdStat.Dev || pathStat.Ino != fdStat.Ino {
		return fmt.Errorf("standalone capture cgroup descriptor mismatch")
	}
	file, err := listener.File()
	if err != nil {
		return fmt.Errorf("standalone capture listener unavailable: %w", err)
	}
	defer file.Close()
	cmd := exec.CommandContext(ctx, protectedCaptureBinary, "capture", "owner-standalone-child", strconv.FormatUint(uint64(uid), 10))
	cmd.Env = []string{}
	cmd.ExtraFiles = []*os.File{file, lease}
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: cgroupFD, Pdeathsig: syscall.SIGTERM}
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("standalone capture service exited: %w", err)
	}
	return nil
}

func RunStandaloneCaptureChild(uid uint32) error {
	if os.Getuid() != 0 || os.Geteuid() != 0 || uid == 0 {
		return fmt.Errorf("standalone protected capture child requires root and a non-root service user")
	}
	if uint64(uid) > uint64(^uint(0)>>1) {
		return fmt.Errorf("standalone capture UID is unsupported on this architecture")
	}
	if err := ownerVisibilityPreflight(); err != nil {
		return err
	}
	for _, name := range []string{"net", "cgroup"} {
		self, err := os.Stat(filepath.Join("/proc/self/ns", name))
		if err != nil {
			return fmt.Errorf("standalone capture %s namespace unavailable: %w", name, err)
		}
		host, err := os.Stat(filepath.Join("/proc/1/ns", name))
		if err != nil || !os.SameFile(self, host) {
			return fmt.Errorf("standalone capture requires the host %s namespace", name)
		}
	}
	ptrace, err := os.ReadFile("/proc/sys/kernel/yama/ptrace_scope")
	if err != nil || !protectedPtraceScope(string(ptrace)) {
		return fmt.Errorf("standalone protected capture requires restricted same-user tracing")
	}
	group, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return fmt.Errorf("standalone capture cgroup unavailable: %w", err)
	}
	serviceCgroup, err := protectedCaptureGroupPath(uid)
	if err != nil {
		return err
	}
	if err := protectedCaptureCgroupPath(string(group), serviceCgroup); err != nil {
		return err
	}
	var cgroupFS unix.Statfs_t
	if err := unix.Statfs("/sys/fs/cgroup", &cgroupFS); err != nil || cgroupFS.Type != unix.CGROUP2_SUPER_MAGIC {
		return fmt.Errorf("standalone capture requires cgroup v2")
	}
	for _, path := range []string{"/", "/usr", "/usr/local", "/usr/local/libexec", protectedCaptureBinary, "/etc", "/etc/telara", protectedSandboxConfigPath(uid), "/run", "/sys/fs/cgroup", "/sys/fs/cgroup/system.slice", serviceCgroup, filepath.Join(serviceCgroup, "cgroup.procs")} {
		if err := protectedRootOwnedPath(path); err != nil {
			return err
		}
	}
	config, err := os.Stat(protectedSandboxConfigPath(uid))
	if err != nil || !config.Mode().IsRegular() {
		return fmt.Errorf("standalone protected sandbox config unavailable")
	}
	account, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil || account == nil || account.Uid != strconv.FormatUint(uint64(uid), 10) {
		return fmt.Errorf("standalone protected capture user unavailable")
	}
	gid, err := strconv.ParseUint(account.Gid, 10, 32)
	if err != nil || strconv.FormatUint(gid, 10) != account.Gid || gid > uint64(^uint(0)>>1) {
		return fmt.Errorf("standalone protected capture group unavailable")
	}
	if err := validateStandaloneCaptureListener(3, uid); err != nil {
		return err
	}
	if err := validateStandaloneCaptureLease(4, uid); err != nil {
		return err
	}
	parent := os.Getppid()
	if parent <= 1 {
		return fmt.Errorf("standalone capture supervisor unavailable")
	}
	parentFD, err := unix.PidfdOpen(parent, 0)
	if err != nil {
		return fmt.Errorf("standalone capture supervisor reference unavailable: %w", err)
	}
	defer unix.Close(parentFD)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := syscall.Setgroups([]int{}); err != nil {
		return fmt.Errorf("standalone capture group drop failed: %w", err)
	}
	if err := syscall.Setresgid(int(gid), int(gid), int(gid)); err != nil {
		return fmt.Errorf("standalone capture group identity failed: %w", err)
	}
	if err := syscall.Setresuid(int(uid), int(uid), int(uid)); err != nil {
		return fmt.Errorf("standalone capture user identity failed: %w", err)
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("standalone capture privilege restriction failed: %w", err)
	}
	if err := unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(unix.SIGTERM), 0, 0, 0); err != nil {
		return fmt.Errorf("standalone capture supervisor binding failed: %w", err)
	}
	poll := []unix.PollFd{{Fd: int32(parentFD), Events: unix.POLLIN}}
	if n, err := unix.Poll(poll, 0); err != nil || n != 0 || os.Getppid() != parent {
		return fmt.Errorf("standalone capture supervisor changed")
	}
	if err := unix.CloseRange(4, ^uint(0), unix.CLOSE_RANGE_CLOEXEC); err != nil {
		return fmt.Errorf("standalone capture descriptor isolation unavailable: %w", err)
	}
	if _, err := unix.FcntlInt(3, unix.F_SETFD, 0); err != nil {
		return fmt.Errorf("standalone capture listener inheritance failed: %w", err)
	}
	if _, err := unix.FcntlInt(4, unix.F_SETFD, 0); err != nil {
		return fmt.Errorf("standalone capture lease inheritance failed: %w", err)
	}
	return syscall.Exec(protectedCaptureBinary, []string{protectedCaptureBinary, "capture", "run", "--config-file", protectedSandboxConfigPath(uid)}, []string{})
}

func validateStandaloneCaptureLease(fd int, uid uint32) error {
	if fd < 0 || uid == 0 {
		return fmt.Errorf("standalone capture lease identity invalid")
	}
	path := filepath.Join("/run/telara-capture-leases", strconv.FormatUint(uint64(uid), 10))
	if err := protectedRootOwnedPath("/run/telara-capture-leases"); err != nil {
		return err
	}
	var expected, actual unix.Stat_t
	if err := unix.Lstat(path, &expected); err != nil {
		return fmt.Errorf("standalone capture lease unavailable: %w", err)
	}
	if err := unix.Fstat(fd, &actual); err != nil || expected.Dev != actual.Dev || expected.Ino != actual.Ino || actual.Uid != 0 || actual.Nlink != 1 || actual.Mode&unix.S_IFMT != unix.S_IFREG || actual.Mode&07777 != 0600 {
		return fmt.Errorf("standalone capture lease descriptor mismatch")
	}
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if err != nil || flags&unix.O_ACCMODE != unix.O_RDONLY {
		return fmt.Errorf("standalone capture lease descriptor is not read-only")
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fmt.Errorf("standalone capture lease is not held: %w", err)
	}
	return nil
}

func validateStandaloneCaptureListener(fd int, uid uint32) error {
	if fd < 0 || uid == 0 {
		return fmt.Errorf("standalone capture listener requires a valid descriptor and non-root user")
	}
	path := fmt.Sprintf("/run/telara-capture-user-%d.sock", uid)
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("standalone capture listener unavailable: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0600 {
		return fmt.Errorf("standalone capture listener is not root controlled")
	}
	typ, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil || typ != unix.SOCK_STREAM {
		return fmt.Errorf("standalone capture listener is not a stream socket")
	}
	accepting, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ACCEPTCONN)
	if err != nil || accepting != 1 {
		return fmt.Errorf("standalone capture socket is not listening")
	}
	addr, err := unix.Getsockname(fd)
	if err != nil {
		return fmt.Errorf("standalone capture listener address unavailable: %w", err)
	}
	unixAddr, ok := addr.(*unix.SockaddrUnix)
	if !ok {
		return fmt.Errorf("standalone capture listener address mismatch")
	}
	if unixAddr.Name == standalonePrivateStageAt("/run", uid) {
		return validateStagedPrivateListener(fd, uid)
	}
	if unixAddr.Name != path {
		return fmt.Errorf("standalone capture listener address mismatch")
	}
	return nil
}

func validateStagedPrivateListener(fd int, uid uint32) error {
	return validateStagedPrivateListenerAt(fd, uid, "/run")
}

func validateStagedPrivateListenerAt(fd int, uid uint32, root string) error {
	if os.Geteuid() != 0 || uid == 0 {
		return fmt.Errorf("staged capture listener validation requires root")
	}
	dir := filepath.Join(root, "telara-capture-leases")
	path := filepath.Join(dir, strconv.FormatUint(uint64(uid), 10)+".json")
	if err := protectedRootOwnedPath(dir); err != nil {
		return err
	}
	if err := protectedRootOwnedPath(path); err != nil {
		return err
	}
	body, err := readProtectedInstallFile(path, 16384)
	if err != nil {
		return err
	}
	var state standaloneLeaseState
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&state); err != nil {
		return fmt.Errorf("staged capture listener lease is malformed")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) || state.UID != uid || state.PrivatePending || state.Private == nil || state.PrivateKernel == nil {
		return fmt.Errorf("staged capture listener lease is incomplete")
	}
	var socket, published unix.Stat_t
	if err := unix.Fstat(fd, &socket); err != nil || uint64(socket.Dev) != state.PrivateKernel.Dev || socket.Ino != state.PrivateKernel.Ino {
		return fmt.Errorf("staged capture listener descriptor identity mismatch")
	}
	public := filepath.Join(root, fmt.Sprintf("telara-capture-user-%d.sock", uid))
	if err := unix.Lstat(public, &published); err != nil || published.Uid != 0 || published.Mode&unix.S_IFMT != unix.S_IFSOCK || published.Mode&07777 != 0600 || uint64(published.Dev) != state.Private.Dev || published.Ino != state.Private.Ino {
		return fmt.Errorf("staged capture listener published identity mismatch")
	}
	return nil
}

func BeginRootSandboxEvidence() (func(), error) {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return nil, fmt.Errorf("direct sandbox owner evidence requires root")
	}
	if err := ownerVisibilityPreflight(); err != nil {
		return nil, err
	}
	rootSandboxEvidenceState.Lock()
	if rootSandboxEvidenceState.active {
		rootSandboxEvidenceState.Unlock()
		return nil, fmt.Errorf("root sandbox owner evidence is already active")
	}
	rootSandboxEvidenceState.active = true
	rootSandboxEvidenceState.Unlock()
	return func() {
		rootSandboxEvidenceState.Lock()
		rootSandboxEvidenceState.active = false
		rootSandboxEvidenceState.Unlock()
	}, nil
}

type boundedOwnerOutput struct{ bytes.Buffer }

func (b *boundedOwnerOutput) Write(p []byte) (int, error) {
	if b.Len()+len(p) > 1<<20 {
		return 0, fmt.Errorf("root sandbox owner response exceeds 1048576 bytes")
	}
	return b.Buffer.Write(p)
}

func identifyRootSandboxOwner(conn net.Conn) (int, recordedCaller, error) {
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return 0, recordedCaller{}, fmt.Errorf("root sandbox owner evidence requires TCP")
	}
	select {
	case rootSandboxEvidenceSlots <- struct{}{}:
	default:
		return 0, recordedCaller{}, fmt.Errorf("root sandbox owner evidence capacity exceeded")
	}
	defer func() { <-rootSandboxEvidenceSlots }()
	ctx, cancel := context.WithTimeout(context.Background(), ownerRequestDeadline)
	defer cancel()
	slot, err := acquireGlobalOwnerSlot(ctx, "evidence")
	if err != nil {
		return 0, recordedCaller{}, err
	}
	defer slot.Close()
	file, err := tcp.File()
	if err != nil {
		return 0, recordedCaller{}, fmt.Errorf("root sandbox socket unavailable: %w", err)
	}
	defer file.Close()
	cmd := exec.CommandContext(ctx, "/proc/self/exe", "capture", "root-owner-worker")
	cmd.ExtraFiles = []*os.File{file, slot}
	var output boundedOwnerOutput
	cmd.Stdout = &output
	if err := cmd.Run(); err != nil {
		return 0, recordedCaller{}, fmt.Errorf("root sandbox owner evidence incomplete: %w", err)
	}
	return decodeRootSandboxEvidence(output.Bytes())
}

func decodeRootSandboxEvidence(body []byte) (int, recordedCaller, error) {
	var result struct {
		UID    *int            `json:"uid"`
		Caller *recordedCaller `json:"caller"`
	}
	if err := json.Unmarshal(body, &result); err != nil || result.UID == nil || *result.UID != 0 || validateReportedOwnerCaller(result.Caller) != nil {
		return 0, recordedCaller{}, fmt.Errorf("root sandbox owner evidence is incomplete")
	}
	return *result.UID, *result.Caller, nil
}

func validateReportedOwnerCaller(caller *recordedCaller) error {
	if caller == nil || !caller.Reported || caller.ProcessIdentity == "" || caller.Chain == nil || caller.Chain.Process.Identity != caller.ProcessIdentity || caller.ChainTruncated == caller.Chain.Complete || len(caller.ParentChain) != len(caller.Chain.Ancestors) {
		return fmt.Errorf("owner evidence chain is incomplete or inconsistent")
	}
	for i, parent := range caller.Chain.Ancestors {
		if caller.ParentChain[i] != parent.Identity {
			return fmt.Errorf("owner evidence parent chain is inconsistent")
		}
	}
	return nil
}

func RunRootSandboxOwnerWorker() error {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return fmt.Errorf("root sandbox owner evidence requires root")
	}
	if err := ownerVisibilityPreflight(); err != nil {
		return err
	}
	file := os.NewFile(3, "root-sandbox-peer")
	if file == nil {
		return fmt.Errorf("root sandbox socket unavailable")
	}
	defer file.Close()
	if err := requireSocketNetworkNamespace(int(file.Fd())); err != nil {
		return err
	}
	conn, err := net.FileConn(file)
	if err != nil {
		return fmt.Errorf("root sandbox socket unavailable: %w", err)
	}
	defer conn.Close()
	if _, ok := conn.(*net.TCPConn); !ok {
		return fmt.Errorf("root sandbox owner evidence requires TCP")
	}
	uid, caller, err := identifyLinuxContext(context.Background(), conn, "/proc")
	if err != nil {
		return err
	}
	if err := authorizeOwnerUID(0, uid); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(struct {
		UID    int            `json:"uid"`
		Caller recordedCaller `json:"caller"`
	}{uid, redactCaller(caller)})
}

type protectedInstallAsset struct {
	name        string
	destination string
	mode        os.FileMode
	maxBytes    int64
}

var protectedInstallAssets = []protectedInstallAsset{
	{"telara", protectedCaptureBinary, 0755, 256 << 20},
	{"telara-capture-owner.socket", "/etc/systemd/system/telara-capture-owner.socket", 0644, 64 << 10},
	{"telara-capture-owner.service", "/etc/systemd/system/telara-capture-owner.service", 0644, 64 << 10},
	{"telara-capture-user@.service", "/etc/systemd/system/telara-capture-user@.service", 0644, 64 << 10},
	{"telara-capture-user@.socket", "/etc/systemd/system/telara-capture-user@.socket", 0644, 64 << 10},
}

func InstallProtectedCaptureAssets(source string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("protected capture asset installation requires root")
	}
	if !filepath.IsAbs(source) || filepath.Clean(source) != source {
		return fmt.Errorf("protected capture asset directory must be an absolute clean path")
	}
	for dir := source; ; dir = filepath.Dir(dir) {
		if err := protectedRootOwnedPath(dir); err != nil {
			return err
		}
		if dir == "/" {
			break
		}
	}
	for _, dir := range []string{"/", "/usr", "/usr/local", "/etc", "/etc/systemd", "/etc/systemd/system"} {
		if err := protectedRootOwnedPath(dir); err != nil {
			return err
		}
	}
	bodies := make([][]byte, 0, len(protectedInstallAssets))
	for _, asset := range protectedInstallAssets {
		path := filepath.Join(source, asset.name)
		if err := protectedRootOwnedPath(path); err != nil {
			return err
		}
		body, err := readProtectedInstallFile(path, asset.maxBytes)
		if err != nil {
			return err
		}
		bodies = append(bodies, body)
	}
	if err := os.Mkdir("/usr/local/libexec", 0755); err != nil && !os.IsExist(err) {
		return fmt.Errorf("cannot create protected capture executable directory: %w", err)
	}
	if err := protectedRootOwnedPath("/usr/local/libexec"); err != nil {
		return err
	}
	for i, asset := range protectedInstallAssets {
		if err := installProtectedAsset(asset.destination, bodies[i], asset.mode); err != nil {
			return fmt.Errorf("protected capture asset installation incomplete; earlier assets may already be installed: %w", err)
		}
	}
	return nil
}

func InstallStandaloneCaptureBinary(source string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("standalone capture installation requires root")
	}
	if !filepath.IsAbs(source) || filepath.Clean(source) != source {
		return fmt.Errorf("standalone capture source must be an absolute clean directory")
	}
	for dir := source; ; dir = filepath.Dir(dir) {
		if err := protectedRootOwnedPath(dir); err != nil {
			return err
		}
		if dir == "/" {
			break
		}
	}
	for _, path := range []string{"/", "/usr", "/usr/local", "/run"} {
		if err := protectedRootOwnedPath(path); err != nil {
			return err
		}
	}
	if _, err := os.Lstat(ownerSocketPath); err == nil {
		return fmt.Errorf("standalone capture helper is active or its socket remains")
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("standalone capture helper socket state unavailable: %w", err)
	}
	if err := requireNoStandaloneOwnerSockets("/run"); err != nil {
		return err
	}
	channels, err := discoverProtectedOwnerChannels()
	if err != nil {
		return err
	}
	if len(channels) != 0 {
		return fmt.Errorf("standalone capture user sockets must be stopped before installing")
	}
	if err := requireNoProtectedCaptureProcesses(); err != nil {
		return err
	}
	sourceFile := filepath.Join(source, "telara")
	if err := protectedRootOwnedPath(sourceFile); err != nil {
		return err
	}
	body, err := readProtectedInstallFile(sourceFile, 256<<20)
	if err != nil {
		return err
	}
	if err := os.Mkdir("/usr/local/libexec", 0755); err != nil && !os.IsExist(err) {
		return fmt.Errorf("standalone capture executable directory unavailable: %w", err)
	}
	if err := protectedRootOwnedPath("/usr/local/libexec"); err != nil {
		return err
	}
	return installProtectedAsset(protectedCaptureBinary, body, 0755)
}

func requireNoStandaloneOwnerSockets(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("standalone capture helper listing incomplete: %w", err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "telara-capture-owner-") && strings.HasSuffix(entry.Name(), ".sock") {
			return fmt.Errorf("standalone capture helper socket remains: %s", entry.Name())
		}
	}
	return nil
}

func requireNoProtectedCaptureProcesses() error {
	var fs unix.Statfs_t
	if err := unix.Statfs("/sys/fs/cgroup", &fs); err != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return fmt.Errorf("protected capture cgroup visibility unavailable")
	}
	self, err := os.Stat("/proc/self/ns/cgroup")
	if err != nil {
		return fmt.Errorf("protected capture cgroup namespace unavailable: %w", err)
	}
	host, err := os.Stat("/proc/1/ns/cgroup")
	if err != nil || !os.SameFile(self, host) {
		return fmt.Errorf("protected capture host cgroup namespace unavailable")
	}
	if err := protectedRootOwnedPath("/sys/fs/cgroup"); err != nil {
		return err
	}
	root := "/sys/fs/cgroup/system.slice"
	entries, err := os.ReadDir(root)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("protected capture cgroup listing incomplete: %w", err)
	}
	if err := protectedRootOwnedPath(root); err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "telara-capture-user@") && !strings.HasPrefix(name, "telara-capture-sandbox-") {
			continue
		}
		id := ""
		if strings.HasPrefix(name, "telara-capture-user@") && strings.HasSuffix(name, ".service") {
			id = strings.TrimSuffix(strings.TrimPrefix(name, "telara-capture-user@"), ".service")
		} else if strings.HasPrefix(name, "telara-capture-sandbox-") {
			id, _, _ = strings.Cut(strings.TrimPrefix(name, "telara-capture-sandbox-"), "-")
		}
		uid, err := strconv.ParseUint(id, 10, 32)
		if err != nil || uid == 0 || strconv.FormatUint(uid, 10) != id || !entry.IsDir() || (strings.HasPrefix(name, "telara-capture-sandbox-") && !validStandaloneGroupName(name, uint32(uid))) {
			return fmt.Errorf("protected capture cgroup name or type invalid: %s", name)
		}
		err = filepath.WalkDir(filepath.Join(root, name), func(path string, item os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if item.Type()&os.ModeSymlink != 0 {
				return fmt.Errorf("protected capture cgroup contains a symlink")
			}
			if !item.IsDir() {
				return nil
			}
			if err := protectedRootOwnedPath(path); err != nil {
				return err
			}
			file, err := os.Open(filepath.Join(path, "cgroup.procs"))
			if err != nil {
				return err
			}
			body, readErr := io.ReadAll(io.LimitReader(file, maxProtectedCgroupBytes+1))
			closeErr := file.Close()
			if readErr != nil || closeErr != nil || len(body) > maxProtectedCgroupBytes {
				return fmt.Errorf("protected capture process list incomplete")
			}
			if strings.TrimSpace(string(body)) != "" {
				return fmt.Errorf("protected capture cgroup still contains processes")
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("protected capture cgroup inspection incomplete: %w", err)
		}
	}
	return nil
}

type protectedCaptureRestartPlan struct {
	program string
	active  [][]string
}

type standaloneResourceID struct {
	Dev uint64 `json:"dev"`
	Ino uint64 `json:"ino"`
}
type standaloneLeaseState struct {
	UID            uint32                `json:"uid"`
	GroupName      string                `json:"group_name,omitempty"`
	Group          *standaloneResourceID `json:"group,omitempty"`
	Private        *standaloneResourceID `json:"private,omitempty"`
	PrivateKernel  *standaloneResourceID `json:"private_kernel,omitempty"`
	Public         *standaloneResourceID `json:"public,omitempty"`
	GroupPending   bool                  `json:"group_pending,omitempty"`
	PrivatePending bool                  `json:"private_pending,omitempty"`
	PublicPending  bool                  `json:"public_pending,omitempty"`
}
type standaloneLease struct {
	file      *os.File
	statePath string
	state     standaloneLeaseState
}

func acquireStandaloneLease(uid uint32) (*standaloneLease, error) {
	return acquireStandaloneLeaseAt("/run", uid)
}

func acquireStandaloneLeaseAt(root string, uid uint32) (*standaloneLease, error) {
	if os.Geteuid() != 0 || uid == 0 {
		return nil, fmt.Errorf("standalone capture lease requires root and a non-root user")
	}
	if err := protectedRootOwnedPath(root); err != nil {
		return nil, err
	}
	dir := filepath.Join(root, "telara-capture-leases")
	if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
		return nil, fmt.Errorf("standalone capture lease directory unavailable: %w", err)
	}
	if err := protectedRootOwnedPath(dir); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return nil, fmt.Errorf("standalone capture lease directory is not private")
	}
	path := filepath.Join(dir, strconv.FormatUint(uint64(uid), 10))
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, fmt.Errorf("standalone capture lease unavailable: %w", err)
	}
	file := os.NewFile(uintptr(fd), path)
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil || stat.Uid != 0 || stat.Nlink != 1 || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&07777 != 0600 {
		file.Close()
		return nil, fmt.Errorf("standalone capture lease is not root controlled")
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		file.Close()
		return nil, fmt.Errorf("standalone capture user is already supervised or its service has not exited: %w", err)
	}
	stateFD, err := unix.Open(path+".json", unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		file.Close()
		return nil, fmt.Errorf("standalone capture lease record unavailable: %w", err)
	}
	stateFile := os.NewFile(uintptr(stateFD), path+".json")
	if err := unix.Fstat(stateFD, &stat); err != nil || stat.Uid != 0 || stat.Nlink != 1 || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&07777 != 0600 {
		stateFile.Close()
		file.Close()
		return nil, fmt.Errorf("standalone capture lease record is not root controlled")
	}
	body, err := io.ReadAll(io.LimitReader(stateFile, 16385))
	if err != nil || len(body) > 16384 {
		stateFile.Close()
		file.Close()
		return nil, fmt.Errorf("standalone capture lease record is incomplete")
	}
	state := standaloneLeaseState{}
	if len(body) != 0 {
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&state); err != nil {
			stateFile.Close()
			file.Close()
			return nil, fmt.Errorf("standalone capture lease record is malformed")
		}
		if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) || state.UID != uid {
			stateFile.Close()
			file.Close()
			return nil, fmt.Errorf("standalone capture lease record is inconsistent")
		}
	} else {
		state.UID = uid
	}
	if err := stateFile.Close(); err != nil {
		file.Close()
		return nil, fmt.Errorf("standalone capture lease record close incomplete: %w", err)
	}
	return &standaloneLease{file: file, statePath: path + ".json", state: state}, nil
}

func (l *standaloneLease) write() error {
	body, err := json.Marshal(l.state)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(l.statePath), ".capture-lease-")
	if err != nil {
		return fmt.Errorf("standalone capture lease staging unavailable: %w", err)
	}
	defer os.Remove(tmp.Name())
	if err = tmp.Chmod(0600); err == nil {
		_, err = tmp.Write(body)
	}
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("standalone capture lease update incomplete: %w", err)
	}
	if err := os.Rename(tmp.Name(), l.statePath); err != nil {
		return fmt.Errorf("standalone capture lease replacement incomplete: %w", err)
	}
	dir, err := os.Open(filepath.Dir(l.statePath))
	if err != nil {
		return fmt.Errorf("standalone capture lease directory sync unavailable: %w", err)
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("standalone capture lease directory sync incomplete: %w", err)
	}
	return nil
}

func (l *standaloneLease) beginResource(path string, pending *bool) error {
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("standalone capture resource already exists: %s", path)
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("standalone capture resource state unavailable: %w", err)
	}
	*pending = true
	return l.write()
}

func standaloneResource(path string) (*standaloneResourceID, error) {
	var stat unix.Stat_t
	if err := unix.Lstat(path, &stat); err != nil {
		return nil, err
	}
	return &standaloneResourceID{Dev: uint64(stat.Dev), Ino: stat.Ino}, nil
}

func validStandaloneGroupName(name string, uid uint32) bool {
	prefix := fmt.Sprintf("telara-capture-sandbox-%d-", uid)
	if uid == 0 || !strings.HasPrefix(name, prefix) {
		return false
	}
	suffix := strings.TrimPrefix(name, prefix)
	decoded, err := hex.DecodeString(suffix)
	return err == nil && len(decoded) == 16 && hex.EncodeToString(decoded) == suffix
}

func protectedCaptureGroupPath(uid uint32) (string, error) {
	return protectedCaptureGroupPathAt(uid, "/run", "/sys/fs/cgroup/system.slice")
}

func protectedCaptureGroupPathAt(uid uint32, runDir, groupRoot string) (string, error) {
	if uid == 0 {
		return "", fmt.Errorf("protected capture group requires a non-root user")
	}
	canonical := filepath.Join(groupRoot, fmt.Sprintf("telara-capture-user@%d.service", uid))
	dir := filepath.Join(runDir, "telara-capture-leases")
	record := filepath.Join(dir, strconv.FormatUint(uint64(uid), 10)+".json")
	if _, err := os.Lstat(record); os.IsNotExist(err) {
		return canonical, nil
	} else if err != nil {
		return "", fmt.Errorf("protected capture group lease unavailable: %w", err)
	}
	for _, path := range []string{runDir, dir, record} {
		if err := protectedRootOwnedPath(path); err != nil {
			return "", err
		}
	}
	body, err := readProtectedInstallFile(record, 16384)
	if err != nil {
		return "", err
	}
	var state standaloneLeaseState
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&state); err != nil {
		return "", fmt.Errorf("protected capture group lease malformed")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) || state.UID != uid {
		return "", fmt.Errorf("protected capture group lease inconsistent")
	}
	if state.GroupName == "" && state.Group == nil && !state.GroupPending {
		return canonical, nil
	}
	if !validStandaloneGroupName(state.GroupName, uid) || state.Group == nil || state.GroupPending {
		return "", fmt.Errorf("protected capture group lease incomplete")
	}
	path := filepath.Join(groupRoot, state.GroupName)
	exists, err := validateStandaloneRecoveryPath(path, state.Group, os.ModeDir, 0)
	if err != nil {
		return "", fmt.Errorf("protected capture group identity unavailable: %w", err)
	}
	if !exists {
		return "", fmt.Errorf("protected capture group identity unavailable: path is absent")
	}
	return path, nil
}

func recoverStandaloneLease(l *standaloneLease) error {
	return recoverStandaloneLeaseAt(l, "/run", "/sys/fs/cgroup/system.slice")
}

func RecoverStandaloneSandbox(uid uint32) (result error) {
	if uid == 0 || os.Geteuid() != 0 {
		return fmt.Errorf("standalone capture recovery requires root and a non-root user")
	}
	if err := ownerVisibilityPreflight(); err != nil {
		return err
	}
	var fs unix.Statfs_t
	if err := unix.Statfs("/sys/fs/cgroup", &fs); err != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return fmt.Errorf("standalone capture recovery requires cgroup v2")
	}
	self, err := os.Stat("/proc/self/ns/cgroup")
	if err != nil {
		return fmt.Errorf("standalone capture cgroup namespace unavailable: %w", err)
	}
	host, err := os.Stat("/proc/1/ns/cgroup")
	if err != nil || !os.SameFile(self, host) {
		return fmt.Errorf("standalone capture recovery requires the host cgroup namespace")
	}
	lease, err := acquireStandaloneLease(uid)
	if err != nil {
		return err
	}
	defer func() {
		if err := lease.file.Close(); err != nil {
			result = errors.Join(result, fmt.Errorf("standalone capture lease close incomplete: %w", err))
		}
	}()
	return recoverStandaloneLease(lease)
}

func recoverStandaloneLeaseAt(l *standaloneLease, runDir, cgroupRoot string) error {
	if l == nil || l.file == nil || l.statePath == "" || l.state.UID == 0 {
		return fmt.Errorf("standalone capture lease is invalid")
	}
	uid := l.state.UID
	group := filepath.Join(cgroupRoot, fmt.Sprintf("telara-capture-user@%d.service", uid))
	if l.state.GroupName != "" {
		if !validStandaloneGroupName(l.state.GroupName, uid) {
			return fmt.Errorf("standalone capture group lease name invalid")
		}
		group = filepath.Join(cgroupRoot, l.state.GroupName)
	}
	private := filepath.Join(runDir, fmt.Sprintf("telara-capture-user-%d.sock", uid))
	privateStage := standalonePrivateStageAt(runDir, uid)
	public := filepath.Join(runDir, fmt.Sprintf("telara-capture-owner-%d.sock", uid))
	stage := standaloneReadinessStage(l)
	groupExists, err := validateStandaloneRecoveryPathPending(group, l.state.Group, l.state.GroupPending, os.ModeDir, 0)
	if err != nil && l.state.Group == nil && l.state.GroupPending && validStandaloneGroupName(l.state.GroupName, uid) {
		if parentErr := protectedRootOwnedPath(cgroupRoot); parentErr != nil {
			return parentErr
		}
		info, statErr := os.Lstat(group)
		if statErr != nil {
			return fmt.Errorf("standalone pending cgroup unavailable: %w", statErr)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0022 != 0 {
			return fmt.Errorf("standalone pending cgroup is not root controlled")
		}
		groupExists, err = true, nil
	}
	if err != nil {
		return err
	}
	privateExists, err := validateStandaloneRecoveryPathPending(private, l.state.Private, l.state.PrivatePending, os.ModeSocket, 0600)
	if err != nil {
		return err
	}
	privateStageExists, err := validateStandaloneStagingPath(privateStage, l.state.Private, l.state.PrivatePending, 0600)
	if err != nil {
		return err
	}
	if privateStageExists && privateExists {
		return fmt.Errorf("standalone capture private socket has conflicting published and staged paths")
	}
	publicExists, err := validateStandaloneRecoveryPathPending(public, l.state.Public, l.state.PublicPending, os.ModeSocket, 0666)
	if err != nil {
		return err
	}
	stageExists := false
	if l.state.Public == nil && l.state.PublicPending {
		info, stageErr := os.Lstat(stage)
		if stageErr != nil && !os.IsNotExist(stageErr) {
			return fmt.Errorf("standalone capture readiness staging unavailable: %w", stageErr)
		}
		if stageErr == nil {
			stat, ok := info.Sys().(*syscall.Stat_t)
			if !ok || stat.Uid != 0 || info.Mode()&os.ModeSocket == 0 {
				return fmt.Errorf("standalone capture readiness staging identity mismatch")
			}
			stageExists = true
		}
	} else {
		stageExists, err = validateStandaloneRecoveryPath(stage, l.state.Public, os.ModeSocket, 0666)
		if err != nil {
			return err
		}
	}
	if stageExists && publicExists {
		return fmt.Errorf("standalone capture readiness socket has conflicting published and staged paths")
	}
	if groupExists {
		if err := requireEmptyStandaloneCgroup(group); err != nil {
			return err
		}
	}
	if privateExists {
		if err := os.Remove(private); err != nil {
			return fmt.Errorf("standalone private socket recovery incomplete: %w", err)
		}
	}
	if privateStageExists {
		if err := os.Remove(privateStage); err != nil {
			return fmt.Errorf("standalone capture private staging recovery incomplete: %w", err)
		}
	}
	if publicExists {
		if err := os.Remove(public); err != nil {
			return fmt.Errorf("standalone readiness socket recovery incomplete: %w", err)
		}
	}
	if stageExists {
		if err := os.Remove(stage); err != nil {
			return fmt.Errorf("standalone readiness staging recovery incomplete: %w", err)
		}
	}
	if groupExists {
		if err := os.Remove(group); err != nil {
			return fmt.Errorf("standalone capture cgroup recovery incomplete: %w", err)
		}
	}
	l.state = standaloneLeaseState{UID: uid}
	return l.write()
}

func validateStandaloneStagingPath(path string, expected *standaloneResourceID, pending bool, mode os.FileMode) (bool, error) {
	if expected != nil || !pending {
		return validateStandaloneRecoveryPath(path, expected, os.ModeSocket, mode)
	}
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("standalone capture staging unavailable: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || info.Mode()&os.ModeSocket == 0 {
		return false, fmt.Errorf("standalone capture staging identity mismatch")
	}
	return true, nil
}

func validateStandaloneRecoveryPath(path string, expected *standaloneResourceID, kind os.FileMode, mode os.FileMode) (bool, error) {
	return validateStandaloneRecoveryPathPending(path, expected, false, kind, mode)
}

func validateStandaloneRecoveryPathPending(path string, expected *standaloneResourceID, pending bool, kind os.FileMode, mode os.FileMode) (bool, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("standalone capture recovery path unavailable: %w", err)
	}
	if expected == nil {
		if pending {
			return false, fmt.Errorf("standalone capture pending resource identity was not recorded: %s", path)
		}
		return false, fmt.Errorf("standalone capture recovery cannot establish ownership of %s", path)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || uint64(stat.Dev) != expected.Dev || stat.Ino != expected.Ino || info.Mode()&kind == 0 || (mode != 0 && info.Mode().Perm() != mode) {
		return false, fmt.Errorf("standalone capture recovery identity mismatch: %s", path)
	}
	return true, nil
}

func requireEmptyStandaloneCgroup(group string) error {
	return filepath.WalkDir(group, func(path string, item os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fmt.Errorf("standalone capture cgroup read incomplete: %w", walkErr)
		}
		if item.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("standalone capture cgroup contains a symlink")
		}
		if !item.IsDir() {
			return nil
		}
		if err := protectedRootOwnedPath(path); err != nil {
			return err
		}
		file, err := os.Open(filepath.Join(path, "cgroup.procs"))
		if err != nil {
			return fmt.Errorf("standalone capture cgroup processes unavailable: %w", err)
		}
		body, readErr := io.ReadAll(io.LimitReader(file, maxProtectedCgroupBytes+1))
		closeErr := file.Close()
		if readErr != nil || closeErr != nil || len(body) > maxProtectedCgroupBytes {
			return fmt.Errorf("standalone capture cgroup process listing incomplete")
		}
		if strings.TrimSpace(string(body)) != "" {
			return fmt.Errorf("standalone capture cgroup still contains processes")
		}
		return nil
	})
}

func InstallAndRestartProtectedCaptureAssets(ctx context.Context, source string) error {
	plan, err := snapshotProtectedCaptureServices(ctx)
	if err != nil {
		return err
	}
	return applyProtectedCaptureUpgrade(func() error { return InstallProtectedCaptureAssets(source) }, func() error { return plan.restart(context.Background()) })
}

func applyProtectedCaptureUpgrade(install, restart func() error) error {
	installErr := install()
	restartErr := restart()
	if installErr != nil && restartErr != nil {
		return fmt.Errorf("capture asset installation incomplete: %v; service recovery incomplete: %w", installErr, restartErr)
	}
	if installErr != nil {
		return fmt.Errorf("capture asset installation incomplete; previously active services restarted: %w", installErr)
	}
	if restartErr != nil {
		return fmt.Errorf("capture assets installed but service restart incomplete: %w", restartErr)
	}
	return nil
}

func snapshotProtectedCaptureServices(ctx context.Context) (*protectedCaptureRestartPlan, error) {
	if os.Geteuid() != 0 {
		return nil, fmt.Errorf("protected capture service restart requires root")
	}
	program, err := filepath.EvalSymlinks("/usr/bin/systemctl")
	if err != nil {
		return nil, fmt.Errorf("systemd control unavailable: %w", err)
	}
	if err := protectedRootOwnedPath(program); err != nil {
		return nil, err
	}
	restartCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	patterns := []string{"telara-capture-owner.socket", "telara-capture-user@*.socket", "telara-capture-owner.service", "telara-capture-user@*.service"}
	active := make([][]string, len(patterns))
	for i, pattern := range patterns {
		active[i], err = listActiveProtectedUnits(restartCtx, program, pattern)
		if err != nil {
			return nil, err
		}
	}
	return &protectedCaptureRestartPlan{program: program, active: active}, nil
}

func (plan *protectedCaptureRestartPlan) restart(ctx context.Context) error {
	if plan == nil || os.Geteuid() != 0 {
		return fmt.Errorf("protected capture restart plan unavailable")
	}
	if err := protectedRootOwnedPath(plan.program); err != nil {
		return err
	}
	restartCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	commands := [][]string{{"daemon-reload"}}
	for _, units := range plan.active {
		if len(units) != 0 {
			commands = append(commands, append([]string{"restart"}, units...))
		}
	}
	for _, args := range commands {
		cmd := exec.CommandContext(restartCtx, plan.program, args...)
		cmd.Env = []string{}
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("protected capture restart incomplete at %s: %w", strings.Join(args, " "), err)
		}
	}
	return nil
}

func listActiveProtectedUnits(ctx context.Context, program, pattern string) ([]string, error) {
	cmd := exec.CommandContext(ctx, program, "list-units", "--all", "--output=json", "--plain", "--no-legend", pattern)
	cmd.Env = []string{}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("protected capture unit listing unavailable: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("protected capture unit listing unavailable: %w", err)
	}
	const maxUnitListBytes = 4 << 20
	body, readErr := io.ReadAll(io.LimitReader(stdout, maxUnitListBytes+1))
	if readErr != nil || len(body) > maxUnitListBytes {
		stdout.Close()
	}
	waitErr := cmd.Wait()
	if readErr != nil || waitErr != nil || len(body) > maxUnitListBytes {
		return nil, fmt.Errorf("protected capture unit listing incomplete or exceeds %d bytes", maxUnitListBytes)
	}
	return activeProtectedUnitNames(body, pattern)
}

func activeProtectedUnitNames(body []byte, pattern string) ([]string, error) {
	var units []struct {
		Unit   string `json:"unit"`
		Active string `json:"active"`
	}
	if err := json.Unmarshal(body, &units); err != nil || units == nil {
		return nil, fmt.Errorf("protected capture unit listing malformed")
	}
	var active []string
	seen := make(map[string]bool)
	for _, unit := range units {
		matched, err := filepath.Match(pattern, unit.Unit)
		if err != nil || !matched || seen[unit.Unit] {
			return nil, fmt.Errorf("protected capture unit listing ambiguous")
		}
		if strings.HasPrefix(unit.Unit, "telara-capture-user@") {
			id := strings.TrimPrefix(unit.Unit, "telara-capture-user@")
			id, _, _ = strings.Cut(id, ".")
			uid, parseErr := strconv.ParseUint(id, 10, 32)
			if parseErr != nil || uid == 0 || strconv.FormatUint(uid, 10) != id {
				return nil, fmt.Errorf("protected capture unit has invalid UID: %s", unit.Unit)
			}
		}
		seen[unit.Unit] = true
		switch unit.Active {
		case "active":
			active = append(active, unit.Unit)
		case "inactive", "failed":
		default:
			return nil, fmt.Errorf("protected capture unit %s has transitional or unknown state %q", unit.Unit, unit.Active)
		}
	}
	return active, nil
}

func readProtectedInstallFile(path string, limit int64) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("protected capture asset unavailable: %w", err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("protected capture asset is not a regular file: %s", path)
	}
	body, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(body)) > limit || len(body) == 0 {
		return nil, fmt.Errorf("protected capture asset is empty, unreadable, or exceeds %d bytes: %s", limit, path)
	}
	return body, nil
}

func installProtectedAsset(path string, body []byte, mode os.FileMode) error {
	exists := false
	if err := protectedRootOwnedPath(path); err == nil {
		exists = true
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("installed protected capture asset is not a regular file: %s", path)
		}
		if info.Mode().Perm() == mode && info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) == 0 {
			current, err := readProtectedInstallFile(path, int64(len(body)))
			if err == nil && bytes.Equal(current, body) {
				return nil
			}
		}
	} else if _, statErr := os.Lstat(path); !os.IsNotExist(statErr) {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".telara-capture-")
	if err != nil {
		return fmt.Errorf("cannot stage protected capture asset: %w", err)
	}
	defer os.Remove(tmp.Name())
	if err = tmp.Chmod(mode); err == nil {
		_, err = tmp.Write(body)
	}
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("cannot write protected capture asset: %w", err)
	}
	if exists {
		if err := os.Rename(tmp.Name(), path); err != nil {
			return fmt.Errorf("cannot replace protected capture asset: %w", err)
		}
	} else if err := os.Link(tmp.Name(), path); err != nil {
		return fmt.Errorf("cannot install protected capture asset without overwriting a concurrent file: %w", err)
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("protected capture asset installed but directory sync failed: %w", err)
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("protected capture asset installed but directory sync failed: %w", err)
	}
	return nil
}

func ConfigureProtectedCaptureService(ctx context.Context, uid uint32, enable bool) error {
	return configureProtectedCaptureService(ctx, uid, enable, false)
}

func ConfigureProtectedCaptureSandboxService(ctx context.Context, uid uint32) error {
	return configureProtectedCaptureService(ctx, uid, true, true)
}

func configureProtectedCaptureService(ctx context.Context, uid uint32, enable, sandbox bool) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("protected capture service configuration requires root")
	}
	if uid == 0 {
		return fmt.Errorf("protected capture service requires a non-root user")
	}
	account, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil || account == nil || account.Uid != strconv.FormatUint(uint64(uid), 10) {
		return fmt.Errorf("protected capture user is unavailable")
	}
	for _, path := range []string{"/", "/usr", "/usr/local", "/usr/local/libexec", protectedCaptureBinary, "/etc", "/etc/systemd", "/etc/systemd/system", "/etc/systemd/system/telara-capture-owner.socket", "/etc/systemd/system/telara-capture-owner.service", "/etc/systemd/system/telara-capture-user@.service", "/etc/systemd/system/telara-capture-user@.socket"} {
		if err := protectedRootOwnedPath(path); err != nil {
			return err
		}
	}
	if enable {
		if err := ownerVisibilityPreflight(); err != nil {
			return err
		}
		ptrace, err := os.ReadFile("/proc/sys/kernel/yama/ptrace_scope")
		if err != nil || !protectedPtraceScope(string(ptrace)) {
			return fmt.Errorf("protected capture service requires ptrace_scope 2 or 3")
		}
		if err := configureProtectedSandboxOverride(uid, sandbox); err != nil {
			return err
		}
	}
	systemctl, err := filepath.EvalSymlinks("/usr/bin/systemctl")
	if err != nil {
		return fmt.Errorf("systemd control unavailable: %w", err)
	}
	if err := protectedRootOwnedPath(systemctl); err != nil {
		return err
	}
	unit := fmt.Sprintf("telara-capture-user@%d.service", uid)
	socket := fmt.Sprintf("telara-capture-user@%d.socket", uid)
	args := []string{"disable", "--now", unit, socket}
	if enable {
		args = []string{"enable", "--now", "telara-capture-owner.socket", socket, unit}
	}
	commandCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if enable {
		reload := exec.CommandContext(commandCtx, systemctl, "daemon-reload")
		reload.Env = []string{}
		if err := reload.Run(); err != nil {
			return fmt.Errorf("protected capture service manager reload failed: %w", err)
		}
	}
	cmd := exec.CommandContext(commandCtx, systemctl, args...)
	cmd.Env = []string{}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("protected capture service operation failed; units may be partially changed: %w", err)
	}
	if enable {
		restart := exec.CommandContext(commandCtx, systemctl, "restart", unit)
		restart.Env = []string{}
		if err := restart.Run(); err != nil {
			return fmt.Errorf("protected capture service enabled but restart failed: %w", err)
		}
	}
	return nil
}

func configureProtectedSandboxOverride(uid uint32, sandbox bool) error {
	if uid == 0 {
		return fmt.Errorf("protected capture service requires a non-root user")
	}
	dir := filepath.Join("/etc/systemd/system", fmt.Sprintf("telara-capture-user@%d.service.d", uid))
	path := filepath.Join(dir, "telara-sandbox.conf")
	content := []byte("[Service]\nExecStart=\nExecStart=" + protectedCaptureBinary + " capture run --config-file " + protectedSandboxConfigPath(uid) + "\n")
	if sandbox {
		for _, parent := range []string{"/etc", "/etc/telara", protectedSandboxConfigPath(uid), "/etc/systemd", "/etc/systemd/system"} {
			if err := protectedRootOwnedPath(parent); err != nil {
				return err
			}
		}
		info, err := os.Stat(protectedSandboxConfigPath(uid))
		if err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("protected sandbox config is not a regular file")
		}
		if err := os.Mkdir(dir, 0755); err != nil && !os.IsExist(err) {
			return fmt.Errorf("protected sandbox unit directory unavailable: %w", err)
		}
		if err := protectedRootOwnedPath(dir); err != nil {
			return err
		}
		if _, err := os.Lstat(path); err == nil {
			if err := protectedRootOwnedPath(path); err != nil {
				return err
			}
			existing, err := readProtectedInstallFile(path, int64(len(content)))
			if err != nil || !bytes.Equal(existing, content) {
				return fmt.Errorf("protected sandbox unit override is not managed by capture")
			}
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("protected sandbox unit override unavailable: %w", err)
		}
		return installProtectedAsset(path, content, 0644)
	}
	info, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !info.IsDir() {
		return fmt.Errorf("protected sandbox unit directory unavailable")
	}
	if err := protectedRootOwnedPath(dir); err != nil {
		return err
	}
	_, err = os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("protected sandbox unit override unavailable: %w", err)
	}
	if err := protectedRootOwnedPath(path); err != nil {
		return err
	}
	existing, err := readProtectedInstallFile(path, int64(len(content)))
	if err != nil || !bytes.Equal(existing, content) {
		return fmt.Errorf("protected sandbox unit override is not managed by capture")
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("protected sandbox unit override removal failed: %w", err)
	}
	return nil
}

func CheckProtectedCaptureServiceStopped(ctx context.Context, uid uint32) error {
	if uid == 0 {
		return fmt.Errorf("protected capture service requires a non-root user")
	}
	for path, expected := range map[string]uint64{
		"/proc/self/ns/pid":  initialPIDNamespace,
		"/proc/self/ns/user": initialUserNamespace,
	} {
		var st syscall.Stat_t
		if err := syscall.Stat(path, &st); err != nil || st.Ino != expected {
			return fmt.Errorf("protected capture service host namespace unavailable: %s", path)
		}
	}
	selfCgroup, err := os.Stat("/proc/self/ns/cgroup")
	if err != nil {
		return fmt.Errorf("protected capture service cgroup namespace unavailable: %w", err)
	}
	hostCgroup, err := os.Stat("/proc/1/ns/cgroup")
	if err != nil || !os.SameFile(selfCgroup, hostCgroup) {
		return fmt.Errorf("protected capture service host cgroup namespace unavailable")
	}
	for _, path := range []string{"/etc", "/etc/systemd", "/etc/systemd/system", "/etc/systemd/system/telara-capture-user@.service", "/etc/systemd/system/telara-capture-user@.socket"} {
		if err := protectedRootOwnedPath(path); err != nil {
			return err
		}
	}
	systemctl, err := filepath.EvalSymlinks("/usr/bin/systemctl")
	if err != nil {
		return fmt.Errorf("systemd control unavailable: %w", err)
	}
	if err := protectedRootOwnedPath(systemctl); err != nil {
		return err
	}
	commandCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(commandCtx, systemctl, "show", fmt.Sprintf("telara-capture-user@%d.service", uid), "--property=LoadState,ActiveState,UnitFileState")
	cmd.Env = []string{}
	output, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("protected capture service status unavailable: %w", err)
	}
	if err := protectedCaptureStoppedState(string(output)); err != nil {
		return err
	}
	cmd = exec.CommandContext(commandCtx, systemctl, "show", fmt.Sprintf("telara-capture-user@%d.socket", uid), "--property=LoadState,ActiveState,UnitFileState")
	cmd.Env = []string{}
	output, err = cmd.Output()
	if err != nil {
		return fmt.Errorf("protected capture socket status unavailable: %w", err)
	}
	if err := protectedCaptureStoppedState(string(output)); err != nil {
		return fmt.Errorf("protected capture socket is not stopped: %w", err)
	}
	var fs unix.Statfs_t
	if err := unix.Statfs("/sys/fs/cgroup", &fs); err != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return fmt.Errorf("protected capture service cgroup unavailable")
	}
	for _, path := range []string{"/sys/fs/cgroup", "/sys/fs/cgroup/system.slice"} {
		if err := protectedRootOwnedPath(path); err != nil {
			return err
		}
	}
	path := filepath.Join("/sys/fs/cgroup/system.slice", fmt.Sprintf("telara-capture-user@%d.service", uid), "cgroup.procs")
	_, err = os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("protected capture service process state unavailable: %w", err)
	}
	if err := protectedRootOwnedPath(path); err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("protected capture service process state unavailable: %w", err)
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, maxProtectedCgroupBytes+1))
	if err != nil || len(body) > maxProtectedCgroupBytes {
		return fmt.Errorf("protected capture service process state incomplete")
	}
	if strings.TrimSpace(string(body)) != "" {
		return fmt.Errorf("protected capture service still has processes")
	}
	return nil
}

func protectedCaptureStoppedState(output string) error {
	values := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(output), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok || (key != "LoadState" && key != "ActiveState" && key != "UnitFileState") {
			return fmt.Errorf("protected capture service status is malformed")
		}
		if _, exists := values[key]; exists {
			return fmt.Errorf("protected capture service status is ambiguous")
		}
		values[key] = value
	}
	if values["LoadState"] != "loaded" || values["UnitFileState"] != "disabled" || (values["ActiveState"] != "inactive" && values["ActiveState"] != "failed") {
		return fmt.Errorf("protected capture service is not confirmed disabled and stopped")
	}
	return nil
}

func serveOwnerEvidence(ctx context.Context, unixListener *net.UnixListener, handle func(*net.UnixConn) error) error {
	var mu sync.Mutex
	active := make(map[*net.UnixConn]uint32)
	counts := make(map[uint32]int)
	stopped := make(chan struct{})
	defer close(stopped)
	go func() {
		select {
		case <-ctx.Done():
			unixListener.Close()
			mu.Lock()
			for conn := range active {
				conn.Close()
			}
			mu.Unlock()
		case <-stopped:
		}
	}()
	for {
		conn, err := unixListener.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("capture owner helper accept: %w", err)
		}
		_ = conn.SetDeadline(time.Now().Add(ownerRequestDeadline))
		creds, err := ownerPeerCredentials(conn)
		mu.Lock()
		admitted := err == nil && ctx.Err() == nil && len(active) < ownerMaxConnections && counts[creds.Uid] < ownerMaxConnectionsPerUID
		if admitted {
			active[conn] = creds.Uid
			counts[creds.Uid]++
		}
		mu.Unlock()
		if !admitted {
			_ = conn.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
			_ = json.NewEncoder(conn).Encode(ownerEvidenceResponse{Error: "owner evidence unavailable: peer or service capacity exceeded"})
			conn.Close()
			continue
		}
		go func() {
			defer func() {
				conn.Close()
				mu.Lock()
				uid := active[conn]
				delete(active, conn)
				counts[uid]--
				if counts[uid] == 0 {
					delete(counts, uid)
				}
				mu.Unlock()
			}()
			if err := handle(conn); err != nil {
				log.Printf("capture owner evidence refused: %v", RedactError(err))
				_ = json.NewEncoder(conn).Encode(ownerEvidenceResponse{Error: "owner evidence unavailable; see helper logs"})
			}
		}()
	}
}

func ownerPeerCredentials(conn *net.UnixConn) (*unix.Ucred, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return nil, err
	}
	var creds *unix.Ucred
	var peerErr error
	if err := raw.Control(func(fd uintptr) { creds, peerErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil {
		return nil, err
	}
	if peerErr != nil || creds == nil {
		return nil, fmt.Errorf("capture owner helper cannot authenticate peer: %v", peerErr)
	}
	return creds, nil
}

func handleOwnerEvidence(conn *net.UnixConn) error {
	return handleOwnerEvidenceContext(context.Background(), conn)
}

func handleOwnerEvidenceContext(parent context.Context, conn *net.UnixConn) error {
	return handleOwnerEvidenceWithProof(parent, conn, nil)
}

func handleOwnerEvidenceWithProof(parent context.Context, conn *net.UnixConn, checkService func() error) error {
	creds, err := ownerPeerCredentials(conn)
	if err != nil {
		return err
	}
	return handleOwnerEvidenceForUID(parent, conn, creds.Uid, checkService)
}

func handleOwnerEvidenceForService(parent context.Context, conn *net.UnixConn, peer *ownerPeerProcess) error {
	if err := verifyOwnerServicePeer(peer); err != nil {
		return err
	}
	return handleOwnerEvidenceForUID(parent, conn, peer.uid, func() error { return verifyOwnerServicePeer(peer) })
}

func handleOwnerEvidenceForUID(parent context.Context, conn *net.UnixConn, requester uint32, checkService func() error) error {
	ctx, cancel := context.WithTimeout(parent, ownerRequestDeadline)
	defer cancel()
	if err := ownerVisibilityPreflight(); err != nil {
		return err
	}
	data, control := make([]byte, 1), make([]byte, unix.CmsgSpace(4))
	n, controlN, flags, _, readErr := conn.ReadMsgUnix(data, control)
	messages, err := unix.ParseSocketControlMessage(control[:controlN])
	if err != nil {
		return fmt.Errorf("capture owner helper control message: %w", err)
	}
	var fds []int
	for _, message := range messages {
		rights, parseErr := unix.ParseUnixRights(&message)
		if parseErr != nil {
			for _, fd := range fds {
				unix.Close(fd)
			}
			return fmt.Errorf("capture owner helper descriptor: %w", parseErr)
		}
		fds = append(fds, rights...)
	}
	if readErr == nil && n == 1 && data[0] == 0 && flags&(unix.MSG_CTRUNC|unix.MSG_TRUNC) == 0 && len(messages) == 0 {
		if checkService != nil {
			if err := checkService(); err != nil {
				return err
			}
		}
		return json.NewEncoder(conn).Encode(ownerEvidenceResponse{Ready: true})
	}
	if readErr != nil || n != 1 || flags&(unix.MSG_CTRUNC|unix.MSG_TRUNC) != 0 || len(messages) != 1 {
		for _, fd := range fds {
			unix.Close(fd)
		}
		return fmt.Errorf("capture owner helper socket transfer incomplete")
	}
	if len(fds) != 1 {
		for _, fd := range fds {
			unix.Close(fd)
		}
		return fmt.Errorf("capture owner helper requires one socket descriptor")
	}
	var extra [1]byte
	if n, err := conn.Read(extra[:]); n != 0 || err != io.EOF {
		for _, fd := range fds {
			unix.Close(fd)
		}
		return fmt.Errorf("capture owner helper request has trailing or incomplete data")
	}
	file := os.NewFile(uintptr(fds[0]), "capture-peer")
	if file == nil {
		unix.Close(fds[0])
		return fmt.Errorf("capture owner helper descriptor unavailable")
	}
	defer file.Close()
	if err := requireSocketNetworkNamespace(fds[0]); err != nil {
		return err
	}
	duplicate, err := net.FileConn(file)
	if err != nil {
		return fmt.Errorf("capture owner helper requires a connected socket: %w", err)
	}
	defer duplicate.Close()
	if _, ok := duplicate.(*net.TCPConn); !ok {
		return fmt.Errorf("capture owner helper requires a TCP connection")
	}
	uid, caller, err := identifyLinuxContext(ctx, duplicate, "/proc")
	if err != nil {
		return err
	}
	if err := authorizeOwnerUID(requester, uid); err != nil {
		return err
	}
	if checkService != nil {
		if err := checkService(); err != nil {
			return err
		}
	}
	clean := redactCaller(caller)
	return json.NewEncoder(conn).Encode(ownerEvidenceResponse{Caller: &clean})
}

type ownerEvidenceResponse struct {
	Caller *recordedCaller `json:"caller,omitempty"`
	Error  string          `json:"error,omitempty"`
	Ready  bool            `json:"ready,omitempty"`
}

func authorizeOwnerUID(requester uint32, owner int) error {
	if owner < 0 || uint64(owner) != uint64(requester) {
		return fmt.Errorf("capture owner helper peer is not the connection owner")
	}
	return nil
}

func requireSocketNetworkNamespace(fd int) error {
	nsFD, err := unix.IoctlRetInt(fd, unix.SIOCGSKNS)
	if err != nil {
		return fmt.Errorf("capture owner helper cannot establish socket network namespace: %w", err)
	}
	defer unix.Close(nsFD)
	var socketNS, currentNS unix.Stat_t
	if err := unix.Fstat(nsFD, &socketNS); err != nil {
		return fmt.Errorf("capture owner helper socket namespace: %w", err)
	}
	if err := unix.Stat("/proc/self/ns/net", &currentNS); err != nil {
		return fmt.Errorf("capture owner helper network namespace: %w", err)
	}
	if socketNS.Dev != currentNS.Dev || socketNS.Ino != currentNS.Ino {
		return fmt.Errorf("capture owner helper cannot inspect the socket network namespace")
	}
	return nil
}

const (
	initialPIDNamespace  = 0xeffffffc
	initialUserNamespace = 0xeffffffd
	ownerSocketPath      = "/run/telara-capture-owner.sock"
)

func standaloneOwnerSocketPath(uid uint32) string {
	return fmt.Sprintf("/run/telara-capture-owner-%d.sock", uid)
}

func ownerReadinessSocketPath(uid uint32) (string, error) {
	if uid == 0 {
		return "", fmt.Errorf("capture readiness requires a non-root service user")
	}
	path := standaloneOwnerSocketPath(uid)
	if _, err := os.Lstat(path); err == nil {
		return path, nil
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("capture readiness socket state unavailable: %w", err)
	}
	return ownerSocketPath, nil
}

type protectedCaptureResult struct {
	uid    int
	caller recordedCaller
	err    error
}
type protectedCaptureRequest struct {
	conn     *net.TCPConn
	result   chan protectedCaptureResult
	deadline time.Time
}
type protectedCaptureChannel struct {
	requests chan protectedCaptureRequest
	done     chan struct{}
}

var protectedCaptureChannelState struct {
	sync.RWMutex
	active *protectedCaptureChannel
}

func StartProtectedCaptureChannel(ctx context.Context) (<-chan error, error) {
	uid := os.Getuid()
	if uid <= 0 {
		return nil, fmt.Errorf("protected capture channel requires a non-root user")
	}
	path := fmt.Sprintf("/run/telara-capture-user-%d.sock", uid)
	if err := protectedRootOwnedPath("/run"); err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("protected capture channel unavailable: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0600 {
		return nil, fmt.Errorf("protected capture channel is not root controlled")
	}
	file := os.NewFile(3, "protected-capture-listener")
	if file == nil {
		return nil, fmt.Errorf("protected capture activated listener unavailable")
	}
	defer file.Close()
	listener, err := net.FileListener(file)
	if err != nil {
		return nil, fmt.Errorf("protected capture activated listener unavailable: %w", err)
	}
	unixListener, ok := listener.(*net.UnixListener)
	if !ok || (unixListener.Addr().String() != path && unixListener.Addr().String() != standalonePrivateStageAt("/run", uint32(uid))) {
		listener.Close()
		return nil, fmt.Errorf("protected capture activated listener mismatch")
	}
	if unixListener.Addr().String() == standalonePrivateStageAt("/run", uint32(uid)) {
		if err := protectedRootOwnedPath("/run/telara-capture-leases"); err != nil {
			listener.Close()
			return nil, err
		}
	}
	channel := &protectedCaptureChannel{requests: make(chan protectedCaptureRequest, ownerMaxQueuedRequests), done: make(chan struct{})}
	protectedCaptureChannelState.Lock()
	if protectedCaptureChannelState.active != nil {
		protectedCaptureChannelState.Unlock()
		listener.Close()
		return nil, fmt.Errorf("protected capture channel already active")
	}
	protectedCaptureChannelState.active = channel
	protectedCaptureChannelState.Unlock()
	errs := make(chan error, 1)
	go func() {
		defer close(errs)
		defer close(channel.done)
		defer listener.Close()
		defer func() {
			protectedCaptureChannelState.Lock()
			if protectedCaptureChannelState.active == channel {
				protectedCaptureChannelState.active = nil
			}
			protectedCaptureChannelState.Unlock()
		}()
		stop := make(chan struct{})
		defer close(stop)
		go func() {
			select {
			case <-ctx.Done():
				listener.Close()
			case <-stop:
			}
		}()
		slots := make(chan struct{}, ownerMaxConnections)
		for {
			peer, err := unixListener.AcceptUnix()
			if err != nil {
				if ctx.Err() == nil {
					errs <- fmt.Errorf("protected capture channel accept failed: %w", err)
				}
				return
			}
			credentials, err := ownerPeerCredentials(peer)
			if err != nil || credentials.Uid != 0 {
				peer.Close()
				continue
			}
			select {
			case slots <- struct{}{}:
				go func() { defer func() { <-slots; peer.Close() }(); serveProtectedCapturePeer(ctx, channel, peer) }()
			default:
				peer.Close()
			}
		}
	}()
	return errs, nil
}

func serveProtectedCapturePeer(ctx context.Context, channel *protectedCaptureChannel, peer *net.UnixConn) {
	_ = peer.SetDeadline(time.Now().Add(ownerRequestDeadline))
	var challenge [1]byte
	if _, err := io.ReadFull(peer, challenge[:]); err != nil || (challenge[0] != 1 && challenge[0] != 2) {
		return
	}
	if challenge[0] == 2 {
		_, _ = peer.Write([]byte{1})
		return
	}
	var request protectedCaptureRequest
	for {
		select {
		case <-ctx.Done():
			return
		case <-channel.done:
			return
		case request = <-channel.requests:
		}
		if time.Now().Before(request.deadline) {
			break
		}
		request.result <- protectedCaptureResult{err: fmt.Errorf("protected capture channel request timed out")}
	}
	if err := peer.SetDeadline(time.Now().Add(ownerRequestDeadline)); err != nil {
		request.result <- protectedCaptureResult{err: err}
		return
	}
	result := protectedCaptureResult{err: fmt.Errorf("protected capture owner evidence incomplete")}
	defer func() { request.result <- result }()
	if n, err := peer.Write([]byte{1}); err != nil || n != 1 {
		return
	}
	var ack [1]byte
	if _, err := io.ReadFull(peer, ack[:]); err != nil || ack[0] != 1 {
		return
	}
	file, err := request.conn.File()
	if err != nil {
		result.err = fmt.Errorf("protected capture socket unavailable: %w", err)
		return
	}
	defer file.Close()
	n, oobn, err := peer.WriteMsgUnix([]byte{1}, unix.UnixRights(int(file.Fd())), nil)
	if err != nil || n != 1 || oobn == 0 {
		return
	}
	if err := peer.CloseWrite(); err != nil {
		return
	}
	var response ownerEvidenceResponse
	if err := json.NewDecoder(io.LimitReader(peer, 1<<20)).Decode(&response); err != nil {
		return
	}
	if response.Error != "" {
		result.err = fmt.Errorf("protected capture owner evidence refused: %s", response.Error)
		return
	}
	if validateReportedOwnerCaller(response.Caller) != nil {
		return
	}
	result = protectedCaptureResult{uid: os.Getuid(), caller: *response.Caller}
}

func identifyViaProtectedCaptureChannel(conn net.Conn) (int, recordedCaller, error) {
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return 0, recordedCaller{}, fmt.Errorf("protected capture owner evidence requires TCP")
	}
	protectedCaptureChannelState.RLock()
	channel := protectedCaptureChannelState.active
	protectedCaptureChannelState.RUnlock()
	if channel == nil {
		return 0, recordedCaller{}, fmt.Errorf("protected capture channel unavailable")
	}
	request := protectedCaptureRequest{conn: tcp, result: make(chan protectedCaptureResult, 1), deadline: time.Now().Add(ownerRequestDeadline)}
	timer := time.NewTimer(ownerRequestDeadline)
	defer timer.Stop()
	select {
	case <-channel.done:
		return 0, recordedCaller{}, fmt.Errorf("protected capture channel stopped")
	case channel.requests <- request:
	default:
		return 0, recordedCaller{}, fmt.Errorf("protected capture channel request capacity exceeded")
	}
	select {
	case <-channel.done:
		return 0, recordedCaller{}, fmt.Errorf("protected capture channel stopped")
	case <-timer.C:
		return 0, recordedCaller{}, fmt.Errorf("protected capture channel request timed out")
	case result := <-request.result:
		return result.uid, result.caller, result.err
	}
}

func CheckOwnerHelperSocket() error {
	statePath, err := StatePath()
	if err != nil {
		return err
	}
	state, err := readStateFile(statePath)
	if err != nil || state.Port <= 0 || state.Port > 65535 {
		return fmt.Errorf("capture readiness state or port unavailable")
	}
	return CheckOwnerHelperSocketForPort(state.Port)
}

func CheckOwnerHelperSocketForPort(port int) error {
	if port <= 0 || port > 65535 {
		return fmt.Errorf("capture readiness port invalid")
	}
	path, err := ownerReadinessSocketPath(uint32(os.Getuid()))
	if err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("capture owner helper socket unavailable: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("capture owner helper socket is not a root-owned Unix socket")
	}
	connection, err := net.DialTimeout("unix", path, ownerRequestDeadline)
	if err != nil {
		return fmt.Errorf("capture owner helper unavailable: %w", err)
	}
	conn, ok := connection.(*net.UnixConn)
	if !ok {
		connection.Close()
		return fmt.Errorf("capture owner helper is not a Unix connection")
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var peer *unix.Ucred
	var peerErr error
	if err := raw.Control(func(fd uintptr) { peer, peerErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil {
		return err
	}
	if peerErr != nil || peer == nil || peer.Uid != 0 {
		return fmt.Errorf("capture owner helper is not authenticated as root")
	}
	var challenge [1]byte
	if _, err := io.ReadFull(conn, challenge[:]); err != nil || challenge[0] != 0x52 {
		return fmt.Errorf("capture owner helper readiness challenge unavailable")
	}
	var request [3]byte
	binary.BigEndian.PutUint16(request[1:], uint16(port))
	n, err := conn.Write(request[:])
	if err != nil {
		return fmt.Errorf("capture owner helper probe: %w", err)
	}
	if n != len(request) {
		return fmt.Errorf("capture owner helper probe was incomplete")
	}
	if err := conn.CloseWrite(); err != nil {
		return fmt.Errorf("capture owner helper probe completion: %w", err)
	}
	var response ownerEvidenceResponse
	if err := json.NewDecoder(io.LimitReader(conn, 4096)).Decode(&response); err != nil {
		return fmt.Errorf("capture owner helper probe incomplete: %w", err)
	}
	if !response.Ready || response.Error != "" {
		return fmt.Errorf("capture owner helper is not ready: %s", response.Error)
	}
	return nil
}

func identifyViaOwnerHelper(conn net.Conn) (int, recordedCaller, error) {
	rootSandboxEvidenceState.Lock()
	rootActive := rootSandboxEvidenceState.active
	rootSandboxEvidenceState.Unlock()
	if rootActive {
		return identifyRootSandboxOwner(conn)
	}
	return identifyViaProtectedCaptureChannel(conn)
}

func identifyViaPublicOwnerHelper(conn net.Conn) (int, recordedCaller, error) {
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return 0, recordedCaller{}, fmt.Errorf("capture owner evidence requires TCP")
	}
	unixConn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: ownerSocketPath, Net: "unix"})
	if err != nil {
		return 0, recordedCaller{}, fmt.Errorf("capture owner helper unavailable: %w", err)
	}
	defer unixConn.Close()
	unixConn.SetDeadline(time.Now().Add(10 * time.Second))
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return 0, recordedCaller{}, err
	}
	var creds *unix.Ucred
	var peerErr error
	if err := raw.Control(func(fd uintptr) { creds, peerErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil {
		return 0, recordedCaller{}, err
	}
	if peerErr != nil || creds == nil || creds.Uid != 0 {
		return 0, recordedCaller{}, fmt.Errorf("capture owner helper is not authenticated as root")
	}
	file, err := tcp.File()
	if err != nil {
		return 0, recordedCaller{}, fmt.Errorf("capture owner helper socket: %w", err)
	}
	defer file.Close()
	if n, err := unixConn.Write([]byte{1}); err != nil {
		return 0, recordedCaller{}, fmt.Errorf("capture owner helper request marker: %w", err)
	} else if n != 1 {
		return 0, recordedCaller{}, fmt.Errorf("capture owner helper request marker incomplete")
	}
	n, oobn, err := unixConn.WriteMsgUnix([]byte{1}, unix.UnixRights(int(file.Fd())), nil)
	if err != nil || n != 1 || oobn == 0 {
		return 0, recordedCaller{}, fmt.Errorf("capture owner helper socket transfer failed")
	}
	if err := unixConn.CloseWrite(); err != nil {
		return 0, recordedCaller{}, fmt.Errorf("capture owner helper request completion: %w", err)
	}
	var result ownerEvidenceResponse
	if err := json.NewDecoder(io.LimitReader(unixConn, 1<<20)).Decode(&result); err != nil {
		return 0, recordedCaller{}, fmt.Errorf("capture owner helper evidence incomplete: %w", err)
	}
	if result.Error != "" {
		return 0, recordedCaller{}, fmt.Errorf("capture owner helper: %s", result.Error)
	}
	if validateReportedOwnerCaller(result.Caller) != nil {
		return 0, recordedCaller{}, fmt.Errorf("capture owner helper returned incomplete evidence")
	}
	return os.Getuid(), *result.Caller, nil
}

func ownerVisibilityPreflight() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("capture owner evidence requires a privileged helper")
	}
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return fmt.Errorf("capture owner evidence cannot inspect capabilities: %w", err)
	}
	if err := requireOwnerCapabilities(string(status)); err != nil {
		return err
	}
	lsms, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil {
		return fmt.Errorf("capture owner evidence cannot inspect security modules: %w", err)
	}
	appArmor := ""
	if containsLSM(string(lsms), "apparmor") {
		label, err := os.ReadFile("/proc/self/attr/apparmor/current")
		if err != nil {
			return fmt.Errorf("capture owner evidence cannot inspect AppArmor confinement: %w", err)
		}
		appArmor = string(label)
	}
	if err := requireKnownVisibility(string(lsms), appArmor); err != nil {
		return err
	}
	var fs unix.Statfs_t
	if err := unix.Statfs("/proc", &fs); err != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return fmt.Errorf("capture owner evidence requires procfs mounted at /proc")
	}
	for path, expected := range map[string]uint64{
		"/proc/self/ns/pid":  initialPIDNamespace,
		"/proc/1/ns/pid":     initialPIDNamespace,
		"/proc/self/ns/user": initialUserNamespace,
	} {
		var st syscall.Stat_t
		if err := syscall.Stat(path, &st); err != nil || st.Ino != expected {
			return fmt.Errorf("capture owner evidence cannot establish host namespace: %s", path)
		}
	}
	info, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return fmt.Errorf("capture owner evidence cannot inspect proc mount: %w", err)
	}
	return checkProcMount(string(info))
}

func containsLSM(lsms, name string) bool {
	for _, module := range strings.Split(strings.TrimSpace(lsms), ",") {
		if strings.TrimSpace(module) == name {
			return true
		}
	}
	return false
}

func requireKnownVisibility(lsms, appArmor string) error {
	modules := strings.Split(strings.TrimSpace(lsms), ",")
	hasCapability := false
	for _, module := range modules {
		switch strings.TrimSpace(module) {
		case "capability":
			hasCapability = true
		case "yama", "lockdown":
		case "apparmor":
			if strings.TrimSpace(appArmor) != "unconfined" {
				return fmt.Errorf("capture owner evidence requires an unconfined AppArmor helper")
			}
		default:
			return fmt.Errorf("capture owner evidence cannot establish visibility for security module %q", module)
		}
	}
	if !hasCapability {
		return fmt.Errorf("capture owner evidence security module list is incomplete")
	}
	return nil
}

func requireOwnerCapabilities(status string) error {
	for _, line := range strings.Split(status, "\n") {
		if !strings.HasPrefix(line, "CapEff:") {
			continue
		}
		bits, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "CapEff:")), 16, 64)
		const required = uint64(1<<unix.CAP_SYS_PTRACE | 1<<unix.CAP_DAC_READ_SEARCH | 1<<unix.CAP_NET_ADMIN)
		if err != nil || bits&required != required {
			return fmt.Errorf("capture owner evidence lacks required process and network capabilities")
		}
		return nil
	}
	return fmt.Errorf("capture owner evidence capability status is missing")
}

func checkProcMount(mountInfo string) error {
	found := false
	for _, line := range strings.Split(mountInfo, "\n") {
		parts := strings.SplitN(line, " - ", 2)
		if len(parts) != 2 {
			if strings.TrimSpace(line) != "" {
				return fmt.Errorf("capture owner evidence has malformed mount information")
			}
			continue
		}
		left, right := strings.Fields(parts[0]), strings.Fields(parts[1])
		if len(left) < 6 || len(right) < 3 {
			return fmt.Errorf("capture owner evidence has malformed mount information")
		}
		if left[4] != "/proc" {
			continue
		}
		if found || right[0] != "proc" || left[3] != "/" {
			return fmt.Errorf("capture owner evidence cannot establish proc mount visibility")
		}
		found = true
		for _, option := range strings.Split(left[5]+","+right[2], ",") {
			if strings.HasPrefix(option, "hidepid=") && option != "hidepid=0" && option != "hidepid=off" {
				return fmt.Errorf("capture owner evidence cannot enumerate hidden processes")
			}
			if option == "subset=pid" {
				return fmt.Errorf("capture owner evidence cannot use restricted procfs")
			}
		}
	}
	if !found {
		return fmt.Errorf("capture owner evidence cannot locate proc mount")
	}
	return nil
}
