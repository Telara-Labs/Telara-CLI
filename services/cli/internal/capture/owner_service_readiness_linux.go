package capture

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const maxProtectedCgroupBytes = 1 << 20

func checkProtectedCaptureProcess(uid uint32) error {
	peer, err := pinProtectedCaptureProcess(uid)
	if err != nil {
		return err
	}
	defer peer.close()
	return nil
}

func pinProtectedCaptureProcess(uid uint32) (*ownerPeerProcess, error) {
	if uid == 0 {
		return nil, fmt.Errorf("protected capture service requires a non-root user")
	}
	group, err := protectedCaptureGroupPath(uid)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(group, "cgroup.procs")
	if err := protectedRootOwnedPath(path); err != nil {
		return nil, err
	}
	pid, err := readSingleProtectedServicePID(path)
	if err != nil {
		return nil, err
	}
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return nil, fmt.Errorf("protected capture process reference unavailable: %w", err)
	}
	peer := &ownerPeerProcess{fd: fd, pid: pid, uid: uid}
	if err := verifyOwnerServicePeer(peer); err != nil {
		peer.close()
		return nil, err
	}
	again, err := readSingleProtectedServicePID(path)
	if err != nil || again != pid {
		peer.close()
		return nil, fmt.Errorf("protected capture service process changed during inspection")
	}
	if err := peer.validate(); err != nil {
		peer.close()
		return nil, err
	}
	return peer, nil
}

func readSingleProtectedServicePID(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, fmt.Errorf("protected capture process list unavailable: %w", err)
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, maxProtectedCgroupBytes+1))
	if err != nil {
		return 0, fmt.Errorf("protected capture process list incomplete: %w", err)
	}
	if len(body) > maxProtectedCgroupBytes {
		return 0, fmt.Errorf("protected capture process list exceeds %d bytes", maxProtectedCgroupBytes)
	}
	return singleProtectedServicePID(string(body))
}

func singleProtectedServicePID(body string) (int, error) {
	values := strings.Fields(body)
	if len(values) != 1 {
		return 0, fmt.Errorf("protected capture service requires exactly one process; found %d", len(values))
	}
	pid, err := strconv.Atoi(values[0])
	if err != nil || pid <= 0 || strconv.Itoa(pid) != values[0] {
		return 0, fmt.Errorf("protected capture process identifier invalid")
	}
	return pid, nil
}
