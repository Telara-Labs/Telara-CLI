package capture

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func verifyProtectedCaptureListener(uid uint32, port int) error {
	if port <= 0 || port > 65535 {
		return fmt.Errorf("capture readiness port is invalid")
	}
	peer, err := pinProtectedCaptureProcess(uid)
	if err != nil {
		return err
	}
	defer peer.close()
	fdDir := filepath.Join("/proc", strconv.Itoa(peer.pid), "fd")
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		return fmt.Errorf("capture listener descriptor list unavailable: %w", err)
	}
	var matchFD int = -1
	var matchStat unix.Stat_t
	var privateFD int = -1
	var privateStat unix.Stat_t
	for _, entry := range entries {
		if !protectedDescriptorName(entry.Name()) {
			return fmt.Errorf("capture listener descriptor list is malformed")
		}
		n, _ := strconv.Atoi(entry.Name())
		fd, err := unix.PidfdGetfd(peer.fd, n, 0)
		if err != nil {
			return fmt.Errorf("capture listener descriptor %d unavailable: %w", n, err)
		}
		matches, stat, checkErr := protectedListenerFD(fd, port)
		private, privateIdentity, privateErr := protectedPrivateListenerFD(fd, uid)
		unix.Close(fd)
		if checkErr != nil {
			return fmt.Errorf("capture listener descriptor %d incomplete: %w", n, checkErr)
		}
		if privateErr != nil {
			return fmt.Errorf("capture private listener descriptor %d incomplete: %w", n, privateErr)
		}
		if private {
			if privateFD >= 0 {
				return fmt.Errorf("protected capture private listeners are ambiguous")
			}
			privateFD, privateStat = n, privateIdentity
		}
		if matches {
			if matchFD >= 0 {
				return fmt.Errorf("capture listener descriptors are ambiguous")
			}
			matchFD, matchStat = n, stat
		}
	}
	if matchFD < 0 {
		return fmt.Errorf("protected capture service is not listening on the requested port")
	}
	if privateFD < 0 {
		return fmt.Errorf("protected capture service is not listening on its private helper socket")
	}
	again, err := os.ReadDir(fdDir)
	if err != nil {
		return fmt.Errorf("capture listener descriptor recheck unavailable: %w", err)
	}
	if len(again) != len(entries) {
		return fmt.Errorf("capture listener descriptor list changed during inspection")
	}
	for i := range entries {
		if entries[i].Name() != again[i].Name() {
			return fmt.Errorf("capture listener descriptor list changed during inspection")
		}
	}
	fd, err := unix.PidfdGetfd(peer.fd, matchFD, 0)
	if err != nil {
		return fmt.Errorf("capture listener descriptor recheck unavailable: %w", err)
	}
	matches, stat, checkErr := protectedListenerFD(fd, port)
	unix.Close(fd)
	if checkErr != nil || !matches || stat.Dev != matchStat.Dev || stat.Ino != matchStat.Ino {
		return fmt.Errorf("capture listener changed during inspection")
	}
	fd, err = unix.PidfdGetfd(peer.fd, privateFD, 0)
	if err != nil {
		return fmt.Errorf("protected capture private listener recheck unavailable: %w", err)
	}
	private, stat, privateErr := protectedPrivateListenerFD(fd, uid)
	unix.Close(fd)
	if privateErr != nil || !private || stat.Dev != privateStat.Dev || stat.Ino != privateStat.Ino {
		return fmt.Errorf("protected capture private listener changed during inspection")
	}
	if err := verifyOwnerServicePeer(peer); err != nil {
		return err
	}
	return peer.validate()
}

func protectedPrivateListenerFD(fd int, uid uint32) (bool, unix.Stat_t, error) {
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return false, stat, err
	}
	typ, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	if err == unix.ENOTSOCK {
		return false, stat, nil
	}
	if err != nil {
		return false, stat, err
	}
	if typ != unix.SOCK_STREAM {
		return false, stat, nil
	}
	accepting, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ACCEPTCONN)
	if err != nil {
		return false, stat, err
	}
	if accepting == 0 {
		return false, stat, nil
	}
	addr, err := unix.Getsockname(fd)
	if err != nil {
		return false, stat, err
	}
	unixAddr, ok := addr.(*unix.SockaddrUnix)
	path := fmt.Sprintf("/run/telara-capture-user-%d.sock", uid)
	if !ok {
		return false, stat, nil
	}
	if unixAddr.Name == standalonePrivateStageAt("/run", uid) {
		if err := validateStagedPrivateListener(fd, uid); err != nil {
			return false, stat, err
		}
	} else if unixAddr.Name != path {
		return false, stat, nil
	}
	info, err := os.Lstat(path)
	if err != nil {
		return false, stat, fmt.Errorf("protected capture private socket unavailable: %w", err)
	}
	var socketStat unix.Stat_t
	if err := unix.Lstat(path, &socketStat); err != nil {
		return false, stat, err
	}
	if socketStat.Uid != 0 || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0600 {
		return false, stat, fmt.Errorf("protected capture private socket is not root controlled")
	}
	return true, stat, nil
}

func protectedListenerFD(fd, port int) (bool, unix.Stat_t, error) {
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return false, stat, err
	}
	typ, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	if err == unix.ENOTSOCK {
		return false, stat, nil
	}
	if err != nil {
		return false, stat, err
	}
	if typ != unix.SOCK_STREAM {
		return false, stat, nil
	}
	accepting, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ACCEPTCONN)
	if err != nil {
		return false, stat, err
	}
	if accepting == 0 {
		return false, stat, nil
	}
	addr, err := unix.Getsockname(fd)
	if err != nil {
		return false, stat, err
	}
	return protectedLoopbackAddress(addr, port), stat, nil
}

func protectedLoopbackAddress(addr unix.Sockaddr, port int) bool {
	if a, ok := addr.(*unix.SockaddrInet4); ok {
		return a.Port == port && a.Addr == [4]byte{127, 0, 0, 1}
	}
	return false
}

func protectedDescriptorName(name string) bool {
	n, err := strconv.Atoi(name)
	return err == nil && n >= 0 && strconv.Itoa(n) == name && !strings.Contains(name, "/")
}
