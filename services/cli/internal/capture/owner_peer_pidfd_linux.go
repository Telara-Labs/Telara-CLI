package capture

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func readOwnerMessagePeer(conn *net.UnixConn) (byte, *ownerPeerProcess, error) {
	if err := setOwnerMessageCredentials(conn, true); err != nil {
		return 0, nil, err
	}
	data := make([]byte, 1)
	control := make([]byte, unix.CmsgSpace(4)+unix.CmsgSpace(unix.SizeofUcred))
	n, oobn, flags, _, err := conn.ReadMsgUnix(data, control)
	if err != nil {
		return 0, nil, err
	}
	messages, err := unix.ParseSocketControlMessage(control[:oobn])
	if err != nil {
		return 0, nil, fmt.Errorf("capture owner sender control data malformed: %w", err)
	}
	pidfd := -1
	var cred *unix.Ucred
	invalid := n != 1 || flags&(unix.MSG_CTRUNC|unix.MSG_TRUNC) != 0
	for _, message := range messages {
		if message.Header.Level != unix.SOL_SOCKET {
			invalid = true
			continue
		}
		switch message.Header.Type {
		case unix.SCM_PIDFD:
			if len(message.Data) != 4 {
				invalid = true
				continue
			}
			fd := int(int32(binary.NativeEndian.Uint32(message.Data)))
			if fd < 0 {
				invalid = true
				continue
			}
			unix.CloseOnExec(fd)
			if pidfd >= 0 {
				unix.Close(fd)
				invalid = true
			} else {
				pidfd = fd
			}
		case unix.SCM_CREDENTIALS:
			parsed, parseErr := unix.ParseUnixCredentials(&message)
			if parseErr != nil || cred != nil {
				invalid = true
			} else {
				cred = parsed
			}
		case unix.SCM_RIGHTS:
			fds, parseErr := unix.ParseUnixRights(&message)
			for _, fd := range fds {
				unix.Close(fd)
			}
			invalid = true
			if parseErr != nil {
				invalid = true
			}
		default:
			invalid = true
		}
	}
	if invalid || pidfd < 0 || cred == nil || cred.Pid <= 0 {
		if pidfd >= 0 {
			unix.Close(pidfd)
		}
		return 0, nil, fmt.Errorf("capture owner message sender identity incomplete or ambiguous")
	}
	peer := &ownerPeerProcess{fd: pidfd, pid: int(cred.Pid), uid: cred.Uid}
	if err := peer.validate(); err != nil {
		peer.close()
		return 0, nil, err
	}
	return data[0], peer, nil
}

func setOwnerMessageCredentials(conn *net.UnixConn, enabled bool) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var optionErr error
	value := 0
	if enabled {
		value = 1
	}
	if err := raw.Control(func(fd uintptr) {
		if optionErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PASSPIDFD, value); optionErr == nil {
			optionErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PASSCRED, value)
		}
	}); err != nil {
		return err
	}
	if optionErr != nil {
		return fmt.Errorf("capture owner message sender identity unavailable: %w", optionErr)
	}
	return nil
}

type ownerPeerProcess struct {
	fd  int
	pid int
	uid uint32
}

func pinOwnerPeer(conn *net.UnixConn) (*ownerPeerProcess, error) {
	creds, err := ownerPeerCredentials(conn)
	if err != nil {
		return nil, err
	}
	if creds.Pid <= 0 {
		return nil, fmt.Errorf("capture owner peer PID unavailable")
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return nil, err
	}
	fd := -1
	var peerErr error
	if err := raw.Control(func(socket uintptr) {
		fd, peerErr = unix.GetsockoptInt(int(socket), unix.SOL_SOCKET, unix.SO_PEERPIDFD)
	}); err != nil {
		return nil, err
	}
	if peerErr != nil {
		return nil, fmt.Errorf("capture owner socket-bound peer reference unavailable: %w", peerErr)
	}
	unix.CloseOnExec(fd)
	peer := &ownerPeerProcess{fd: fd, pid: int(creds.Pid), uid: creds.Uid}
	if err := peer.validate(); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return peer, nil
}

func (p *ownerPeerProcess) validate() error {
	if p == nil || p.fd < 0 || p.pid <= 0 {
		return fmt.Errorf("capture owner peer reference unavailable")
	}
	info, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", p.fd))
	if err != nil {
		return fmt.Errorf("capture owner peer reference unreadable: %w", err)
	}
	pid, err := ownerPIDFromFDInfo(string(info))
	if err != nil || pid != p.pid {
		return fmt.Errorf("capture owner peer reference PID mismatch")
	}
	fds := []unix.PollFd{{Fd: int32(p.fd), Events: unix.POLLIN}}
	n, err := unix.Poll(fds, 0)
	if err != nil {
		return fmt.Errorf("capture owner peer liveness unavailable: %w", err)
	}
	if n != 0 || fds[0].Revents != 0 {
		return fmt.Errorf("capture owner peer process is no longer live")
	}
	return nil
}

func (p *ownerPeerProcess) close() error {
	if p == nil || p.fd < 0 {
		return fmt.Errorf("capture owner peer reference unavailable")
	}
	err := unix.Close(p.fd)
	p.fd = -1
	return err
}

func ownerPIDFromFDInfo(info string) (int, error) {
	pid, found := 0, false
	for _, line := range strings.Split(info, "\n") {
		if !strings.HasPrefix(line, "Pid:") {
			continue
		}
		if found {
			return 0, fmt.Errorf("duplicate peer PID")
		}
		found = true
		value := strings.TrimSpace(strings.TrimPrefix(line, "Pid:"))
		var err error
		pid, err = strconv.Atoi(value)
		if err != nil || pid <= 0 {
			return 0, fmt.Errorf("invalid peer PID")
		}
	}
	if !found {
		return 0, fmt.Errorf("peer PID missing")
	}
	return pid, nil
}
