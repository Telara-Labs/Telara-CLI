package capture

import (
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func scopedSocketInodes(local, remote *net.TCPAddr) ([]string, error) {
	zone := remote.Zone
	if zone == "" {
		zone = local.Zone
	}
	if zone == "" || (local.Zone != "" && remote.Zone != "" && local.Zone != remote.Zone) {
		return nil, fmt.Errorf("capture IPv6 scope is missing or inconsistent")
	}
	var iface *net.Interface
	var err error
	if n, parseErr := strconv.Atoi(zone); parseErr == nil && n > 0 {
		iface, err = net.InterfaceByIndex(n)
	} else {
		iface, err = net.InterfaceByName(zone)
	}
	if err != nil {
		return nil, fmt.Errorf("capture IPv6 scope %q: %w", zone, err)
	}
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_SOCK_DIAG)
	if err != nil {
		return nil, fmt.Errorf("capture socket diagnostic: %w", err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("capture socket diagnostic bind: %w", err)
	}
	timeout := unix.NsecToTimeval((3 * time.Second).Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &timeout); err != nil {
		return nil, fmt.Errorf("capture socket diagnostic timeout: %w", err)
	}
	request := make([]byte, 16+56)
	binary.NativeEndian.PutUint32(request[0:4], uint32(len(request)))
	binary.NativeEndian.PutUint16(request[4:6], 20)
	binary.NativeEndian.PutUint16(request[6:8], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	binary.NativeEndian.PutUint32(request[8:12], 1)
	request[16], request[17] = unix.AF_INET6, unix.IPPROTO_TCP
	binary.NativeEndian.PutUint32(request[20:24], 1<<1)
	if err := unix.Sendto(fd, request, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("capture socket diagnostic request: %w", err)
	}
	var inodes []string
	deadline := time.Now().Add(3 * time.Second)
	for {
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("capture socket diagnostic dump timed out")
		}
		buf := make([]byte, 1<<16)
		n, _, flags, from, err := unix.Recvmsg(fd, buf, nil, 0)
		if err != nil {
			return nil, fmt.Errorf("capture socket diagnostic incomplete: %w", err)
		}
		peer, ok := from.(*unix.SockaddrNetlink)
		if !ok || peer.Pid != 0 || flags&unix.MSG_TRUNC != 0 {
			return nil, fmt.Errorf("capture socket diagnostic response is incomplete or not from kernel")
		}
		messages, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil || len(messages) == 0 {
			return nil, fmt.Errorf("capture socket diagnostic malformed response: %v", err)
		}
		done, matches, err := parseDiagMessages(messages, local, remote, uint32(iface.Index))
		if err != nil {
			return nil, err
		}
		inodes = append(inodes, matches...)
		if done {
			return inodes, nil
		}
	}
}

func parseDiagMessages(messages []syscall.NetlinkMessage, local, remote *net.TCPAddr, ifindex uint32) (bool, []string, error) {
	var inodes []string
	for i, msg := range messages {
		if msg.Header.Seq != 1 || msg.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
			return false, nil, fmt.Errorf("capture socket diagnostic dump interrupted or unexpected sequence")
		}
		switch msg.Header.Type {
		case unix.NLMSG_DONE:
			if i != len(messages)-1 {
				return false, nil, fmt.Errorf("capture socket diagnostic data follows completion")
			}
			if len(msg.Data) > 0 && (len(msg.Data) < 4 || binary.NativeEndian.Uint32(msg.Data[:4]) != 0) {
				return false, nil, fmt.Errorf("capture socket diagnostic dump failed")
			}
			return true, inodes, nil
		case unix.NLMSG_ERROR:
			return false, nil, fmt.Errorf("capture socket diagnostic returned an error")
		case 20:
			if len(msg.Data) < 72 {
				return false, nil, fmt.Errorf("capture socket diagnostic response is short")
			}
			data := msg.Data
			if data[0] != unix.AF_INET6 || data[1] != 1 {
				continue
			}
			if int(binary.BigEndian.Uint16(data[4:6])) != remote.Port || int(binary.BigEndian.Uint16(data[6:8])) != local.Port || !net.IP(data[8:24]).Equal(remote.IP) || !net.IP(data[24:40]).Equal(local.IP) || binary.NativeEndian.Uint32(data[40:44]) != ifindex {
				continue
			}
			inode := binary.NativeEndian.Uint32(data[68:72])
			if inode == 0 {
				return false, nil, fmt.Errorf("capture socket diagnostic has no inode")
			}
			inodes = append(inodes, strconv.FormatUint(uint64(inode), 10))
		default:
			return false, nil, fmt.Errorf("capture socket diagnostic returned message type %d", msg.Header.Type)
		}
	}
	return false, inodes, nil
}
