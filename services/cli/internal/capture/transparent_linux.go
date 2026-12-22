//go:build linux

package capture

import (
	"encoding/binary"
	"fmt"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

const soOriginalDst = 80

func RedirectedDestination(conn net.Conn) (net.IP, int, error) {
	sys, ok := conn.(syscall.Conn)
	if !ok {
		return nil, 0, fmt.Errorf("connection has no socket")
	}
	raw, err := sys.SyscallConn()
	if err != nil {
		return nil, 0, err
	}
	four := true
	if addr, ok := conn.LocalAddr().(*net.TCPAddr); ok {
		four = addr.IP.To4() != nil
	}
	var ip net.IP
	var port int
	var opErr error
	err = raw.Control(func(fd uintptr) {
		if four {
			req, err := unix.GetsockoptIPv6Mreq(int(fd), unix.SOL_IP, soOriginalDst)
			if err != nil {
				opErr = err
				return
			}
			b := req.Multiaddr
			port, ip = int(binary.BigEndian.Uint16(b[2:4])), net.IPv4(b[4], b[5], b[6], b[7])
			return
		}
		info, err := unix.GetsockoptIPv6MTUInfo(int(fd), unix.SOL_IPV6, soOriginalDst)
		if err != nil {
			opErr = err
			return
		}
		var be [2]byte
		binary.NativeEndian.PutUint16(be[:], info.Addr.Port)
		port, ip = int(binary.BigEndian.Uint16(be[:])), net.IP(append([]byte(nil), info.Addr.Addr[:]...))
	})
	if err != nil {
		return nil, 0, err
	}
	if opErr != nil {
		return nil, 0, fmt.Errorf("original destination: %w", opErr)
	}
	return ip, port, nil
}
