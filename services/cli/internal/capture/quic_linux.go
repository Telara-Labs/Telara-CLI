//go:build linux

package capture

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	nfqSubsystem    = 3
	nfqPacket       = nfqSubsystem << 8
	nfqVerdict      = nfqSubsystem<<8 | 1
	nfqConfig       = nfqSubsystem<<8 | 2
	nfqaCfgCmd      = 1
	nfqaCfgParams   = 2
	nfqaPacketHdr   = 1
	nfqaVerdictHdr  = 2
	nfqaMark        = 3
	nfqaPayload     = 10
	nfqCmdBind      = 1
	nfqCopyPacket   = 2
	nfVerdictAccept = 1
	nfVerdictRepeat = 4
)

func netlinkAttribute(kind uint16, data []byte) []byte {
	out := make([]byte, (4+len(data)+3)&^3)
	binary.NativeEndian.PutUint16(out[0:2], uint16(4+len(data)))
	binary.NativeEndian.PutUint16(out[2:4], kind)
	copy(out[4:], data)
	return out
}

func netlinkMessage(kind, queue uint16, attributes ...[]byte) []byte {
	out := make([]byte, 20)
	binary.NativeEndian.PutUint16(out[4:6], kind)
	binary.NativeEndian.PutUint16(out[6:8], unix.NLM_F_REQUEST)
	binary.BigEndian.PutUint16(out[18:20], queue)
	for _, attribute := range attributes {
		out = append(out, attribute...)
	}
	binary.NativeEndian.PutUint32(out[0:4], uint32(len(out)))
	return out
}

func netlinkAttributes(body []byte) map[uint16][]byte {
	out := map[uint16][]byte{}
	for len(body) >= 4 {
		length := int(binary.NativeEndian.Uint16(body[0:2]))
		if length < 4 || length > len(body) {
			break
		}
		out[binary.NativeEndian.Uint16(body[2:4])&0x3fff] = body[4:length]
		next := (length + 3) &^ 3
		if next > len(body) {
			break
		}
		body = body[next:]
	}
	return out
}

func (p *Proxy) serveQUICQueue(ctx context.Context, queue uint16, mark uint32) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_NETFILTER)
	if err != nil {
		return fmt.Errorf("netlink socket: %w", err)
	}
	socket := os.NewFile(uintptr(fd), "nfqueue")
	bind := netlinkMessage(nfqConfig, queue, netlinkAttribute(nfqaCfgCmd, []byte{nfqCmdBind, 0, 0, 0}))
	params := make([]byte, 5)
	binary.BigEndian.PutUint32(params[0:4], 0xffff)
	params[4] = nfqCopyPacket
	for _, message := range [][]byte{bind, netlinkMessage(nfqConfig, queue, netlinkAttribute(nfqaCfgParams, params))} {
		if _, err := socket.Write(message); err != nil {
			_ = socket.Close()
			return fmt.Errorf("netlink queue %d: %w", queue, err)
		}
	}
	go func() {
		<-ctx.Done()
		_ = socket.Close()
	}()
	owner := procUDPOwner("/proc")
	go func() {
		buffer := make([]byte, 1<<17)
		for {
			n, err := socket.Read(buffer)
			if err != nil {
				if ctx.Err() == nil {
					p.addClassifyError("QUIC queue stopped: " + err.Error())
				}
				return
			}
			for body := buffer[:n]; len(body) >= 16; {
				length := int(binary.NativeEndian.Uint32(body[0:4]))
				if length < 16 || length > len(body) {
					break
				}
				kind := binary.NativeEndian.Uint16(body[4:6])
				switch {
				case kind == unix.NLMSG_ERROR && length >= 20:
					if code := int32(binary.NativeEndian.Uint32(body[16:20])); code != 0 {
						p.addClassifyError(fmt.Sprintf("QUIC queue refused: %v", unix.Errno(-code)))
					}
				case kind == nfqPacket && length >= 20:
					attributes := netlinkAttributes(body[20:length])
					header := attributes[nfqaPacketHdr]
					if len(header) < 4 {
						break
					}
					verdict := make([]byte, 8)
					copy(verdict[4:8], header[0:4])
					reply := [][]byte{nil}
					if p.refusesQUIC(attributes[nfqaPayload], owner) {
						binary.BigEndian.PutUint32(verdict[0:4], nfVerdictRepeat)
						marked := make([]byte, 4)
						binary.BigEndian.PutUint32(marked, mark)
						reply = append(reply, netlinkAttribute(nfqaMark, marked))
					} else {
						binary.BigEndian.PutUint32(verdict[0:4], nfVerdictAccept)
					}
					reply[0] = netlinkAttribute(nfqaVerdictHdr, verdict)
					if _, err := socket.Write(netlinkMessage(nfqVerdict, queue, reply...)); err != nil {
						p.addClassifyError("QUIC verdict: " + err.Error())
					}
				}
				next := (length + 3) &^ 3
				if next > len(body) {
					break
				}
				body = body[next:]
			}
		}
	}()
	return nil
}

func procUDPOwner(root string) quicOwner {
	return func(source *net.UDPAddr) (recordedCaller, int, error) {
		names := []string{"udp6"}
		if source.IP.To4() != nil {
			names = []string{"udp", "udp6"}
		}
		inodes := map[string]struct{}{}
		for _, name := range names {
			body, err := os.ReadFile(filepath.Join(root, "net", name))
			if err != nil {
				return recordedCaller{}, 0, err
			}
			for _, inode := range udpInodes(string(body), source) {
				inodes[inode] = struct{}{}
			}
		}
		if len(inodes) != 1 {
			return recordedCaller{}, 0, fmt.Errorf("%d sockets hold UDP port %d", len(inodes), source.Port)
		}
		pids, err := pidsOwningInodesContext(context.Background(), root, inodes)
		if err != nil {
			return recordedCaller{}, 0, err
		}
		if len(pids) != 1 {
			return recordedCaller{}, 0, fmt.Errorf("%d processes hold UDP port %d", len(pids), source.Port)
		}
		status, err := os.ReadFile(filepath.Join(root, strconv.Itoa(pids[0]), "status"))
		if err != nil {
			return recordedCaller{}, 0, err
		}
		uid, err := parseProcUID(string(status))
		if err != nil {
			return recordedCaller{}, 0, err
		}
		caller, err := linuxIdentity(pids[0], root)
		return caller, uid, err
	}
}

func udpInodes(table string, source *net.UDPAddr) []string {
	var out []string
	for _, line := range strings.Split(table, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		address, port, ok := strings.Cut(fields[1], ":")
		number, err := strconv.ParseUint(port, 16, 16)
		if !ok || err != nil || int(number) != source.Port {
			continue
		}
		raw, err := hex.DecodeString(address)
		if err != nil || (len(raw) != 4 && len(raw) != 16) {
			continue
		}
		ip := make(net.IP, len(raw))
		for i := 0; i < len(raw); i += 4 {
			binary.NativeEndian.PutUint32(ip[i:], binary.BigEndian.Uint32(raw[i:]))
		}
		if ip.IsUnspecified() || ip.Equal(source.IP) {
			out = append(out, fields[9])
		}
	}
	return out
}
