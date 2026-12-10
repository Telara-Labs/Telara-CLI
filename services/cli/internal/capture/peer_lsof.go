package capture

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// peerCommand runs one absolute binary. It is not a shell.
type peerCommand func(ctx context.Context, name string, args ...string) ([]byte, error)

var runPeerCommand peerCommand = defaultPeerCommand

func defaultPeerCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	if name != "/usr/sbin/lsof" && name != "/bin/ps" && name != "/usr/bin/codesign" {
		return nil, fmt.Errorf("capture peer command %s is not allowed", name)
	}
	cmd := exec.CommandContext(ctx, name, args...)
	if name == "/usr/bin/codesign" {
		return cmd.CombinedOutput()
	}
	return cmd.Output()
}

type lsofRecord struct {
	pid  int
	name string
}

// parseLsofRecords reads lsof -Fpcn output. A field this format does not
// define is an error. A name before the first pid is an error.
func parseLsofRecords(output string) ([]lsofRecord, error) {
	var recs []lsofRecord
	var cur *lsofRecord
	for _, line := range strings.Split(output, "\n") {
		if line == "" {
			continue
		}
		if len(line) < 2 {
			return nil, fmt.Errorf("lsof field %q is short", line)
		}
		switch line[0] {
		case 'p':
			if cur != nil {
				recs = append(recs, *cur)
			}
			pid, err := strconv.Atoi(line[1:])
			if err != nil || pid <= 0 {
				return nil, fmt.Errorf("lsof pid %q is not a pid", line[1:])
			}
			cur = &lsofRecord{pid: pid}
		case 'c':
			if cur == nil {
				return nil, fmt.Errorf("lsof command before pid")
			}
		case 'n':
			if cur == nil {
				return nil, fmt.Errorf("lsof name before pid")
			}
			cur.name = line[1:]
		default:
			return nil, fmt.Errorf("lsof field %q is not p, c, or n", line)
		}
	}
	if cur != nil {
		recs = append(recs, *cur)
	}
	return recs, nil
}

// peerPID returns the one process that is not this process. Two different
// other processes is an error. The same pid listed twice is one process.
func peerPID(recs []lsofRecord, selfPID int) (int, error) {
	seen := map[int]struct{}{}
	var other []int
	for _, rec := range recs {
		if rec.pid == selfPID {
			continue
		}
		if _, ok := seen[rec.pid]; ok {
			continue
		}
		seen[rec.pid] = struct{}{}
		other = append(other, rec.pid)
	}
	if len(other) == 0 {
		return 0, fmt.Errorf("capture peer was not found")
	}
	if len(other) != 1 {
		return 0, fmt.Errorf("capture peer lookup found %d processes", len(other))
	}
	return other[0], nil
}

func parsePSUID(output string) (int, error) {
	fields := strings.Fields(output)
	if len(fields) != 1 {
		return 0, fmt.Errorf("capture peer uid is not one number")
	}
	uid, err := strconv.Atoi(fields[0])
	if err != nil || uid < 0 {
		return 0, fmt.Errorf("capture peer uid is not one number")
	}
	return uid, nil
}

// lookupPeerUID runs lsof for the remote port and ps for that pid's uid.
// The commands are absolute paths. A lookup that fails returns the error
// and does not choose a process.
func lookupPeerUID(ctx context.Context, remotePort, selfPID int, run peerCommand) (int, error) {
	_, uid, err := lookupPeer(ctx, remotePort, selfPID, run)
	return uid, err
}

func lookupPeer(ctx context.Context, remotePort, selfPID int, run peerCommand) (int, int, error) {
	if run == nil {
		return 0, 0, fmt.Errorf("capture peer lookup is not configured")
	}
	if remotePort <= 0 || remotePort > 65535 {
		return 0, 0, fmt.Errorf("capture peer port %d is not a port", remotePort)
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := run(ctx, "/usr/sbin/lsof", "-nP", fmt.Sprintf("-iTCP@127.0.0.1:%d", remotePort), "-sTCP:ESTABLISHED", "-Fpcn")
	if err != nil {
		return 0, 0, fmt.Errorf("capture peer lookup failed: %w", err)
	}
	recs, err := parseLsofRecords(string(out))
	if err != nil {
		return 0, 0, err
	}
	pid, err := peerPID(recs, selfPID)
	if err != nil {
		return 0, 0, err
	}
	psOut, err := run(ctx, "/bin/ps", "-o", "uid=", "-p", strconv.Itoa(pid))
	if err != nil {
		return 0, 0, fmt.Errorf("capture peer lookup failed: %w", err)
	}
	uid, err := parsePSUID(string(psOut))
	if err != nil {
		return 0, 0, err
	}
	return pid, uid, nil
}

func peerPort(conn net.Conn) (int, error) {
	addr, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok || addr == nil {
		return 0, fmt.Errorf("capture peer is not a tcp address")
	}
	if addr.Port <= 0 || addr.Port > 65535 {
		return 0, fmt.Errorf("capture peer port %d is not a port", addr.Port)
	}
	return addr.Port, nil
}
