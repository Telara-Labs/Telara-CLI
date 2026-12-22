package capture

import (
	"bytes"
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
	if name == "/usr/sbin/lsof" {
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			return nil, err
		}
		if stderr.Len() != 0 {
			return nil, fmt.Errorf("capture peer lookup incomplete: %s", strings.TrimSpace(stderr.String()))
		}
		return out, nil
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
	if output != "" && !strings.HasSuffix(output, "\n") {
		return nil, fmt.Errorf("lsof output is incomplete")
	}
	var recs []lsofRecord
	var cur *lsofRecord
	hasName := false
	for _, line := range strings.Split(output, "\n") {
		if line == "" {
			continue
		}
		if len(line) < 2 {
			return nil, fmt.Errorf("lsof field %q is short", line)
		}
		switch line[0] {
		case 'p':
			if cur != nil && !hasName {
				return nil, fmt.Errorf("lsof process has no socket name")
			}
			pid, err := strconv.Atoi(line[1:])
			if err != nil || pid <= 0 {
				return nil, fmt.Errorf("lsof pid %q is not a pid", line[1:])
			}
			cur = &lsofRecord{pid: pid}
			hasName = false
		case 'c':
			if cur == nil {
				return nil, fmt.Errorf("lsof command before pid")
			}
		case 'n':
			if cur == nil {
				return nil, fmt.Errorf("lsof name before pid")
			}
			recs = append(recs, lsofRecord{pid: cur.pid, name: line[1:]})
			hasName = true
		default:
			return nil, fmt.Errorf("lsof field %q is not p, c, or n", line)
		}
	}
	if cur != nil && !hasName {
		return nil, fmt.Errorf("lsof process has no socket name")
	}
	return recs, nil
}

func matchingLsofPeers(recs []lsofRecord, local, remote *net.TCPAddr) ([]lsofRecord, error) {
	var matches []lsofRecord
	for _, rec := range recs {
		parts := strings.Split(rec.name, "->")
		if len(parts) != 2 {
			return nil, fmt.Errorf("capture peer socket tuple is incomplete")
		}
		from, err := numericTCPEndpoint(parts[0])
		if err != nil {
			return nil, fmt.Errorf("capture peer socket local address: %w", err)
		}
		to, err := numericTCPEndpoint(parts[1])
		if err != nil {
			return nil, fmt.Errorf("capture peer socket remote address: %w", err)
		}
		if from.IP.Equal(remote.IP) && from.Port == remote.Port && from.Zone == remote.Zone && to.IP.Equal(local.IP) && to.Port == local.Port && to.Zone == local.Zone {
			matches = append(matches, rec)
		}
	}
	return matches, nil
}

func numericTCPEndpoint(text string) (*net.TCPAddr, error) {
	host, portText, err := net.SplitHostPort(text)
	if err != nil {
		return nil, err
	}
	zone := ""
	if i := strings.LastIndexByte(host, '%'); i >= 0 {
		zone, host = host[i+1:], host[:i]
		if zone == "" {
			return nil, fmt.Errorf("invalid IPv6 scope")
		}
	}
	ip := net.ParseIP(host)
	port, err := strconv.Atoi(portText)
	if ip == nil || err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid numeric endpoint %q", text)
	}
	return &net.TCPAddr{IP: ip, Port: port, Zone: zone}, nil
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
	return lookupPeerFiltered(ctx, &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: remotePort}, selfPID, run, nil)
}

func lookupPeerTuple(ctx context.Context, local, remote *net.TCPAddr, selfPID int, run peerCommand) (int, int, error) {
	return lookupPeerFiltered(ctx, remote, selfPID, run, func(records []lsofRecord) ([]lsofRecord, error) {
		return matchingLsofPeers(records, local, remote)
	})
}

func lookupPeerFiltered(ctx context.Context, remote *net.TCPAddr, selfPID int, run peerCommand, filter func([]lsofRecord) ([]lsofRecord, error)) (int, int, error) {
	if run == nil {
		return 0, 0, fmt.Errorf("capture peer lookup is not configured")
	}
	if remote == nil || remote.Port <= 0 || remote.Port > 65535 {
		return 0, 0, fmt.Errorf("capture peer port is invalid")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if remote.IP == nil {
		return 0, 0, fmt.Errorf("capture peer IP is invalid")
	}
	out, err := run(ctx, "/usr/sbin/lsof", "-nP", "-iTCP@"+remote.String(), "-sTCP:ESTABLISHED", "-Fpcn")
	if err != nil {
		return 0, 0, fmt.Errorf("capture peer lookup failed: %w", err)
	}
	recs, err := parseLsofRecords(string(out))
	if err != nil {
		return 0, 0, err
	}
	if filter != nil {
		recs, err = filter(recs)
		if err != nil {
			return 0, 0, err
		}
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
