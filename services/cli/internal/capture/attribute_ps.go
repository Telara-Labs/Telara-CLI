package capture

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// parsePSParent reads one `ps -o ppid=,comm=` line. The command may contain
// spaces. More than one line is an error.
func parsePSParent(output string) (int, string, error) {
	var lines []string
	for _, line := range strings.Split(output, "\n") {
		if strings.TrimSpace(line) != "" {
			lines = append(lines, strings.TrimSpace(line))
		}
	}
	if len(lines) != 1 {
		return 0, "", fmt.Errorf("ps parent is not one line")
	}
	fields := strings.Fields(lines[0])
	if len(fields) < 2 {
		return 0, "", fmt.Errorf("ps command is empty")
	}
	ppid, err := strconv.Atoi(fields[0])
	if err != nil || ppid < 0 {
		return 0, "", fmt.Errorf("ps parent is not a pid")
	}
	comm := strings.TrimSpace(strings.TrimPrefix(lines[0], fields[0]))
	if comm == "" {
		return 0, "", fmt.Errorf("ps command is empty")
	}
	return ppid, comm, nil
}

// attributeProcess walks parents with ps text, then applies codesign text to
// the starting process. Pid 1 is not recorded. The 17th parent is not
// recorded and the chain is marked truncated. A repeated pid is an error.
// Parents stay as paths. They are not signed.
func attributeProcess(start int, read func(int) (int, string, error), sign func(string) (string, string, error)) (recordedCaller, []recordedCaller, bool, error) {
	if start <= 1 {
		return recordedCaller{}, nil, false, fmt.Errorf("pid is not positive")
	}
	if read == nil {
		return recordedCaller{}, nil, false, fmt.Errorf("ps parent walk is not configured")
	}
	seen := map[int]struct{}{}
	var self recordedCaller
	var parents []recordedCaller
	var truncated bool
	current := start
	for {
		if current <= 1 {
			break
		}
		if _, ok := seen[current]; ok {
			return recordedCaller{}, nil, false, fmt.Errorf("ps parent walk repeated pid %d", current)
		}
		seen[current] = struct{}{}
		ppid, comm, err := read(current)
		if err != nil {
			return recordedCaller{}, nil, false, err
		}
		if comm == "" {
			return recordedCaller{}, nil, false, fmt.Errorf("ps command is empty")
		}
		caller := recordedCaller{Reported: true, Strength: "command", ProcessKind: "path", ProcessIdentity: comm}
		if self.ProcessIdentity == "" && len(parents) == 0 {
			self = caller
		} else if len(parents) == 16 {
			truncated = true
			break
		} else {
			parents = append(parents, caller)
		}
		current = ppid
	}
	if self.ProcessIdentity == "" {
		return recordedCaller{}, nil, false, fmt.Errorf("ps command is empty")
	}
	path := self.ProcessIdentity
	if !strings.HasPrefix(path, "/") {
		return recordedCaller{}, nil, false, fmt.Errorf("ps command %q is not an absolute path", path)
	}
	if sign == nil {
		return recordedCaller{}, nil, false, fmt.Errorf("capture codesign is not configured")
	}
	text, hash, err := sign(path)
	if err != nil {
		return recordedCaller{}, nil, false, err
	}
	signed := identityFromCodesign(text, hash)
	self.Strength = signed.Strength
	self.ProcessKind = signed.ProcessKind
	self.ProcessIdentity = signed.ProcessIdentity
	self.ChainTruncated = truncated
	for _, parent := range parents {
		self.ParentChain = append(self.ParentChain, parent.ProcessIdentity)
	}
	return self, parents, truncated, nil
}

func readPSParent(pid int) (int, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := runPeerCommand(ctx, "/bin/ps", "-o", "ppid=,comm=", "-p", strconv.Itoa(pid))
	if err != nil {
		return 0, "", fmt.Errorf("capture peer lookup failed: %w", err)
	}
	return parsePSParent(string(out))
}

func signPath(path string) (string, string, error) {
	if !strings.HasPrefix(path, "/") {
		return "", "", fmt.Errorf("ps command %q is not an absolute path", path)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := runPeerCommand(ctx, "/usr/bin/codesign", "-d", "--verbose=2", path)
	if err != nil && len(out) == 0 {
		return "", "", fmt.Errorf("capture codesign failed: %w", err)
	}
	hash, err := hashFile(path)
	if err != nil {
		return "", "", err
	}
	return string(out), hash, nil
}

// identifyAccepted finds the peer uid and the signed or unsigned identity on
// macOS. A failed codesign or parent walk refuses the connection.
func identifyAccepted(conn net.Conn) (int, recordedCaller, error) {
	port, err := peerPort(conn)
	if err != nil {
		return 0, recordedCaller{}, err
	}
	pid, uid, err := lookupPeer(context.Background(), port, os.Getpid(), runPeerCommand)
	if err != nil {
		return 0, recordedCaller{}, err
	}
	self, _, _, err := attributeProcess(pid, readPSParent, signPath)
	if err != nil {
		return 0, recordedCaller{}, err
	}
	return uid, self, nil
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, f); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(sum.Sum(nil)), nil
}
