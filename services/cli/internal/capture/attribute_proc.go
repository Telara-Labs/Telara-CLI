package capture

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"
)

// ErrUnsupportedPlatform is returned where process attribution has no
// implementation. macOS signature attribution is not this function.
var ErrUnsupportedPlatform = errors.New("capture is not supported on this platform")

// procView is the /proc reads Linux attribution needs. Tests supply a fake.
type procView interface {
	exe(pid int) (string, error)
	stat(pid int) (string, error)
	contents(path string) ([]byte, error)
}

type linuxAttribution struct {
	Self      recordedCaller
	Parents   []recordedCaller
	Truncated bool
}

// ppidFromStat reads the parent pid from /proc/pid/stat. The command is inside
// the last pair of parentheses and may itself contain parentheses and spaces.
func ppidFromStat(stat string) (int, error) {
	end := strings.LastIndex(stat, ")")
	if end < 0 || end+1 >= len(stat) {
		return 0, fmt.Errorf("proc stat has no command")
	}
	fields := strings.Fields(stat[end+1:])
	if len(fields) < 2 {
		return 0, fmt.Errorf("proc stat has no parent")
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil || ppid < 0 {
		return 0, fmt.Errorf("proc stat parent is not a pid")
	}
	return ppid, nil
}

func pathHashIdentity(contents []byte) string {
	sum := sha256.Sum256(contents)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func attributeLinux(pid int, view procView) (linuxAttribution, error) {
	if pid <= 0 {
		return linuxAttribution{}, fmt.Errorf("pid is not positive")
	}
	var out linuxAttribution
	seen := map[int]struct{}{}
	current := pid
	for {
		if current <= 1 {
			break
		}
		if _, ok := seen[current]; ok {
			return linuxAttribution{}, fmt.Errorf("proc parent walk repeated pid %d", current)
		}
		seen[current] = struct{}{}
		caller, ppid, err := oneProcess(current, view)
		if err != nil {
			return linuxAttribution{}, err
		}
		if out.Self.ProcessIdentity == "" && len(out.Parents) == 0 {
			out.Self = caller
		} else if len(out.Parents) == 16 {
			out.Truncated = true
			break
		} else {
			out.Parents = append(out.Parents, caller)
		}
		current = ppid
	}
	return out, nil
}

func oneProcess(pid int, view procView) (recordedCaller, int, error) {
	path, err := view.exe(pid)
	if err != nil {
		return recordedCaller{}, 0, err
	}
	body, err := view.contents(path)
	if err != nil {
		return recordedCaller{}, 0, err
	}
	stat, err := view.stat(pid)
	if err != nil {
		return recordedCaller{}, 0, err
	}
	ppid, err := ppidFromStat(stat)
	if err != nil {
		return recordedCaller{}, 0, err
	}
	return recordedCaller{
		Reported:        true,
		Strength:        "path_hash",
		ProcessKind:     "path_hash",
		ProcessIdentity: pathHashIdentity(body),
	}, ppid, nil
}

// AttributeCurrentPlatform names the calling process on Linux. Other
// platforms refuse. This build does not call codesign and does not use cgo.
func AttributeCurrentPlatform(pid int, view procView) (linuxAttribution, error) {
	if runtime.GOOS != "linux" {
		return linuxAttribution{}, ErrUnsupportedPlatform
	}
	return attributeLinux(pid, view)
}
