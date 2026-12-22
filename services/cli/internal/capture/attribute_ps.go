package capture

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
)

func identifyAccepted(conn net.Conn) (int, recordedCaller, error) {
	local, remote, err := connEndpoints(conn)
	if err != nil {
		return 0, recordedCaller{}, err
	}
	pid, uid, err := lookupPeerTuple(context.Background(), local, remote, os.Getpid(), runPeerCommand)
	if err != nil {
		return 0, recordedCaller{}, err
	}
	view, err := hostProcessView()
	if err != nil {
		return 0, recordedCaller{}, err
	}
	return identifyPeerChain(pid, uid, view, func() (int, int, error) {
		return lookupPeerTuple(context.Background(), local, remote, os.Getpid(), runPeerCommand)
	})
}

func identifyPeerChain(pid, uid int, view processView, recheck func() (int, int, error)) (int, recordedCaller, error) {
	_, started, err := view.lineage(pid)
	if err != nil || started == 0 {
		return 0, recordedCaller{}, fmt.Errorf("capture peer process start time unavailable")
	}
	chain, err := walkChain(pid, view)
	if err != nil {
		return 0, recordedCaller{}, err
	}
	otherPID, otherUID, err := recheck()
	if err != nil {
		return 0, recordedCaller{}, fmt.Errorf("capture peer recheck: %w", err)
	}
	_, after, err := view.lineage(pid)
	if err != nil || after != started || otherPID != pid || otherUID != uid {
		return 0, recordedCaller{}, fmt.Errorf("capture peer changed during attribution")
	}
	return uid, callerFromChain(chain), nil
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
