package capture

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

func runOwnerReadinessWorker(ctx context.Context, conn *net.UnixConn) error {
	port, ok := ctx.Value(readinessPortContextKey{}).(int)
	if !ok || port <= 0 || port > 65535 {
		return fmt.Errorf("capture readiness authenticated port unavailable")
	}
	slot, err := acquireGlobalOwnerSlot(ctx, "readiness")
	if err != nil {
		return err
	}
	defer slot.Close()
	file, err := conn.File()
	if err != nil {
		return fmt.Errorf("capture readiness peer descriptor: %w", err)
	}
	defer file.Close()
	cmd := exec.CommandContext(ctx, "/proc/self/exe", "capture", "owner-readiness-worker", fmt.Sprint(port))
	cmd.ExtraFiles = []*os.File{file, slot}
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("capture readiness incomplete: %w", err)
	}
	return nil
}

func RunOwnerReadinessWorker(port int) error {
	if port <= 0 || port > 65535 {
		return fmt.Errorf("capture readiness port invalid")
	}
	if err := ownerVisibilityPreflight(); err != nil {
		return err
	}
	file := os.NewFile(3, "capture-owner-readiness-peer")
	if file == nil {
		return fmt.Errorf("capture readiness descriptor unavailable")
	}
	defer file.Close()
	conn, err := net.FileConn(file)
	if err != nil {
		return fmt.Errorf("capture readiness descriptor: %w", err)
	}
	defer conn.Close()
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return fmt.Errorf("capture readiness requires Unix socket")
	}
	_ = unixConn.SetDeadline(time.Now().Add(ownerRequestDeadline))
	creds, err := ownerPeerCredentials(unixConn)
	if err != nil {
		return err
	}
	if err := verifyProtectedCaptureListener(creds.Uid, port); err != nil {
		return err
	}
	if err := verifyProtectedCaptureChannel(creds.Uid); err != nil {
		return err
	}
	return json.NewEncoder(unixConn).Encode(ownerEvidenceResponse{Ready: true})
}

func verifyProtectedCaptureChannel(uid uint32) error {
	if uid == 0 {
		return fmt.Errorf("protected capture service requires a non-root user")
	}
	if err := protectedRootOwnedPath("/run"); err != nil {
		return err
	}
	path := filepath.Join("/run", fmt.Sprintf("telara-capture-user-%d.sock", uid))
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("protected capture channel unavailable: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0600 {
		return fmt.Errorf("protected capture channel is not root controlled")
	}
	conn, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return fmt.Errorf("protected capture channel unavailable: %w", err)
	}
	defer conn.Close()
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return fmt.Errorf("protected capture channel is not Unix")
	}
	peer, err := prepareMessageBoundOwnerRequestMode(unixConn, uid, 2)
	if err != nil {
		return err
	}
	defer peer.close()
	return verifyOwnerServicePeer(peer)
}

func readOwnerReadinessPort(r io.Reader) (int, error) {
	var encoded [2]byte
	if _, err := io.ReadFull(r, encoded[:]); err != nil {
		return 0, fmt.Errorf("capture readiness port incomplete: %w", err)
	}
	var extra [1]byte
	n, err := r.Read(extra[:])
	if n != 0 || err != io.EOF {
		return 0, fmt.Errorf("capture readiness request has trailing or incomplete data")
	}
	port := int(binary.BigEndian.Uint16(encoded[:]))
	if port == 0 {
		return 0, fmt.Errorf("capture readiness port is invalid")
	}
	return port, nil
}
