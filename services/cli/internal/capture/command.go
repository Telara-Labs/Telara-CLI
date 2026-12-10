package capture

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

// ProfileUpdate is one capture profile from a receiver wait.
type ProfileUpdate struct {
	Version string
	Raw     json.RawMessage
}

// EnsurePort returns the recorded loopback port. The first call binds
// 127.0.0.1:0, records that port, and closes the listener. A later call
// reuses the recorded port and does not move it.
func EnsurePort() (int, error) {
	path, err := StatePath()
	if err != nil {
		return 0, err
	}
	st, err := readStateFile(path)
	if err == nil {
		if st.Port <= 0 || st.Port > 65535 {
			return 0, fmt.Errorf("capture state port %d is not a port", st.Port)
		}
		return st.Port, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	ln, err := listenCapture(0)
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	if err := writeStateFile(path, State{Port: port}); err != nil {
		return 0, err
	}
	return port, nil
}

// Run listens on the recorded port until ctx is cancelled. The peer uid comes
// from lsof and ps, and the process name comes from codesign. A failed lookup
// is the existing fail-closed decision.
func Run(ctx context.Context) error {
	return RunWithProfiles(ctx, nil)
}

// RunWithProfiles listens and applies each receiver profile. The same version
// is not applied twice. A refused profile leaves the one already in use, and
// the refusal is written to the proxy log.
func RunWithProfiles(ctx context.Context, updates <-chan ProfileUpdate) error {
	path, err := StatePath()
	if err != nil {
		return err
	}
	st, err := readStateFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("capture is not installed; run telara capture install")
	}
	if err != nil {
		return err
	}
	if st.Port <= 0 || st.Port > 65535 {
		return fmt.Errorf("capture state port %d is not a port", st.Port)
	}
	st.LastSeen = time.Now().UTC()
	st.PID = os.Getpid()
	if err := writeStateFile(path, st); err != nil {
		return err
	}
	ln, err := listenCapture(st.Port)
	if err != nil {
		return err
	}
	defer ln.Close()
	statusPath, err := StatusPath()
	if err != nil {
		return err
	}
	proxy := &Proxy{
		Profile:    DefaultProfile,
		ServiceUID: os.Getuid(),
		Identify:   identifyAccepted,
		Log:        os.Stderr,
		StatusPath: statusPath,
	}
	if updates != nil {
		go applyProfileUpdates(ctx, proxy, updates)
	}
	return proxy.Serve(ctx, ln)
}

type profileCursor struct {
	last string
	have bool
}

func (c *profileCursor) accept(proxy *Proxy, update ProfileUpdate) bool {
	if c.have && update.Version != "" && update.Version == c.last {
		return false
	}
	if err := proxy.ApplyProfileWait(update.Raw); err != nil {
		writeProfileRefusal(proxy.Log, err)
		return false
	}
	if err := proxy.writePinnedVersion(proxy.profile().PinnedVersion); err != nil {
		writeProfileRefusal(proxy.Log, err)
	}
	if update.Version != "" {
		c.last = update.Version
		c.have = true
	}
	return true
}

func applyProfileUpdates(ctx context.Context, proxy *Proxy, updates <-chan ProfileUpdate) {
	var cursor profileCursor
	for {
		select {
		case <-ctx.Done():
			return
		case update, ok := <-updates:
			if !ok {
				return
			}
			cursor.accept(proxy, update)
		}
	}
}

func writeProfileRefusal(w io.Writer, err error) {
	if w == nil || err == nil {
		return
	}
	fmt.Fprintf(w, "%s\n", err.Error())
}
