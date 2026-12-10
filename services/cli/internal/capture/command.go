package capture

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
)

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

// Run listens on the recorded port until ctx is cancelled. Peer lookup is not
// set, so the fail-closed profile drops every accepted connection.
func Run(ctx context.Context) error {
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
	ln, err := listenCapture(st.Port)
	if err != nil {
		return err
	}
	defer ln.Close()
	return (&Proxy{Profile: DefaultProfile}).Serve(ctx, ln)
}
