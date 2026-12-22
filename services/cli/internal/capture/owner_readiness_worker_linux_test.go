package capture

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestOwnerReadinessPortRejectsTrailingAndZero(t *testing.T) {
	for _, value := range [][]byte{{}, {0}, {0, 0}, {0, 1, 2}} {
		if _, err := readOwnerReadinessPort(bytes.NewReader(value)); err == nil {
			t.Fatalf("accepted %v", value)
		}
	}
	if port, err := readOwnerReadinessPort(bytes.NewReader([]byte{0, 80})); err != nil || port != 80 {
		t.Fatalf("port %d: %v", port, err)
	}
}

func TestOwnerReadinessProtocolDispatchesCompletePort(t *testing.T) {
	listener := fairOwnerListener(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serveFairOwnerEvidence(ctx, listener, func(context.Context, *net.UnixConn) (string, error) {
			t.Error("probe reached work authentication")
			return "", nil
		}, func(context.Context, *net.UnixConn) error { t.Error("probe reached evidence worker"); return nil }, func(ctx context.Context, conn *net.UnixConn) error {
			port, _ := ctx.Value(readinessPortContextKey{}).(int)
			return json.NewEncoder(conn).Encode(ownerEvidenceResponse{Ready: port == 12345})
		})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	conn := dialFairOwnerReady(t, listener)
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte{0, 0x30, 0x39}); err != nil {
		t.Fatal(err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	var response ownerEvidenceResponse
	if err := json.NewDecoder(conn).Decode(&response); err != nil || !response.Ready {
		t.Fatalf("probe response %+v: %v", response, err)
	}
}

func TestOwnerReadinessProtocolRefusesIncompletePort(t *testing.T) {
	listener := fairOwnerListener(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serveFairOwnerEvidence(ctx, listener, func(context.Context, *net.UnixConn) (string, error) { return "", nil }, func(context.Context, *net.UnixConn) error { return nil }, func(_ context.Context, conn *net.UnixConn) error {
			t.Error("incomplete probe reached worker")
			return nil
		})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	conn := dialFairOwnerReady(t, listener)
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte{0, 0x30}); err != nil {
		t.Fatal(err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	var response ownerEvidenceResponse
	if err := json.NewDecoder(conn).Decode(&response); err != nil || response.Error == "" {
		t.Fatalf("incomplete probe response %+v: %v", response, err)
	}
}

func TestOwnerReadinessFrameAcceptsFragmentationAndRejectsTrailingData(t *testing.T) {
	for _, trailing := range []bool{false, true} {
		t.Run(fmt.Sprintf("trailing_%t", trailing), func(t *testing.T) {
			listener := fairOwnerListener(t)
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() {
				done <- serveFairOwnerEvidence(ctx, listener, refusePublicOwnerEvidence,
					func(context.Context, *net.UnixConn) error { return nil },
					func(ctx context.Context, conn *net.UnixConn) error {
						port, _ := ctx.Value(readinessPortContextKey{}).(int)
						return json.NewEncoder(conn).Encode(ownerEvidenceResponse{Ready: port == 80})
					})
			}()
			defer func() {
				cancel()
				if err := <-done; err != nil {
					t.Error(err)
				}
			}()
			conn := dialFairOwnerReady(t, listener)
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			frame := []byte{0, 0, 80}
			if trailing {
				frame = append(frame, 1)
			}
			for _, b := range frame {
				if _, err := conn.Write([]byte{b}); err != nil {
					t.Fatal(err)
				}
			}
			if err := conn.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			var result ownerEvidenceResponse
			if err := json.NewDecoder(conn).Decode(&result); err != nil {
				t.Fatal(err)
			}
			if trailing && result.Error == "" || !trailing && !result.Ready {
				t.Fatalf("unexpected response %+v", result)
			}
		})
	}
}

func TestOwnerProtocolPreservesTransferredTCPDescriptor(t *testing.T) {
	tcpListener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer tcpListener.Close()
	clientTCP, err := net.DialTCP("tcp", nil, tcpListener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer clientTCP.Close()
	accepted, err := tcpListener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer accepted.Close()
	listener := fairOwnerListener(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serveFairOwnerEvidence(ctx, listener, func(context.Context, *net.UnixConn) (string, error) { return "trusted-fixture", nil }, func(_ context.Context, conn *net.UnixConn) error {
			data, control := make([]byte, 1), make([]byte, unix.CmsgSpace(4))
			n, cn, flags, _, err := conn.ReadMsgUnix(data, control)
			if err != nil || n != 1 || data[0] != 1 || flags&(unix.MSG_CTRUNC|unix.MSG_TRUNC) != 0 {
				t.Errorf("message incomplete: n=%d flags=%d err=%v", n, flags, err)
				return io.ErrUnexpectedEOF
			}
			messages, err := unix.ParseSocketControlMessage(control[:cn])
			if err != nil || len(messages) != 1 {
				t.Errorf("control messages: %v", err)
				return io.ErrUnexpectedEOF
			}
			fds, err := unix.ParseUnixRights(&messages[0])
			if err != nil || len(fds) != 1 {
				t.Errorf("rights: %v", err)
				return io.ErrUnexpectedEOF
			}
			defer unix.Close(fds[0])
			if _, err := unix.Getpeername(fds[0]); err != nil {
				return err
			}
			return json.NewEncoder(conn).Encode(ownerEvidenceResponse{Ready: true})
		}, nil)
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	peer := dialFairOwnerReady(t, listener)
	_ = peer.SetDeadline(time.Now().Add(2 * time.Second))
	file, err := accepted.File()
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err := peer.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	if n, cn, err := peer.WriteMsgUnix([]byte{1}, unix.UnixRights(int(file.Fd())), nil); err != nil || n != 1 || cn == 0 {
		t.Fatalf("send descriptor: %d %d %v", n, cn, err)
	}
	if err := peer.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	var response ownerEvidenceResponse
	if err := json.NewDecoder(peer).Decode(&response); err != nil || !response.Ready {
		t.Fatalf("response %+v: %v", response, err)
	}
}
