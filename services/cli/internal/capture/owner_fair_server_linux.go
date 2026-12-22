package capture

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

type ownerAdmission struct {
	mu          sync.Mutex
	queue       ownerFairQueue
	waiting     map[string]int
	running     map[string]int
	connections map[*ownerQueuedRequest]bool
	pending     map[*ownerQueuedRequest]bool
	authPending map[*net.UnixConn]uint32
	authCounts  map[uint32]int
	authPeers   map[*net.UnixConn]*ownerPeerProcess
	authClients map[ownerAdmissionClient]int
	authIdle    map[*net.UnixConn]time.Time
	active      int
	handle      func(context.Context, *net.UnixConn) error
}

type ownerAdmissionClient struct {
	uid uint32
	pid int
}

type readinessPortContextKey struct{}

type protectedOwnerScheduler struct {
	admission  *ownerAdmission
	identities sync.Map
}

type protectedOwnerIdentity struct {
	uid  uint32
	done chan error
}

type protectedOwnerChannel struct {
	conn *net.UnixConn
	uid  uint32
}

func serveProtectedOwnerChannels(ctx context.Context, channels <-chan protectedOwnerChannel) error {
	if channels == nil {
		return fmt.Errorf("protected capture channels unavailable")
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	scheduler := newProtectedOwnerScheduler(serveMessageBoundOwnerRequest)
	for {
		select {
		case <-ctx.Done():
			return nil
		case channel, ok := <-channels:
			if !ok {
				return nil
			}
			if err := scheduler.submit(runCtx, channel.conn, channel.uid); err != nil {
				if channel.conn != nil {
					channel.conn.Close()
				}
				return fmt.Errorf("protected capture channel admission refused: %w", err)
			}
		}
	}
}

func newProtectedOwnerScheduler(handle func(context.Context, *net.UnixConn, uint32) error) *protectedOwnerScheduler {
	s := &protectedOwnerScheduler{}
	s.admission = &ownerAdmission{waiting: map[string]int{}, running: map[string]int{}, connections: map[*ownerQueuedRequest]bool{}, pending: map[*ownerQueuedRequest]bool{}}
	s.admission.handle = func(ctx context.Context, conn *net.UnixConn) error {
		value, ok := s.identities.Load(conn)
		if !ok {
			return fmt.Errorf("protected capture admission identity unavailable")
		}
		identity := value.(protectedOwnerIdentity)
		defer s.identities.Delete(conn)
		if handle == nil {
			if identity.done != nil {
				identity.done <- fmt.Errorf("protected capture admission worker unavailable")
			}
			return fmt.Errorf("protected capture admission worker unavailable")
		}
		err := handle(ctx, conn, identity.uid)
		if identity.done != nil {
			identity.done <- err
		}
		return err
	}
	return s
}

func (s *protectedOwnerScheduler) submit(ctx context.Context, conn *net.UnixConn, uid uint32) error {
	return s.submitTracked(ctx, conn, uid, nil)
}

func (s *protectedOwnerScheduler) submitTracked(ctx context.Context, conn *net.UnixConn, uid uint32, done chan error) error {
	if conn == nil || uid == 0 {
		return fmt.Errorf("protected capture admission requires a non-root user and channel")
	}
	requestCtx, cancel := context.WithTimeout(ctx, ownerRequestDeadline)
	principal := fmt.Sprintf("%d", uid)
	request := &ownerQueuedRequest{principal: principal, ctx: requestCtx, conn: conn, cancel: cancel}
	a := s.admission
	a.mu.Lock()
	if len(a.connections) >= ownerMaxQueuedRequests+ownerMaxConnections || a.waiting[principal] >= ownerMaxQueuedPerPrincipal {
		a.mu.Unlock()
		cancel()
		return fmt.Errorf("protected capture admission capacity exceeded")
	}
	if _, exists := s.identities.LoadOrStore(conn, protectedOwnerIdentity{uid: uid, done: done}); exists {
		a.mu.Unlock()
		cancel()
		return fmt.Errorf("protected capture channel already admitted")
	}
	if err := a.queue.enqueue(request); err != nil {
		s.identities.Delete(conn)
		a.mu.Unlock()
		cancel()
		return err
	}
	a.connections[request], a.pending[request] = true, true
	a.waiting[principal]++
	a.dispatchLocked()
	a.mu.Unlock()
	go func() {
		<-requestCtx.Done()
		removed := a.removeWaiting(request)
		if !removed {
			a.mu.Lock()
			_, stillActive := a.connections[request]
			a.mu.Unlock()
			removed = !stillActive
		}
		if removed {
			if value, ok := s.identities.LoadAndDelete(conn); ok {
				identity := value.(protectedOwnerIdentity)
				if identity.done != nil {
					identity.done <- requestCtx.Err()
				}
			}
		}
		conn.Close()
	}()
	return nil
}

func serveFairOwnerEvidence(ctx context.Context, listener *net.UnixListener, authenticate func(context.Context, *net.UnixConn) (string, error), handle func(context.Context, *net.UnixConn) error, probe func(context.Context, *net.UnixConn) error, allowedUID ...uint32) error {
	if authenticate == nil || handle == nil {
		return fmt.Errorf("capture owner admission requires authentication and a worker")
	}
	if len(allowedUID) > 1 || (len(allowedUID) == 1 && allowedUID[0] == 0) {
		return fmt.Errorf("capture owner readiness UID is invalid")
	}
	var authenticationWorkers sync.WaitGroup
	defer authenticationWorkers.Wait()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s := &ownerAdmission{waiting: map[string]int{}, running: map[string]int{}, connections: map[*ownerQueuedRequest]bool{}, pending: map[*ownerQueuedRequest]bool{}, authPending: map[*net.UnixConn]uint32{}, authCounts: map[uint32]int{}, authPeers: map[*net.UnixConn]*ownerPeerProcess{}, authClients: map[ownerAdmissionClient]int{}, authIdle: map[*net.UnixConn]time.Time{}, handle: handle}
	stopped := make(chan struct{})
	defer close(stopped)
	go func() {
		select {
		case <-ctx.Done():
			listener.Close()
			s.mu.Lock()
			for request := range s.connections {
				request.conn.Close()
			}
			for conn := range s.authPending {
				conn.Close()
			}
			s.mu.Unlock()
		case <-stopped:
		}
	}()
	for {
		conn, err := listener.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("capture owner admission accept: %w", err)
		}
		peer, err := pinOwnerPeer(conn)
		if err != nil {
			refuseOwnerConnection(conn, "capture owner peer credentials unavailable")
			continue
		}
		if len(allowedUID) == 1 && peer.uid != allowedUID[0] {
			peer.close()
			refuseOwnerConnection(conn, "capture owner readiness user mismatch")
			continue
		}
		client := ownerAdmissionClient{uid: peer.uid, pid: peer.pid}
		s.mu.Lock()
		var evicted *net.UnixConn
		if s.authClients[client] >= ownerMaxConnectionsPerUID {
			evicted = s.oldestClientIdleLocked(client)
		} else if s.authCounts[peer.uid] >= ownerMaxQueuedPerPrincipal {
			evicted = s.oldestIdleLocked(&peer.uid)
		} else if len(s.authPending) >= ownerMaxConnections {
			evicted = s.oldestIdleLocked(nil)
		}
		if evicted != nil {
			s.releaseAuthenticationLocked(evicted)
		}
		authAdmitted := len(s.authPending) < ownerMaxConnections && s.authCounts[peer.uid] < ownerMaxQueuedPerPrincipal && s.authClients[client] < ownerMaxConnectionsPerUID
		if authAdmitted {
			s.authPending[conn] = peer.uid
			s.authCounts[peer.uid]++
			s.authPeers[conn] = peer
			s.authClients[client]++
			s.authIdle[conn] = time.Now()
		}
		s.mu.Unlock()
		if evicted != nil {
			refuseOwnerConnection(evicted, "capture owner idle request displaced by a newer request")
		}
		if !authAdmitted {
			peer.close()
			refuseOwnerConnection(conn, "capture owner authentication capacity exceeded")
			continue
		}
		authenticationWorkers.Add(1)
		go func() {
			defer authenticationWorkers.Done()
			requestCtx, cancel := context.WithTimeout(ctx, ownerRequestDeadline)
			authDone := make(chan struct{})
			go func() {
				select {
				case <-requestCtx.Done():
					conn.Close()
				case <-authDone:
				}
			}()
			_ = conn.SetDeadline(time.Now().Add(ownerRequestDeadline))
			readErr := setOwnerMessageCredentials(conn, true)
			if readErr == nil {
				readErr = requireOwnerEmptyInput(conn)
			}
			if readErr == nil {
				var n int
				n, readErr = conn.Write([]byte{0x52})
				if readErr == nil && n != 1 {
					readErr = fmt.Errorf("capture readiness challenge incomplete")
				}
			}
			var marker byte
			if readErr == nil {
				var sender *ownerPeerProcess
				marker, sender, readErr = readOwnerMessagePeer(conn)
				if sender != nil {
					if sender.uid != client.uid || sender.pid != client.pid {
						readErr = fmt.Errorf("capture owner message sender differs from connecting process")
					}
					sender.close()
				}
			}
			port := 0
			if readErr == nil && marker == 0 {
				for i := 0; i < 2 && readErr == nil; i++ {
					var b byte
					var sender *ownerPeerProcess
					b, sender, readErr = readOwnerMessagePeer(conn)
					if sender != nil {
						if sender.uid != client.uid || sender.pid != client.pid {
							readErr = fmt.Errorf("capture readiness frame has multiple senders")
						}
						sender.close()
					}
					port = port<<8 | int(b)
				}
				if readErr == nil && port == 0 {
					readErr = fmt.Errorf("capture readiness port is invalid")
				}
				if readErr == nil {
					var extra [1]byte
					if n, err := conn.Read(extra[:]); n != 0 || err != io.EOF {
						readErr = fmt.Errorf("capture readiness frame has trailing or incomplete data")
					}
				}
			}
			_ = conn.SetReadDeadline(time.Time{})
			s.mu.Lock()
			_, stillAdmitted := s.authPending[conn]
			if readErr == nil {
				connected := s.authPeers[conn]
				if connected == nil || connected.validate() != nil {
					readErr = fmt.Errorf("capture owner message sender differs from connecting process")
				}
			}
			delete(s.authIdle, conn)
			s.mu.Unlock()
			if err := setOwnerMessageCredentials(conn, false); err != nil && readErr == nil {
				readErr = err
			}
			if !stillAdmitted {
				close(authDone)
				cancel()
				conn.Close()
				return
			}
			if readErr == nil && marker == 0 {
				var probeErr error
				if probe == nil {
					probeErr = fmt.Errorf("capture owner readiness unavailable")
				} else {
					probeErr = probe(context.WithValue(requestCtx, readinessPortContextKey{}, port), conn)
				}
				close(authDone)
				s.mu.Lock()
				s.releaseAuthenticationLocked(conn)
				s.mu.Unlock()
				cancel()
				if probeErr != nil {
					refuseOwnerConnection(conn, "capture owner readiness unavailable")
				} else {
					conn.Close()
				}
				return
			}
			var principal string
			var err error
			if readErr != nil || marker != 1 {
				err = fmt.Errorf("capture owner request marker invalid")
			} else {
				principal, err = authenticate(requestCtx, conn)
			}
			close(authDone)
			s.mu.Lock()
			s.releaseAuthenticationLocked(conn)
			s.mu.Unlock()
			if err != nil || principal == "" || requestCtx.Err() != nil {
				cancel()
				refuseOwnerConnection(conn, "capture owner service identity unavailable")
				return
			}
			request := &ownerQueuedRequest{principal: principal, ctx: requestCtx, conn: conn, cancel: cancel}
			s.mu.Lock()
			admitted := len(s.connections) < ownerMaxQueuedRequests+ownerMaxConnections && s.waiting[principal] < ownerMaxQueuedPerPrincipal
			if admitted {
				s.connections[request] = true
				s.pending[request] = true
				s.waiting[principal]++
			}
			s.mu.Unlock()
			if !admitted {
				cancel()
				refuseOwnerConnection(conn, "capture owner admission capacity exceeded")
				return
			}
			go func() {
				if err := waitOwnerSocketReady(requestCtx, conn); err != nil {
					s.removeWaiting(request)
					cancel()
					refuseOwnerConnection(conn, "capture owner request incomplete")
					return
				}
				s.mu.Lock()
				if err := s.queue.enqueue(request); err != nil {
					s.waiting[principal]--
					if s.waiting[principal] == 0 {
						delete(s.waiting, principal)
					}
					delete(s.connections, request)
					delete(s.pending, request)
					s.mu.Unlock()
					cancel()
					refuseOwnerConnection(conn, "capture owner request queue full")
					return
				}
				s.dispatchLocked()
				s.mu.Unlock()
				go func() {
					<-requestCtx.Done()
					if s.removeWaiting(request) {
						refuseOwnerConnection(conn, "capture owner request deadline exceeded")
					} else {
						conn.Close()
					}
				}()
			}()
		}()
	}
}

func requireOwnerEmptyInput(conn *net.UnixConn) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return fmt.Errorf("capture owner input state unavailable: %w", err)
	}
	var pending int
	var inputErr error
	if err := raw.Control(func(fd uintptr) {
		pending, inputErr = unix.IoctlGetInt(int(fd), unix.TIOCINQ)
	}); err != nil {
		return fmt.Errorf("capture owner input state unavailable: %w", err)
	}
	if inputErr != nil {
		return fmt.Errorf("capture owner input state unavailable: %w", inputErr)
	}
	if pending != 0 {
		return fmt.Errorf("capture owner request arrived before its challenge")
	}
	return nil
}

func (s *ownerAdmission) releaseAuthenticationLocked(conn *net.UnixConn) {
	uid, found := s.authPending[conn]
	if !found {
		return
	}
	delete(s.authPending, conn)
	if peer := s.authPeers[conn]; peer != nil {
		client := ownerAdmissionClient{uid: peer.uid, pid: peer.pid}
		s.authClients[client]--
		if s.authClients[client] == 0 {
			delete(s.authClients, client)
		}
		delete(s.authPeers, conn)
		peer.close()
	}
	delete(s.authIdle, conn)
	s.authCounts[uid]--
	if s.authCounts[uid] == 0 {
		delete(s.authCounts, uid)
	}
}

func (s *ownerAdmission) oldestClientIdleLocked(client ownerAdmissionClient) *net.UnixConn {
	var oldest *net.UnixConn
	var when time.Time
	for conn, at := range s.authIdle {
		peer := s.authPeers[conn]
		if peer == nil || peer.uid != client.uid || peer.pid != client.pid {
			continue
		}
		if oldest == nil || at.Before(when) {
			oldest, when = conn, at
		}
	}
	return oldest
}

func (s *ownerAdmission) oldestIdleLocked(uid *uint32) *net.UnixConn {
	var oldest *net.UnixConn
	var when time.Time
	for conn, at := range s.authIdle {
		if uid != nil && s.authPending[conn] != *uid {
			continue
		}
		if oldest == nil || at.Before(when) {
			oldest, when = conn, at
		}
	}
	return oldest
}

func (s *ownerAdmission) removeWaiting(request *ownerQueuedRequest) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.pending[request] {
		return false
	}
	s.queue.remove(request)
	s.waiting[request.principal]--
	if s.waiting[request.principal] == 0 {
		delete(s.waiting, request.principal)
	}
	delete(s.connections, request)
	delete(s.pending, request)
	s.dispatchLocked()
	return true
}

func (s *ownerAdmission) dispatchLocked() {
	for s.active < ownerMaxConnections && s.queue.size > 0 {
		attempts := s.queue.size
		var request *ownerQueuedRequest
		for attempts > 0 {
			attempts--
			candidate, err := s.queue.dequeue()
			if err != nil {
				s.waiting[candidate.principal]--
				if s.waiting[candidate.principal] == 0 {
					delete(s.waiting, candidate.principal)
				}
				delete(s.connections, candidate)
				delete(s.pending, candidate)
				if candidate.cancel != nil {
					candidate.cancel()
				}
				candidate.conn.Close()
				continue
			}
			if s.running[candidate.principal] >= ownerMaxConnectionsPerUID {
				if err := s.queue.enqueue(candidate); err != nil {
					candidate.conn.Close()
					s.waiting[candidate.principal]--
					if s.waiting[candidate.principal] == 0 {
						delete(s.waiting, candidate.principal)
					}
					delete(s.connections, candidate)
					delete(s.pending, candidate)
					if candidate.cancel != nil {
						candidate.cancel()
					}
				}
				continue
			}
			request = candidate
			break
		}
		if request == nil {
			return
		}
		s.waiting[request.principal]--
		delete(s.pending, request)
		if s.waiting[request.principal] == 0 {
			delete(s.waiting, request.principal)
		}
		s.running[request.principal]++
		s.active++
		go func() {
			defer request.cancel()
			conn := request.conn.(*net.UnixConn)
			if err := s.handle(request.ctx, conn); err != nil {
				refuseOwnerConnection(conn, "capture owner evidence unavailable")
			} else {
				conn.Close()
			}
			s.mu.Lock()
			delete(s.connections, request)
			s.running[request.principal]--
			if s.running[request.principal] == 0 {
				delete(s.running, request.principal)
			}
			s.active--
			s.dispatchLocked()
			s.mu.Unlock()
		}()
	}
}

func waitOwnerSocketReady(ctx context.Context, conn *net.UnixConn) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	// poll-exception: (d) bounded wait for one local owner socket to become ready, ended by ctx.
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var ready bool
		var pollErr error
		if err := raw.Control(func(fd uintptr) {
			fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
			_, pollErr = unix.Poll(fds, 0)
			ready = fds[0].Revents != 0
		}); err != nil {
			return err
		}
		if pollErr != nil {
			return pollErr
		}
		if ready {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func refuseOwnerConnection(conn *net.UnixConn, reason string) {
	_ = conn.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
	_ = json.NewEncoder(conn).Encode(ownerEvidenceResponse{Error: reason})
	conn.Close()
}
