package capture

import (
	"fmt"
	"net"
)

// listenCapture binds 127.0.0.1 only. Port 0 asks the OS for a port and the
// caller records it. A recorded port that is already taken is a hard error.
// The listener never moves to another port.
func listenCapture(port int) (net.Listener, error) {
	if port < 0 || port > 65535 {
		return nil, fmt.Errorf("capture port %d is not a port", port)
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		if port == 0 {
			return nil, err
		}
		return nil, fmt.Errorf("port %d is in use; run telara capture install to choose a new one", port)
	}
	return ln, nil
}

// admitPeer closes a connection owned by another user. A lookup failure
// follows the class fail mode. Fail open forwards and leaves the caller
// unreported. Fail closed closes the connection.
func admitPeer(peerUID, serviceUID int, lookupErr error, mode FailMode) (closeConn bool, unreported bool) {
	if lookupErr != nil {
		if mode == FailOpen {
			return false, true
		}
		return true, false
	}
	if peerUID != serviceUID {
		return true, false
	}
	return false, false
}
