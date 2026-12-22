package capture

import (
	"fmt"
	"log"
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

func admitPeer(peerUID, serviceUID int, lookupErr error, _ FailMode) (closeConn bool, unreported bool) {
	if lookupErr != nil {
		log.Printf("capture peer admission refused: %v", RedactError(lookupErr))
		return true, false
	}
	if peerUID != serviceUID {
		log.Print("capture peer admission refused: peer belongs to another user")
		return true, false
	}
	return false, false
}
