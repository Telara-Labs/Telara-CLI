package capture

import "bytes"

// sniffProtocol names a tunneled flow from its first bytes. The name is the
// only thing kept. The bytes are not stored.
func sniffProtocol(prefix []byte) string {
	if len(prefix) >= 3 && prefix[0] == 0x16 && prefix[1] == 0x03 && prefix[2] >= 0x01 && prefix[2] <= 0x04 {
		return "tls"
	}
	if bytes.HasPrefix(prefix, []byte("SSH-")) {
		return "ssh"
	}
	for _, method := range []string{"GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "PATCH ", "OPTIONS ", "CONNECT ", "TRACE ", "HTTP/", "PRI "} {
		if bytes.HasPrefix(prefix, []byte(method)) {
			return "http"
		}
	}
	return "unknown"
}
