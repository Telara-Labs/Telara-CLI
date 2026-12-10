package capture

import "testing"

func TestSniffProtocol_NamesTheFlowAndKeepsNoBytes(t *testing.T) {
	cases := []struct {
		prefix []byte
		want   string
	}{
		{[]byte{0x16, 0x03, 0x01, 0x00, 0x05}, "tls"},
		{[]byte("SSH-2.0-OpenSSH"), "ssh"},
		{[]byte("GET /secret HTTP/1.1"), "http"},
		{[]byte("POST /v1/messages"), "http"},
		{[]byte("DELETE /v1/messages"), "http"},
		{[]byte("OPTIONS * HTTP/1.1"), "http"},
		{[]byte("PRI * HTTP/2.0"), "http"},
		{[]byte("nope"), "unknown"},
		{[]byte{0x16, 0x03}, "unknown"},
		{nil, "unknown"},
	}
	for _, tc := range cases {
		if got := sniffProtocol(tc.prefix); got != tc.want {
			t.Fatalf("%q -> %s, want %s", tc.prefix, got, tc.want)
		}
	}
}
