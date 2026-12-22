package capture

import (
	"encoding/binary"
	"net"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestScopedDiagMatchesTupleAndInterface(t *testing.T) {
	local := &net.TCPAddr{IP: net.ParseIP("fe80::1"), Port: 443, Zone: "eth0"}
	remote := &net.TCPAddr{IP: net.ParseIP("fe80::2"), Port: 1000, Zone: "eth0"}
	data := make([]byte, 72)
	data[0], data[1] = unix.AF_INET6, 1
	binary.BigEndian.PutUint16(data[4:6], 1000)
	binary.BigEndian.PutUint16(data[6:8], 443)
	copy(data[8:24], remote.IP.To16())
	copy(data[24:40], local.IP.To16())
	binary.NativeEndian.PutUint32(data[40:44], 7)
	binary.NativeEndian.PutUint32(data[68:72], 42)
	row := syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: 20, Seq: 1}, Data: data}
	done := syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: unix.NLMSG_DONE, Seq: 1}}
	complete, inodes, err := parseDiagMessages([]syscall.NetlinkMessage{row, done}, local, remote, 7)
	if err != nil || !complete || len(inodes) != 1 || inodes[0] != "42" {
		t.Fatalf("complete %v inodes %v err %v", complete, inodes, err)
	}
	_, inodes, err = parseDiagMessages([]syscall.NetlinkMessage{row}, local, remote, 8)
	if err != nil || len(inodes) != 0 {
		t.Fatalf("wrong interface matched: %v %v", inodes, err)
	}
}

func TestScopedDiagRefusesIncompleteResponses(t *testing.T) {
	local, remote := testTCP(10), testTCP(20)
	for _, msg := range []syscall.NetlinkMessage{
		{Header: syscall.NlMsghdr{Type: 20, Seq: 1}, Data: []byte{1}},
		{Header: syscall.NlMsghdr{Type: unix.NLMSG_DONE, Seq: 2}},
		{Header: syscall.NlMsghdr{Type: unix.NLMSG_DONE, Seq: 1, Flags: unix.NLM_F_DUMP_INTR}},
		{Header: syscall.NlMsghdr{Type: unix.NLMSG_ERROR, Seq: 1}},
		{Header: syscall.NlMsghdr{Type: unix.NLMSG_DONE, Seq: 1}, Data: []byte{1, 0, 0, 0}},
	} {
		if _, _, err := parseDiagMessages([]syscall.NetlinkMessage{msg}, local, remote, 1); err == nil {
			t.Fatalf("accepted %+v", msg)
		}
	}
}
