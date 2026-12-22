package capture

import (
	"encoding/binary"
	"fmt"
	"net"
	"path"
	"path/filepath"
	"runtime"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/netrule"
)

type quicOwner func(source *net.UDPAddr) (recordedCaller, int, error)

func datagramEnds(packet []byte) (*net.UDPAddr, *net.UDPAddr, error) {
	bad := fmt.Errorf("not a UDP datagram")
	if len(packet) < 1 {
		return nil, nil, bad
	}
	var source, destination net.IP
	var offset int
	switch packet[0] >> 4 {
	case 4:
		offset = int(packet[0]&0x0f) * 4
		if offset < 20 || len(packet) < offset+8 || packet[9] != 17 {
			return nil, nil, bad
		}
		source, destination = net.IP(packet[12:16]), net.IP(packet[16:20])
	case 6:
		offset = 40
		if len(packet) < offset+8 || packet[6] != 17 {
			return nil, nil, bad
		}
		source, destination = net.IP(packet[8:24]), net.IP(packet[24:40])
	default:
		return nil, nil, bad
	}
	udp := packet[offset:]
	return &net.UDPAddr{IP: append(net.IP(nil), source...), Port: int(binary.BigEndian.Uint16(udp[0:2]))},
		&net.UDPAddr{IP: append(net.IP(nil), destination...), Port: int(binary.BigEndian.Uint16(udp[2:4]))}, nil
}

func (p *Proxy) refusesQUIC(packet []byte, owner quicOwner) bool {
	profile := p.profile()
	if profile.BlockQUIC || len(profile.Intercept) > 0 {
		return true
	}
	p.rules.mu.RLock()
	set := p.rules.set
	p.rules.mu.RUnlock()
	if set == nil {
		return false
	}
	input := netrule.Input{Port: 443, OS: runtime.GOOS}
	unknown := []string{"host", "end_user", "scope", "resource", "technology", "is_llm_host", "package_registry", "is_mirror_registry"}
	source, destination, err := datagramEnds(packet)
	if err != nil {
		unknown = append(unknown, "process", "user", "ip")
	} else {
		input.IP = destination.IP.String()
		caller, uid, err := owner(source)
		if err != nil || caller.ProcessIdentity == "" {
			unknown = append(unknown, "process", "user")
		} else {
			read := ruleInput(caller, uid, "", 443, input.IP)
			input.Process, input.User = path.Base(filepath.ToSlash(caller.ProcessIdentity)), read.User
		}
	}
	matched, err := set.MayMatch(input, unknown...)
	return err != nil || matched
}
