package listeners

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

const (
	capConnectWithDB    = 1 << 3
	capCompress         = 1 << 5
	capProtocol41       = 1 << 9
	capSSL              = 1 << 11
	capSecureConnection = 1 << 15
	capPluginAuth       = 1 << 19
	capConnectAttrs     = 1 << 20
	capLenencAuth       = 1 << 21
	capZstd             = 1 << 26
)

const (
	pluginNative = "mysql_native_password"
	pluginSHA2   = "caching_sha2_password"
	pluginClear  = "mysql_clear_password"
)

func readPacket(r io.Reader) (sequence byte, payload []byte, err error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, nil, err
	}
	length := int(header[0]) | int(header[1])<<8 | int(header[2])<<16
	if length > maxHandshake {
		return 0, nil, fmt.Errorf("mysql handshake: a packet of %d bytes", length)
	}
	payload = make([]byte, length)
	_, err = io.ReadFull(r, payload)
	return header[3], payload, err
}

func writePacket(w io.Writer, sequence byte, payload []byte) error {
	header := []byte{byte(len(payload)), byte(len(payload) >> 8), byte(len(payload) >> 16), sequence}
	_, err := w.Write(append(header, payload...))
	return err
}

func mysqlRefuse(w io.Writer, sequence byte, message string) error {
	payload := append([]byte{0xff, 0x15, 0x04, '#'}, "28000"+message...)
	_ = writePacket(w, sequence, payload)
	return errors.New(message)
}

type greeting struct {
	capabilities uint32
	charset      byte
	version      []byte
}

func parseGreeting(p []byte) (greeting, error) {
	short := errors.New("mysql handshake: unreadable server greeting")
	if len(p) < 1 || p[0] != 10 {
		return greeting{}, short
	}
	version, rest, ok := bytes.Cut(p[1:], []byte{0})
	if !ok || len(rest) < 4+8+1+2+1+2+2 {
		return greeting{}, short
	}
	low := binary.LittleEndian.Uint16(rest[13:])
	high := binary.LittleEndian.Uint16(rest[18:])
	return greeting{capabilities: uint32(low) | uint32(high)<<16, charset: rest[15], version: version}, nil
}

func buildGreeting(g greeting, scramble []byte) []byte {
	out := append([]byte{10}, g.version...)
	out = append(out, 0, 1, 0, 0, 0)
	out = append(out, scramble[:8]...)
	out = append(out, 0)
	out = binary.LittleEndian.AppendUint16(out, uint16(g.capabilities))
	out = append(out, g.charset, 2, 0)
	out = binary.LittleEndian.AppendUint16(out, uint16(g.capabilities>>16))
	out = append(out, 21)
	out = append(out, make([]byte, 10)...)
	out = append(out, scramble[8:20]...)
	out = append(out, 0)
	return append(append(out, pluginNative...), 0)
}

type login struct {
	capabilities uint32
	maxPacket    uint32
	charset      byte
	database     string
}

func parseLogin(p []byte) (login, error) {
	short := errors.New("mysql handshake: unreadable client response")
	if len(p) < 32 {
		return login{}, short
	}
	l := login{capabilities: binary.LittleEndian.Uint32(p), maxPacket: binary.LittleEndian.Uint32(p[4:]), charset: p[8]}
	if l.capabilities&capProtocol41 == 0 {
		return login{}, errors.New("mysql handshake: this client protocol is too old")
	}
	_, rest, ok := bytes.Cut(p[32:], []byte{0})
	if !ok || len(rest) < 1 {
		return login{}, short
	}
	n := int(rest[0])
	if n >= 251 || len(rest) < 1+n {
		return login{}, short
	}
	rest = rest[1+n:]
	if l.capabilities&capConnectWithDB != 0 {
		database, _, ok := bytes.Cut(rest, []byte{0})
		if !ok {
			return login{}, short
		}
		l.database = string(database)
	}
	return l, nil
}

func loginPacket(l login, user, database string) []byte {
	out := binary.LittleEndian.AppendUint32(nil, l.capabilities)
	out = binary.LittleEndian.AppendUint32(out, l.maxPacket)
	out = append(out, l.charset)
	out = append(out, make([]byte, 23)...)
	out = append(append(out, user...), 0)
	out = append(out, 0)
	if l.capabilities&capConnectWithDB != 0 {
		out = append(append(out, database...), 0)
	}
	return append(append(out, pluginSHA2...), 0)
}

func (t Target) serveMySQL(ctx context.Context, client net.Conn) error {
	_ = client.SetDeadline(time.Now().Add(handshakeTimeout))
	config, err := t.tlsConfig()
	if err != nil {
		return mysqlRefuse(client, 0, err.Error())
	}
	raw, err := t.dial(ctx)
	if err != nil {
		return mysqlRefuse(client, 0, err.Error())
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(handshakeTimeout))
	_, payload, err := readPacket(raw)
	if err != nil {
		return mysqlRefuse(client, 0, "the connector closed the connection")
	}
	server, err := parseGreeting(payload)
	if err != nil {
		return mysqlRefuse(client, 0, err.Error())
	}
	if server.capabilities&capSSL == 0 {
		return mysqlRefuse(client, 0, "the connector does not offer TLS")
	}
	offered := server
	offered.capabilities &^= capSSL | capCompress | capZstd | capConnectAttrs | capLenencAuth
	offered.capabilities |= capProtocol41 | capSecureConnection | capPluginAuth | capConnectWithDB
	scramble := make([]byte, 20)
	if _, err := rand.Read(scramble); err != nil {
		return err
	}
	for i := range scramble {
		scramble[i] = scramble[i]%94 + 33
	}
	if err := writePacket(client, 0, buildGreeting(offered, scramble)); err != nil {
		return err
	}
	_, payload, err = readPacket(client)
	if err != nil {
		return err
	}
	local, err := parseLogin(payload)
	if err != nil {
		return mysqlRefuse(client, 2, err.Error())
	}
	if local.capabilities&capSSL != 0 {
		return mysqlRefuse(client, 2, "connect to the loopback listener without TLS")
	}
	database, err := t.database(local.database)
	if err != nil {
		return mysqlRefuse(client, 2, err.Error())
	}
	token, err := t.token()
	if err != nil {
		return mysqlRefuse(client, 2, err.Error())
	}
	local.capabilities &= offered.capabilities
	local.capabilities |= capSSL | capPluginAuth | capSecureConnection
	if database != "" {
		local.capabilities |= capConnectWithDB
	}
	sslRequest := loginPacket(local, "", "")[:32]
	if err := writePacket(raw, 1, sslRequest); err != nil {
		return err
	}
	up := tls.Client(raw, config)
	if err := up.HandshakeContext(ctx); err != nil {
		return mysqlRefuse(client, 2, "connector TLS: "+err.Error())
	}
	if err := writePacket(up, 2, loginPacket(local, t.loginName(), database)); err != nil {
		return err
	}
	result, err := finishAuth(up, token)
	if err != nil {
		return mysqlRefuse(client, 2, err.Error())
	}
	if err := writePacket(client, 2, result); err != nil {
		return err
	}
	if result[0] != 0 {
		return errors.New("the connector refused the sign-in")
	}
	_ = client.SetDeadline(time.Time{})
	_ = raw.SetDeadline(time.Time{})
	pipe(client, up)
	return nil
}

func finishAuth(up io.ReadWriter, token string) ([]byte, error) {
	secret := append([]byte(token), 0)
	for range 4 {
		sequence, payload, err := readPacket(up)
		if err != nil {
			return nil, errors.New("the connector closed the connection during sign-in")
		}
		if len(payload) == 0 {
			break
		}
		switch payload[0] {
		case 0x00, 0xff:
			return payload, nil
		case 0xfe:
			plugin, _, _ := bytes.Cut(payload[1:], []byte{0})
			if string(plugin) != pluginClear && string(plugin) != pluginSHA2 {
				return nil, fmt.Errorf("the connector asked for the unsupported sign-in method %q", plugin)
			}
			if err := writePacket(up, sequence+1, secret); err != nil {
				return nil, err
			}
		case 0x01:
			if len(payload) != 2 || payload[1] != 4 {
				return nil, errors.New("the connector sent an unexpected sign-in step")
			}
			if err := writePacket(up, sequence+1, secret); err != nil {
				return nil, err
			}
		default:
			return nil, errors.New("the connector sent an unexpected sign-in step")
		}
	}
	return nil, errors.New("the connector did not finish the sign-in")
}
