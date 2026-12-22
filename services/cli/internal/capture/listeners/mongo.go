package listeners

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"time"
)

const mongoOpMsg = 2013

func bsonAppend(doc []byte, name string, value any) []byte {
	switch v := value.(type) {
	case int32:
		doc = append(append(append(doc, 0x10), name...), 0)
		return binary.LittleEndian.AppendUint32(doc, uint32(v))
	case string:
		doc = append(append(append(doc, 0x02), name...), 0)
		doc = binary.LittleEndian.AppendUint32(doc, uint32(len(v)+1))
		return append(append(doc, v...), 0)
	case []byte:
		doc = append(append(append(doc, 0x05), name...), 0)
		doc = binary.LittleEndian.AppendUint32(doc, uint32(len(v)))
		return append(append(doc, 0), v...)
	}
	panic(fmt.Sprintf("unsupported bson value %T", value))
}

func saslStart(user, token string) []byte {
	var elements []byte
	elements = bsonAppend(elements, "saslStart", int32(1))
	elements = bsonAppend(elements, "mechanism", "PLAIN")
	elements = bsonAppend(elements, "payload", []byte("\x00"+user+"\x00"+token))
	elements = bsonAppend(elements, "$db", "$external")
	doc := binary.LittleEndian.AppendUint32(nil, uint32(4+len(elements)+1))
	doc = append(append(doc, elements...), 0)

	out := binary.LittleEndian.AppendUint32(nil, uint32(16+4+1+len(doc)))
	out = binary.LittleEndian.AppendUint32(out, 1)
	out = binary.LittleEndian.AppendUint32(out, 0)
	out = binary.LittleEndian.AppendUint32(out, mongoOpMsg)
	out = binary.LittleEndian.AppendUint32(out, 0)
	out = append(out, 0)
	return append(out, doc...)
}

func replyOutcome(doc []byte) (ok bool, message string, err error) {
	bad := errors.New("unreadable sign-in reply from the connector")
	if len(doc) < 5 || int(binary.LittleEndian.Uint32(doc)) != len(doc) {
		return false, "", bad
	}
	for i := 4; i < len(doc)-1; {
		kind := doc[i]
		i++
		end := i
		for end < len(doc) && doc[end] != 0 {
			end++
		}
		if end >= len(doc) {
			return false, "", bad
		}
		name := string(doc[i:end])
		i = end + 1
		size := 0
		switch kind {
		case 0x01, 0x09, 0x11, 0x12:
			size = 8
		case 0x10:
			size = 4
		case 0x08:
			size = 1
		case 0x0a:
			size = 0
		case 0x02, 0x03, 0x04, 0x05:
			if i+4 > len(doc) {
				return false, "", bad
			}
			size = int(binary.LittleEndian.Uint32(doc[i:]))
			switch kind {
			case 0x02:
				size += 4
			case 0x05:
				size += 5
			}
		default:
			return false, "", bad
		}
		if size < 0 || i+size > len(doc) {
			return false, "", bad
		}
		value := doc[i : i+size]
		i += size
		switch {
		case name == "ok" && kind == 0x01:
			ok = math.Float64frombits(binary.LittleEndian.Uint64(value)) == 1
		case name == "ok" && (kind == 0x10 || kind == 0x12 || kind == 0x08):
			ok = value[0] == 1
		case name == "errmsg" && kind == 0x02 && size > 5:
			message = string(value[4 : size-1])
		}
	}
	return ok, message, nil
}

func (t Target) serveMongo(ctx context.Context, client net.Conn) error {
	config, err := t.tlsConfig()
	if err != nil {
		return err
	}
	token, err := t.token()
	if err != nil {
		return err
	}
	raw, err := t.dial(ctx)
	if err != nil {
		return err
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(handshakeTimeout))
	up := tls.Client(raw, config)
	if err := up.HandshakeContext(ctx); err != nil {
		return fmt.Errorf("connector TLS: %w", err)
	}
	if _, err := up.Write(saslStart(t.loginName(), token)); err != nil {
		return err
	}
	var header [16]byte
	if _, err := io.ReadFull(up, header[:]); err != nil {
		return errors.New("the connector closed the connection during sign-in")
	}
	length := binary.LittleEndian.Uint32(header[:])
	if length < 26 || length > maxHandshake || binary.LittleEndian.Uint32(header[12:]) != mongoOpMsg {
		return errors.New("unreadable sign-in reply from the connector")
	}
	body := make([]byte, length-16)
	if _, err := io.ReadFull(up, body); err != nil {
		return err
	}
	ok, message, err := replyOutcome(body[5:])
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("the connector refused the sign-in: %s", message)
	}
	_ = raw.SetDeadline(time.Time{})
	pipe(client, up)
	return nil
}
