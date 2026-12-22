package listeners

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"time"
)

const (
	PostgresPort = 6432
	MySQLPort    = 4306
	MongoPort    = 37017
)

type databaseEngine struct {
	port   int
	client string
	handle func(Target, context.Context, net.Conn) error
}

var databaseEngines = map[string]databaseEngine{
	"postgres": {PostgresPort, "psql", Target.servePostgres},
	"mysql":    {MySQLPort, "mysql", Target.serveMySQL},
	"mongodb":  {MongoPort, "mongosh", Target.serveMongo},
}

func DatabaseDefaults(engine string) (port int, client string, ok bool) {
	e, ok := databaseEngines[engine]
	return e.port, e.client, ok
}

func DatabaseEngines() []string {
	names := make([]string, 0, len(databaseEngines))
	for name := range databaseEngines {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func ServeDatabase(ctx context.Context, ln net.Listener, engine string, target Target, report func(error)) error {
	e, ok := databaseEngines[engine]
	if !ok {
		_ = ln.Close()
		return fmt.Errorf("%q has no local database listener; supported are %s", engine, strings.Join(DatabaseEngines(), ", "))
	}
	return serveConns(ctx, ln, report, func(ctx context.Context, conn net.Conn) error {
		return e.handle(target, ctx, conn)
	})
}

const maxHandshake = 1 << 16

const (
	pgProtocol3 = 196608
	pgSSL       = 80877103
	pgGSS       = 80877104
	pgCancel    = 80877102
)

func readStartup(r io.Reader) (code uint32, body []byte, err error) {
	var header [8]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, nil, err
	}
	length := binary.BigEndian.Uint32(header[:4])
	if length < 8 || length > maxHandshake {
		return 0, nil, fmt.Errorf("postgres startup: a message of %d bytes", length)
	}
	body = make([]byte, length-8)
	if _, err := io.ReadFull(r, body); err != nil {
		return 0, nil, err
	}
	return binary.BigEndian.Uint32(header[4:]), body, nil
}

func startupMessage(code uint32, body []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(8+len(body)))
	out = binary.BigEndian.AppendUint32(out, code)
	return append(out, body...)
}

func startupParameters(body []byte) (map[string]string, error) {
	params := map[string]string{}
	fields := strings.Split(strings.TrimSuffix(string(body), "\x00\x00"), "\x00")
	if len(fields)%2 != 0 {
		return nil, errors.New("postgres startup: unreadable parameters")
	}
	for i := 0; i < len(fields); i += 2 {
		params[fields[i]] = fields[i+1]
	}
	return params, nil
}

func pgRefuse(w io.Writer, message string) error {
	fields := "SFATAL\x00VFATAL\x00C28000\x00M" + message + "\x00\x00"
	out := append([]byte{'E'}, binary.BigEndian.AppendUint32(nil, uint32(4+len(fields)))...)
	_, _ = w.Write(append(out, fields...))
	return errors.New(message)
}

func (t Target) pgUpstream(ctx context.Context) (net.Conn, error) {
	config, err := t.tlsConfig()
	if err != nil {
		return nil, err
	}
	raw, err := t.dial(ctx)
	if err != nil {
		return nil, err
	}
	_ = raw.SetDeadline(time.Now().Add(handshakeTimeout))
	answer := []byte{0}
	if _, err = raw.Write(startupMessage(pgSSL, nil)); err == nil {
		_, err = io.ReadFull(raw, answer)
	}
	if err == nil && answer[0] != 'S' {
		err = errors.New("the connector does not offer TLS")
	}
	secured := tls.Client(raw, config)
	if err == nil {
		err = secured.HandshakeContext(ctx)
	}
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("connector TLS: %w", err)
	}
	return secured, nil
}

func (t Target) servePostgres(ctx context.Context, client net.Conn) error {
	_ = client.SetDeadline(time.Now().Add(handshakeTimeout))
	var params map[string]string
	for range 3 {
		code, body, err := readStartup(client)
		if err != nil {
			return err
		}
		switch code {
		case pgSSL, pgGSS:
			if _, err := client.Write([]byte{'N'}); err != nil {
				return err
			}
			continue
		case pgCancel:
			up, err := t.pgUpstream(ctx)
			if err != nil {
				return err
			}
			defer up.Close()
			_, err = up.Write(startupMessage(pgCancel, body))
			return err
		case pgProtocol3:
			if params, err = startupParameters(body); err != nil {
				return err
			}
		default:
			return pgRefuse(client, fmt.Sprintf("unsupported protocol version %d", code))
		}
		break
	}
	if params == nil {
		return errors.New("postgres startup: no startup message")
	}
	requested := params["database"]
	if requested == params["user"] && t.Selector != "" {
		requested = ""
	}
	database, err := t.database(requested)
	if err != nil {
		return pgRefuse(client, err.Error())
	}
	if database == "" {
		database = params["user"]
	}
	token, err := t.token()
	if err != nil {
		return pgRefuse(client, err.Error())
	}
	up, err := t.pgUpstream(ctx)
	if err != nil {
		return pgRefuse(client, err.Error())
	}
	defer up.Close()
	params["user"], params["database"] = t.loginName(), database
	names := make([]string, 0, len(params))
	for name := range params {
		names = append(names, name)
	}
	sort.Strings(names)
	var body []byte
	for _, name := range names {
		body = append(append(append(append(body, name...), 0), params[name]...), 0)
	}
	if _, err := up.Write(startupMessage(pgProtocol3, append(body, 0))); err != nil {
		return err
	}
	var ask [9]byte
	if _, err := io.ReadFull(up, ask[:]); err != nil {
		return pgRefuse(client, "the connector closed the connection")
	}
	if ask[0] != 'R' || binary.BigEndian.Uint32(ask[5:]) != 3 {
		return pgRefuse(client, "the connector did not ask for the Telara token")
	}
	password := append([]byte(token), 0)
	out := append([]byte{'p'}, binary.BigEndian.AppendUint32(nil, uint32(4+len(password)))...)
	if _, err := up.Write(append(out, password...)); err != nil {
		return err
	}
	_ = client.SetDeadline(time.Time{})
	_ = up.SetDeadline(time.Time{})
	pipe(client, up)
	return nil
}
