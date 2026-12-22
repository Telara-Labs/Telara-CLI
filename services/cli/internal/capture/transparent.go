package capture

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const helloWait = 3 * time.Second

type redirectKey struct{}

type OriginalDestination func(net.Conn) (ip net.IP, port int, err error)

func (p *Proxy) ServeTransparent(ctx context.Context, ln net.Listener, original OriginalDestination) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go p.serveRedirected(ctx, conn, original)
	}
}

func (p *Proxy) serveRedirected(ctx context.Context, conn net.Conn, original OriginalDestination) {
	defer conn.Close()
	ip, port, err := original(conn)
	if err != nil {
		p.addClassifyError("transparent capture: " + err.Error())
		return
	}
	destination := net.JoinHostPort(ip.String(), strconv.Itoa(port))
	if local, ok := conn.LocalAddr().(*net.TCPAddr); ok && local.Port == port && local.IP.Equal(ip) {
		p.addClassifyError("transparent capture: a connection made straight to the redirect listener was closed")
		return
	}
	var uid int
	var caller recordedCaller
	var lookupErr error
	switch {
	case p.Identify != nil:
		uid, caller, lookupErr = p.Identify(conn)
	case p.Peer != nil:
		uid, lookupErr = p.Peer(conn)
	default:
		lookupErr = errors.New("peer lookup is not set")
	}
	ctx = context.WithValue(ctx, uidKey{}, uid)
	ctx = context.WithValue(ctx, redirectKey{}, destination)
	if lookupErr != nil {
		ctx = context.WithValue(ctx, attrErrKey{}, lookupErr)
	} else if p.Identify != nil {
		ctx = context.WithValue(ctx, attrKey{}, caller)
	}
	_ = conn.SetReadDeadline(time.Now().Add(helloWait))
	name, prefix := peekServerName(conn)
	_ = conn.SetReadDeadline(time.Time{})
	host := name
	if host == "" {
		host = ip.String()
		if len(prefix) > 0 && prefix[0] == 0x16 {
			p.noteUncovered(CaseNoSNI)
		}
	}
	request := (&http.Request{Method: http.MethodConnect, Host: net.JoinHostPort(host, strconv.Itoa(port)), Header: http.Header{}}).WithContext(ctx)
	p.serveConnect(&redirected{conn: &replayConn{Conn: conn, reader: io.MultiReader(bytes.NewReader(prefix), conn)}}, request)
}

func peekServerName(conn net.Conn) (string, []byte) {
	var consumed bytes.Buffer
	first := make([]byte, 1)
	if _, err := io.ReadFull(io.TeeReader(conn, &consumed), first); err != nil || first[0] != 0x16 {
		return "", consumed.Bytes()
	}
	var name string
	reader := io.MultiReader(bytes.NewReader(first), io.TeeReader(conn, &consumed))
	_ = tls.Server(&replayConn{Conn: conn, reader: reader, mute: true}, &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			name = strings.ToLower(hello.ServerName)
			return nil, errors.New("server name read")
		},
	}).Handshake()
	return name, consumed.Bytes()
}

type replayConn struct {
	net.Conn
	reader io.Reader
	mute   bool
}

func (c *replayConn) Read(b []byte) (int, error) { return c.reader.Read(b) }

func (c *replayConn) Write(b []byte) (int, error) {
	if c.mute {
		return len(b), nil
	}
	return c.Conn.Write(b)
}

type redirected struct {
	conn   net.Conn
	header http.Header
}

func (r *redirected) Header() http.Header {
	if r.header == nil {
		r.header = http.Header{}
	}
	return r.header
}

func (r *redirected) WriteHeader(int) {}

func (r *redirected) Write(b []byte) (int, error) { return len(b), nil }

func (r *redirected) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return &swallowEstablished{Conn: r.conn}, nil, nil
}

type swallowEstablished struct {
	net.Conn
	done bool
}

func (c *swallowEstablished) Write(b []byte) (int, error) {
	if !c.done {
		c.done = true
		if bytes.HasPrefix(b, []byte("HTTP/1.1 200 Connection Established")) {
			return len(b), nil
		}
	}
	return c.Conn.Write(b)
}
