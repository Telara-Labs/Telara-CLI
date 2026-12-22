package listeners

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"time"
)

const handshakeTimeout = 30 * time.Second

type Target struct {
	Address    string
	ServerName string
	CAFile     string
	Selector   string
	Account    string
	Token      func() (string, error)
}

func (t Target) loginName() string {
	if t.Account == "" {
		return "telara"
	}
	return "telara@" + t.Account
}

func (t Target) database(requested string) (string, error) {
	switch {
	case t.Selector == "":
		return requested, nil
	case requested == "" || requested == t.Selector:
		return t.Selector, nil
	}
	return "", fmt.Errorf("this listener serves database %q, not %q", t.Selector, requested)
}

func (t Target) tlsConfig() (*tls.Config, error) {
	config := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: t.ServerName}
	if t.CAFile != "" {
		pem, err := os.ReadFile(t.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read the connector CA: %w", err)
		}
		config.RootCAs = x509.NewCertPool()
		if !config.RootCAs.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no certificate", t.CAFile)
		}
	}
	return config, nil
}

func (t Target) dial(ctx context.Context) (net.Conn, error) {
	conn, err := (&net.Dialer{Timeout: handshakeTimeout}).DialContext(ctx, "tcp", t.Address)
	if err != nil {
		return nil, fmt.Errorf("the Telara connector is unavailable, refusing to connect directly: %w", err)
	}
	return conn, nil
}

func (t Target) token() (string, error) {
	token, err := t.Token()
	if err != nil {
		return "", err
	}
	if token == "" {
		return "", errors.New("not signed in; run: telara login")
	}
	return token, nil
}

func Listen(port int) (net.Listener, error) {
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return nil, fmt.Errorf("port %d is not free; choose another with --port: %w", port, err)
	}
	return ln, nil
}

func serveConns(ctx context.Context, ln net.Listener, report func(error), handle func(context.Context, net.Conn) error) error {
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer conn.Close()
			closeOnEnd := context.AfterFunc(ctx, func() { _ = conn.Close() })
			defer closeOnEnd()
			if err := handle(ctx, conn); err != nil && ctx.Err() == nil && !errors.Is(err, io.EOF) && report != nil {
				report(err)
			}
		}()
	}
}

func pipe(client, upstream net.Conn) {
	done := make(chan struct{}, 2)
	move := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		_ = dst.Close()
		done <- struct{}{}
	}
	go move(upstream, client)
	go move(client, upstream)
	<-done
	<-done
}
