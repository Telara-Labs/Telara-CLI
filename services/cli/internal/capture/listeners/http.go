package listeners

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"
)

const (
	HTTPPort      = 8480
	SnowflakePort = 8481
	KubePort      = 16443
)

const tokenHeader = "X-Telara-Token"

func ServeHTTP(ctx context.Context, ln net.Listener, target Target, report func(error)) error {
	return serveHTTP(ctx, ln, target, report, func(out *http.Request, token string) {
		out.Header.Set(tokenHeader, token)
	})
}

func loopbackOnly(r *http.Request) bool {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	ip := net.ParseIP(host)
	return r.Header.Get("Origin") == "" && (strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback())
}

func serveHTTP(ctx context.Context, ln net.Listener, target Target, report func(error), identify func(*http.Request, string)) error {
	config, err := target.tlsConfig()
	if err != nil {
		_ = ln.Close()
		return err
	}
	upstream := &url.URL{Scheme: "https", Host: net.JoinHostPort(target.ServerName, portOf(target.Address))}
	transport := &http.Transport{
		TLSClientConfig:     config,
		TLSHandshakeTimeout: handshakeTimeout,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return target.dial(ctx)
		},
	}
	defer transport.CloseIdleConnections()
	proxy := &httputil.ReverseProxy{
		Transport:     transport,
		FlushInterval: -1,
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(upstream)
			token, _ := r.In.Context().Value(tokenKey{}).(string)
			identify(r.Out, token)
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			if report != nil {
				report(err)
			}
			http.Error(w, "the Telara connector is unavailable", http.StatusBadGateway)
		},
	}
	server := &http.Server{
		ReadHeaderTimeout: handshakeTimeout,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !loopbackOnly(r) {
				http.Error(w, "this listener serves programs on this computer only", http.StatusForbidden)
				return
			}
			token, err := target.token()
			if err != nil {
				http.Error(w, err.Error(), http.StatusUnauthorized)
				return
			}
			proxy.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), tokenKey{}, token)))
		}),
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	stop := context.AfterFunc(ctx, func() {
		shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if server.Shutdown(shutdown) != nil {
			_ = server.Close()
		}
	})
	defer stop()
	if err := server.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("local listener: %w", err)
	}
	return nil
}

type tokenKey struct{}

func portOf(address string) string {
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return "443"
	}
	return port
}
