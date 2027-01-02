package capture

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

func TestDialExplicit_RefusesAFailedConnectAndDoesNotDialTheTarget(t *testing.T) {
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	go func() {
		conn, err := proxyLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
			t.Errorf("the proxy received no CONNECT request: %v", err)
			return
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
	}()
	var dialed []string
	_, err = DialExplicit(context.Background(), proxyLn.Addr().String(), "api.openai.com:443", func(_ context.Context, _, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		if addr != proxyLn.Addr().String() {
			return nil, fmt.Errorf("dialed the target %s", addr)
		}
		return net.Dial("tcp", addr)
	})
	if err == nil || err.Error() != "capture upstream proxy refused CONNECT: 403" {
		t.Fatal(err)
	}
	if len(dialed) != 1 || dialed[0] != proxyLn.Addr().String() {
		t.Fatalf("%v", dialed)
	}
	if _, err := DialExplicit(context.Background(), "", "api.openai.com:443", func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("an empty proxy was dialed")
		return nil, nil
	}); err == nil || err.Error() != "capture_profile swg chain needs upstream_proxy host:port" {
		t.Fatal(err)
	}
}

func TestDetect_StopsAt64AndBoundsEachDial(t *testing.T) {
	hosts := make([]string, 65)
	for i := range hosts {
		hosts[i] = fmt.Sprintf("h%d.example.com", i)
	}
	var dials atomic.Int32
	_, err := Detect(context.Background(), hosts, func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, io.EOF
	}, nil)
	if err == nil || err.Error() != "capture upstream detection has more than 64 hosts" || dials.Load() != 0 {
		t.Fatalf("%v dials %d", err, dials.Load())
	}
	if _, err := Detect(context.Background(), []string{"api.openai.com"}, nil, nil); err == nil || err.Error() != "capture upstream detection is not configured" {
		t.Fatal(err)
	}
	var saw time.Duration
	_, err = Detect(context.Background(), []string{"api.openai.com"}, func(ctx context.Context, _, _ string) (net.Conn, error) {
		deadline, ok := ctx.Deadline()
		if !ok {
			t.Fatal("no deadline")
		}
		saw = time.Until(deadline)
		return nil, errors.New("deadline observed")
	}, nil)
	if err == nil || saw > detectTimeout || saw < 4*time.Second {
		t.Fatalf("%v %s", err, saw)
	}
}

func TestIssuerName_UntrustedChainReturnsTheIssuerAndDoesNotSkipVerify(t *testing.T) {
	cert := selfSigned(t, "Company Gateway")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.(*tls.Conn).Handshake()
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := IssuerName(context.Background(), raw, "api.openai.com")
	var refused *UpstreamUntrusted
	if issuer != "Company Gateway" || !errors.As(err, &refused) {
		t.Fatalf("%q %v", issuer, err)
	}
	if PublicIssuer("Company Gateway") || !PublicIssuer("Amazon RSA 2048 M01") {
		t.Fatal("public issuer set")
	}
}

func selfSigned(t *testing.T, cn string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"api.openai.com"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
