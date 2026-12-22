package listeners

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func certificate(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "connector"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, path
}

func connector(t *testing.T, serve func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		serve(conn)
	}()
	return ln.Addr().String()
}

func TestPostgresListenerSignsInWithToken(t *testing.T) {
	cert, ca := certificate(t)
	type seen struct {
		params   map[string]string
		password string
	}
	got := make(chan seen, 1)
	address := connector(t, func(raw net.Conn) {
		if _, _, err := readStartup(raw); err != nil {
			return
		}
		_, _ = raw.Write([]byte{'S'})
		conn := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{cert}})
		_, body, err := readStartup(conn)
		if err != nil {
			return
		}
		params, _ := startupParameters(body)
		_, _ = conn.Write([]byte{'R', 0, 0, 0, 8, 0, 0, 0, 3})
		var head [5]byte
		if _, err := io.ReadFull(conn, head[:]); err != nil {
			return
		}
		password := make([]byte, binary.BigEndian.Uint32(head[1:])-4)
		_, _ = io.ReadFull(conn, password)
		got <- seen{params, strings.TrimRight(string(password), "\x00")}
		_, _ = conn.Write([]byte{'R', 0, 0, 0, 8, 0, 0, 0, 0})
	})

	ln, err := Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	target := Target{Address: address, ServerName: "127.0.0.1", CAFile: ca, Selector: "orders", Account: "readonly",
		Token: func() (string, error) { return "tok", nil }}
	go func() { _ = ServeDatabase(ctx, ln, "postgres", target, func(err error) { t.Log(err) }) }()

	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = client.Write(startupMessage(pgProtocol3, []byte("user\x00me\x00database\x00me\x00\x00")))
	var answer [9]byte
	if _, err := io.ReadFull(client, answer[:]); err != nil {
		t.Fatal(err)
	}
	if answer[0] != 'R' || answer[8] != 0 {
		t.Fatalf("answer %v", answer)
	}
	s := <-got
	if s.password != "tok" || s.params["user"] != "telara@readonly" || s.params["database"] != "orders" {
		t.Fatalf("connector saw %+v", s)
	}
}

func TestMongoSignInIsRefusedWithReason(t *testing.T) {
	ok, message, err := replyOutcome(func() []byte {
		var elements []byte
		elements = bsonAppend(elements, "ok", int32(0))
		elements = bsonAppend(elements, "errmsg", "no single account \"x\"")
		doc := binary.LittleEndian.AppendUint32(nil, uint32(len(elements)+5))
		return append(append(doc, elements...), 0)
	}())
	if err != nil || ok || !strings.Contains(message, "no single account") {
		t.Fatalf("ok=%v message=%q err=%v", ok, message, err)
	}
}

func TestHTTPListenerAddsIdentityAndRefusesBrowsers(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Header.Get(tokenHeader))
	}))
	defer upstream.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstream.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	target := Target{Address: upstream.Listener.Addr().String(), ServerName: "127.0.0.1", CAFile: ca,
		Token: func() (string, error) { return "tok", nil }}
	go func() { _ = ServeHTTP(ctx, ln, target, func(err error) { t.Log(err) }) }()

	res, err := http.Get("http://" + ln.Addr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if string(body) != "tok" {
		t.Fatalf("status %d body %q", res.StatusCode, body)
	}
	req, _ := http.NewRequest(http.MethodGet, "http://"+ln.Addr().String()+"/", nil)
	req.Header.Set("Origin", "https://example.test")
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("a browser request got %d", res.StatusCode)
	}
}

func TestUnsupportedEngineIsRefusedByName(t *testing.T) {
	ln, err := Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	err = ServeDatabase(context.Background(), ln, "redis", Target{}, nil)
	if err == nil || !strings.Contains(err.Error(), `"redis"`) {
		t.Fatalf("err=%v", err)
	}
}
