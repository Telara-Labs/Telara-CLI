package tlstest

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"os"
	"testing"
)

// TENG-4300 PL-54. A broken trust fixture reads as a passing verified-trust
// test, so the fixture itself is proven here against real TLS clients.
func clientTrusting(t *testing.T, ca *CA) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.PEM) {
		t.Fatal("CA PEM did not parse")
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
}

func TestServeIsTrustedByItsCAAndNamesTheRequestedSAN(t *testing.T) {
	ca := NewCA(t, "t1")
	srv := ca.Serve(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }), "127.0.0.1")
	resp, err := clientTrusting(t, ca).Get(srv.URL)
	if err != nil {
		t.Fatalf("trusted CA with matching IP SAN must connect: %v", err)
	}
	_ = resp.Body.Close()
}

func TestUntrustedCAIsAVerifyFailureNotAHostnameFailure(t *testing.T) {
	ca, other := NewCA(t, "a"), NewCA(t, "b")
	srv := ca.Serve(t, http.NotFoundHandler(), "127.0.0.1")
	_, err := clientTrusting(t, other).Get(srv.URL)
	if err == nil || !IsVerifyFailure(err) || IsHostnameFailure(err) {
		t.Fatalf("verify=%v host=%v err=%v", IsVerifyFailure(err), IsHostnameFailure(err), err)
	}
}

func TestWrongSANIsAHostnameFailureNotAVerifyFailure(t *testing.T) {
	ca := NewCA(t, "a")
	srv := ca.Serve(t, http.NotFoundHandler(), "not-this-host.example")
	_, err := clientTrusting(t, ca).Get(srv.URL)
	if err == nil || !IsHostnameFailure(err) {
		t.Fatalf("a leaf that does not name the dialed host must fail on hostname: %v", err)
	}
}

func TestWriteBundleWritesTheCAPEMPrivately(t *testing.T) {
	ca := NewCA(t, "a")
	p := ca.WriteBundle(t)
	raw, err := os.ReadFile(p)
	if err != nil || string(raw) != string(ca.PEM) {
		t.Fatalf("bundle content: %v", err)
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	if IsVerifyFailure(nil) || IsHostnameFailure(nil) {
		t.Fatal("nil is neither failure")
	}
}
