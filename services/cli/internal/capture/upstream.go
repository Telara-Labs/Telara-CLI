package capture

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

const (
	maxDetectHosts = 64
	detectTimeout  = 5 * time.Second
)

const upstreamUntrustedBody = `{"error":{"code":"telara_upstream_untrusted","message":"the upstream path presents a certificate this device does not trust"}}`

// UpstreamUntrusted is the refusal when our own TLS client does not trust the
// upstream certificate. The proxy does not retry with verification disabled.
type UpstreamUntrusted struct {
	Host string
}

func (e *UpstreamUntrusted) Error() string {
	return "the upstream path presents a certificate this device does not trust"
}

// PublicIssuer reports whether the leaf issuer is one this release treats as
// the provider's own certificate. An issuer outside this set is recorded as
// upstream_inspected_by and holds interception until an administrator chooses
// chain or bypass_only.
func PublicIssuer(commonName string) bool {
	switch commonName {
	case "Amazon RSA 2048 M01",
		"Amazon RSA 2048 M02",
		"Amazon RSA 2048 M03",
		"DigiCert Global G2 TLS RSA SHA256 2020 CA1",
		"DigiCert TLS RSA SHA256 2020 CA1",
		"Google Trust Services WE1",
		"WR2":
		return true
	default:
		return false
	}
}

// DialExplicit opens a TCP connection to an explicit HTTP proxy and sends
// CONNECT for target. A non-200 answer is returned and the target is not
// dialed by this function. There is no direct-dial fallback.
func DialExplicit(ctx context.Context, proxyAddr, target string, dial func(context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
	if proxyAddr == "" {
		return nil, fmt.Errorf("capture_profile swg chain needs upstream_proxy host:port")
	}
	if dial == nil {
		dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}
	}
	conn, err := dial(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	if _, err := io.WriteString(conn, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n"); err != nil {
		conn.Close()
		return nil, err
	}
	reader := bufio.NewReader(conn)
	status, err := readConnectStatus(reader)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if status != 200 {
		conn.Close()
		return nil, fmt.Errorf("capture upstream proxy refused CONNECT: %d", status)
	}
	return &bufferedConn{Conn: conn, reader: reader}, nil
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func readConnectStatus(reader *bufio.Reader) (int, error) {
	line, err := reader.ReadString('\n')
	if err != nil {
		return 0, err
	}
	var status int
	if _, err := fmt.Sscanf(line, "HTTP/1.%d %d", new(int), &status); err != nil {
		return 0, fmt.Errorf("capture upstream proxy answer is not HTTP: %s", strings.TrimSpace(line))
	}
	for {
		extra, err := reader.ReadString('\n')
		if err != nil {
			return 0, err
		}
		if extra == "\r\n" || extra == "\n" {
			return status, nil
		}
	}
}

// IssuerName completes a TLS handshake on conn as the client. Verification
// uses the default roots. An untrusted chain is *UpstreamUntrusted.
func IssuerName(ctx context.Context, conn net.Conn, host string) (string, error) {
	tlsConn := tls.Client(conn, &tls.Config{ServerName: host})
	handshakeCtx, cancel := context.WithTimeout(ctx, detectTimeout)
	defer cancel()
	if err := tlsConn.HandshakeContext(handshakeCtx); err != nil {
		if cn := issuerFrom(err); cn != "" && untrusted(err) {
			return cn, &UpstreamUntrusted{Host: host}
		}
		if untrusted(err) {
			return "", &UpstreamUntrusted{Host: host}
		}
		return "", err
	}
	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return "", fmt.Errorf("capture upstream presented no certificate")
	}
	return state.PeerCertificates[0].Issuer.CommonName, nil
}

func untrusted(err error) bool {
	var refused *UpstreamUntrusted
	if errors.As(err, &refused) {
		return true
	}
	var unknown x509.UnknownAuthorityError
	if errors.As(err, &unknown) {
		return true
	}
	var verify *tls.CertificateVerificationError
	return errors.As(err, &verify)
}

func issuerFrom(err error) string {
	var verify *tls.CertificateVerificationError
	if errors.As(err, &verify) && len(verify.UnverifiedCertificates) > 0 {
		return certificateIssuer(verify.UnverifiedCertificates[0])
	}
	var unknown x509.UnknownAuthorityError
	if errors.As(err, &unknown) {
		return certificateIssuer(unknown.Cert)
	}
	return ""
}

func certificateIssuer(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	if cert.Issuer.CommonName != "" {
		return cert.Issuer.CommonName
	}
	if len(cert.Issuer.Organization) > 0 {
		return cert.Issuer.Organization[0]
	}
	if name := cert.Issuer.String(); name != "" {
		return name
	}
	return "untrusted upstream"
}

// Inspection is one host's upstream issuer. Known is false when the issuer is
// outside the public set. Err is set when that host could not be read.
type Inspection struct {
	Host   string
	Issuer string
	Known  bool
	Err    error
}

// Detect reads the leaf issuer of each host through dial. More than 64 hosts
// is refused before any dial. Each dial's context ends after 5 seconds.
// poll-exception: (a) the web gateway has no push. The caller runs this once
// when the profile is applied. There is no ticker.
func Detect(ctx context.Context, hosts []string, dial func(context.Context, string, string) (net.Conn, error), known func(string) bool) ([]Inspection, error) {
	if len(hosts) > maxDetectHosts {
		return nil, fmt.Errorf("capture upstream detection has more than 64 hosts")
	}
	if len(hosts) == 0 {
		return nil, nil
	}
	if dial == nil {
		return nil, fmt.Errorf("capture upstream detection is not configured")
	}
	if known == nil {
		known = PublicIssuer
	}
	rows := make([]Inspection, 0, len(hosts))
	var first error
	for _, host := range hosts {
		hostCtx, cancel := context.WithTimeout(ctx, detectTimeout)
		conn, err := dial(hostCtx, "tcp", net.JoinHostPort(host, "443"))
		if err != nil {
			cancel()
			rows = append(rows, Inspection{Host: host, Err: err})
			if first == nil {
				first = err
			}
			continue
		}
		issuer, err := IssuerName(hostCtx, conn, host)
		conn.Close()
		cancel()
		row := Inspection{Host: host, Issuer: issuer, Known: issuer != "" && known(issuer), Err: err}
		rows = append(rows, row)
		if err != nil && first == nil {
			first = err
		}
	}
	return rows, first
}
