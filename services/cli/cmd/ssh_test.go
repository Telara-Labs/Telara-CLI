package cmd

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/auth"
	"gitlab.com/telara-labs/telara-cli/services/cli/internal/config"
	"golang.org/x/crypto/ssh"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "ssh" {
		disableBackgroundVersionCheck = true
		rootCmd.SetArgs(os.Args[1:])
		Execute()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func sshSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func fakeConnector(t *testing.T, ca ssh.Signer, host string) (address, caFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "connector"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	caFile = filepath.Join(t.TempDir(), "connector.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	hostKey := sshSigner(t)
	cert := &ssh.Certificate{Key: hostKey.PublicKey(), CertType: ssh.HostCert, ValidPrincipals: []string{host}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	certified, err := ssh.NewCertSigner(cert, hostKey)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	server := &ssh.ServerConfig{NoClientAuth: true}
	server.AddHostKey(certified)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				reader := bufio.NewReader(c)
				line, err := reader.ReadString('\n')
				if err != nil {
					return
				}
				if fields := strings.Fields(line); len(fields) != 3 || fields[1] != "test-key" || fields[2] != host+":22" {
					_, _ = io.WriteString(c, "ERR unexpected preamble\n")
					return
				}
				_, _ = io.WriteString(c, "OK\n")
				conn, channels, requests, err := ssh.NewServerConn(&bufferedConn{Conn: c, r: reader}, server)
				if err != nil {
					return
				}
				defer conn.Close()
				go ssh.DiscardRequests(requests)
				for next := range channels {
					channel, in, err := next.Accept()
					if err != nil {
						return
					}
					go func() {
						for r := range in {
							if r.Type != "exec" {
								_ = r.Reply(false, nil)
								continue
							}
							var p struct{ Command string }
							_ = ssh.Unmarshal(r.Payload, &p)
							_ = r.Reply(true, nil)
							_, _ = io.WriteString(channel, "ran "+p.Command)
							_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
							_ = channel.Close()
						}
					}()
				}
			}()
		}
	}()
	return ln.Addr().String(), caFile
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

func signedIn(t *testing.T) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	cfg, err := config.Load()
	if err != nil {
		cfg = config.DefaultPrefs()
	}
	if err := auth.SaveMCPKey(config.NormalizeAPIBaseURL(cfg.APIURL), "test-key"); err != nil {
		t.Fatal(err)
	}
}

func openSSH(t *testing.T, connector, caFile string, ca ssh.Signer, host, command string) (string, error) {
	t.Helper()
	binary, err := exec.LookPath("ssh")
	if err != nil {
		t.Fatal("OpenSSH is required")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cfg, known, err := managedSSHFiles(self, connector, caFile, dir, []string{host}, 22, ssh.MarshalAuthorizedKey(ca.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"ssh_config": cfg, "known_hosts": known} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.Command(binary, "-F", filepath.Join(dir, "ssh_config"), "-o", "BatchMode=yes", "deploy@"+host, command).CombinedOutput()
	return string(out), err
}

func TestSSHProxy_ManagedConfig(t *testing.T) {
	signedIn(t)
	ca := sshSigner(t)
	connector, caFile := fakeConnector(t, ca, "db.corp.test")
	out, err := openSSH(t, connector, caFile, ca, "db.corp.test", "uptime")
	if err != nil || !strings.Contains(out, "ran uptime") {
		t.Fatal(out, err)
	}
	for _, bad := range []string{"a b", "x\nProxyCommand evil", "!all"} {
		if _, _, err := managedSSHFiles("/bin/telara", "c:22", "", "/etc/t", []string{bad}, 22, ssh.MarshalAuthorizedKey(ca.PublicKey())); err == nil {
			t.Errorf("host pattern %q was accepted", bad)
		}
	}
	_, known, err := managedSSHFiles("/bin/telara", "c:22", "", "/etc/t", []string{"*.corp.test"}, 2222, ssh.MarshalAuthorizedKey(ca.PublicKey()))
	if err != nil || !strings.HasPrefix(known, "@cert-authority [*.corp.test]:2222 ssh-ed25519 ") {
		t.Fatal(known, err)
	}
}

func TestSSHProxy_UntrustedHostRefused(t *testing.T) {
	signedIn(t)
	connector, caFile := fakeConnector(t, sshSigner(t), "db.corp.test")
	out, err := openSSH(t, connector, caFile, sshSigner(t), "db.corp.test", "uptime")
	if err == nil || strings.Contains(out, "ran uptime") || !strings.Contains(out, "Host key verification failed") {
		t.Fatal(out, err)
	}
}

func TestSSHProxy_ProxyDownRefuses(t *testing.T) {
	signedIn(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	down := ln.Addr().String()
	_ = ln.Close()
	out, err := openSSH(t, down, "", sshSigner(t), "localhost", "uptime")
	if err == nil || !strings.Contains(out, "refusing to connect directly") {
		t.Fatal(out, err)
	}
}
