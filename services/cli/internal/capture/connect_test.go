package capture

import (
	"net"
	"testing"
)

func TestConnect_RefusesPrivateAndOddPorts(t *testing.T) {
	resolve := func(string) ([]net.IP, error) {
		t.Fatal("a literal address must not be resolved")
		return nil, nil
	}
	for _, tc := range []struct {
		host string
		port int
	}{
		{"169.254.169.254", 80},
		{"localhost", 22},
		{"10.1.2.3", 443},
		{"127.0.0.1", 443},
		{"192.168.1.1", 443},
		{"example.com", 25},
	} {
		if tc.host == "localhost" {
			resolve = func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("127.0.0.1")}, nil }
		}
		if _, err := DialTarget(tc.host, tc.port, nil, resolve); err == nil {
			t.Fatalf("accepted %s:%d", tc.host, tc.port)
		}
	}
	if _, err := DialTarget("example.com", 443, nil, func(string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	}); err == nil {
		t.Fatal("a name that resolves to loopback was accepted")
	}
	if _, err := DialTarget("api.moonshot.cn", 443, []string{"api.moonshot.cn"}, func(string) ([]net.IP, error) {
		t.Fatal("a blocked host must not be resolved")
		return nil, nil
	}); err == nil {
		t.Fatal("accepted a blocked host")
	}
}

func TestConnect_DialsResolvedAddressOnly(t *testing.T) {
	calls := 0
	addr, err := DialTarget("example.com", 443, nil, func(host string) ([]net.IP, error) {
		calls++
		if host != "example.com" {
			t.Fatalf("resolved %s", host)
		}
		return []net.IP{net.ParseIP("1.1.1.1"), net.ParseIP("1.0.0.1")}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("resolver calls = %d, want 1", calls)
	}
	if addr != "1.1.1.1:443" {
		t.Fatalf("dial address %s", addr)
	}
	if _, err := DialTarget("example.com", 443, nil, func(string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("1.1.1.1"), net.ParseIP("10.0.0.1")}, nil
	}); err == nil {
		t.Fatal("a name that also resolves privately was accepted")
	}
}
