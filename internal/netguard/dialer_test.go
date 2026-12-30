package netguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
)

func TestDialer(t *testing.T) {
	var dialled []string
	d := &Dialer{
		Policy: New(nil),
		NAT64:  netip.MustParsePrefix("64:ff9b::/96"),
		Resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
			switch host {
			case "mixed.example.com":
				return []netip.Addr{netip.MustParseAddr("10.0.0.7"), netip.MustParseAddr("8.8.8.8")}, nil
			case "inside.example.com":
				return []netip.Addr{netip.MustParseAddr("192.168.1.1")}, nil
			}
			return nil, errors.New("no such host")
		},
		Connect: func(_ context.Context, addr string) (net.Conn, error) {
			dialled = append(dialled, addr)
			return nil, errors.New("not in a test")
		},
	}
	ctx := context.Background()
	// A name with a private and a public address: only the public one, mapped.
	if _, err := d.DialContext(ctx, "tcp", "mixed.example.com:443"); err == nil || IsRefusal(err) {
		t.Errorf("mixed: %v", err)
	}
	if len(dialled) != 1 || dialled[0] != "[64:ff9b::808:808]:443" {
		t.Errorf("mixed dialled %v", dialled)
	}
	dialled = nil
	for _, hp := range []string{"inside.example.com:443", "127.0.0.1:80", "[::1]:80", "localhost:80", "10.1.2.3:443", "8.8.8.8:0"} {
		if _, err := d.DialContext(ctx, "tcp", hp); !IsRefusal(err) {
			t.Errorf("%s: %v, want a refusal", hp, err)
		}
	}
	if _, err := d.DialContext(ctx, "udp", "8.8.8.8:53"); !IsRefusal(err) {
		t.Errorf("udp: %v", err)
	}
	d.Ports = map[string]bool{"443": true}
	if _, err := d.DialContext(ctx, "tcp", "8.8.8.8:22"); !IsRefusal(err) {
		t.Errorf("port 22: %v", err)
	}
	if len(dialled) != 0 {
		t.Errorf("refused targets dialled: %v", dialled)
	}
}
