package netguard

import (
	"net/netip"
	"testing"
)

func TestPublic(t *testing.T) {
	p := New(nil)
	cases := []struct {
		addr string
		want bool
		why  string
	}{
		{"8.8.8.8", true, "an ordinary public address"},
		{"1.1.1.1", true, "an ordinary public address"},
		{"172.15.255.255", true, "just below the private 172.16/12"},
		{"172.32.0.1", true, "just above the private 172.16/12"},
		{"100.63.255.255", true, "just below carrier-grade NAT"},
		{"100.128.0.1", true, "just above carrier-grade NAT"},
		{"223.255.255.255", true, "the last unicast address"},
		{"198.17.255.255", true, "just below the benchmarking range"},
		{"198.20.0.1", true, "just above the benchmarking range"},

		{"0.0.0.0", false, "unspecified"},
		{"0.1.2.3", false, "this network"},
		{"10.0.0.1", false, "private"},
		{"10.1.30.40", false, "private"},
		{"100.64.0.1", false, "carrier-grade NAT"},
		{"100.127.255.255", false, "carrier-grade NAT"},
		{"127.0.0.1", false, "loopback"},
		{"127.255.255.254", false, "loopback"},
		{"169.254.169.254", false, "link-local, the metadata address of clouds"},
		{"172.16.0.1", false, "private"},
		{"172.31.255.255", false, "private"},
		{"192.0.0.8", false, "IETF protocol assignments"},
		{"192.0.2.1", false, "documentation"},
		{"192.88.99.1", false, "6to4 relay anycast"},
		{"192.168.1.1", false, "private"},
		{"198.18.0.1", false, "benchmarking"},
		{"198.19.255.255", false, "benchmarking"},
		{"198.51.100.7", false, "documentation"},
		{"203.0.113.7", false, "documentation"},
		{"224.0.0.1", false, "multicast"},
		{"239.255.255.250", false, "multicast"},
		{"240.0.0.1", false, "reserved"},
		{"255.255.255.255", false, "broadcast"},

		{"::1", false, "IPv6 loopback"},
		{"2001:4860:4860::8888", false, "IPv6 is never a candidate"},
		{"fd00::1", false, "IPv6 unique local"},
		{"64:ff9b::808:808", false, "a NAT64 address is IPv6"},
		{"::ffff:8.8.8.8", true, "IPv4-mapped form of a public address"},
		{"::ffff:10.0.0.1", false, "IPv4-mapped form of a private address"},
	}
	for _, c := range cases {
		a := netip.MustParseAddr(c.addr)
		if got := p.Public(a); got != c.want {
			t.Errorf("Public(%s) = %v, want %v (%s)", c.addr, got, c.want, c.why)
		}
	}
	if p.Public(netip.Addr{}) {
		t.Error("the zero address must not be public")
	}
	var nilPolicy *Policy
	if !nilPolicy.Public(netip.MustParseAddr("8.8.8.8")) || nilPolicy.Public(netip.MustParseAddr("10.0.0.1")) {
		t.Error("a nil policy must apply the built-in rule")
	}
}

func TestPublicAddrPort(t *testing.T) {
	p := New(nil)
	if !p.PublicAddrPort(netip.MustParseAddrPort("8.8.8.8:3128")) {
		t.Error("a public address with a port must pass")
	}
	if p.PublicAddrPort(netip.MustParseAddrPort("8.8.8.8:0")) {
		t.Error("port 0 must not pass")
	}
	if p.PublicAddrPort(netip.MustParseAddrPort("192.168.0.40:3128")) {
		t.Error("a private address must not pass")
	}
}

func TestDeny(t *testing.T) {
	deny, err := ParsePrefixes(" 25.10.0.0/16, 93.184.216.34 ,")
	if err != nil {
		t.Fatal(err)
	}
	if len(deny) != 2 || deny[0].String() != "25.10.0.0/16" || deny[1].String() != "93.184.216.34/32" {
		t.Fatalf("parsed %v", deny)
	}
	p := New(deny)
	for addr, want := range map[string]bool{
		"25.10.10.100":  false, // a public-looking range used inside a network
		"25.10.255.255": false,
		"25.11.0.1":     true,
		"93.184.216.34": false,
		"93.184.216.35": true,
		"10.0.0.1":      false, // the built-in rule still holds
	} {
		if got := p.Public(netip.MustParseAddr(addr)); got != want {
			t.Errorf("Public(%s) with deny list = %v, want %v", addr, got, want)
		}
	}
	if got := p.Deny(); len(got) != 2 {
		t.Errorf("Deny() = %v", got)
	}

	for _, bad := range []string{"nonsense", "10.0.0.0/33", "fd00::/8", "2001:db8::1", "1.2.3.4/x"} {
		if _, err := ParsePrefixes(bad); err == nil {
			t.Errorf("ParsePrefixes(%q) must fail", bad)
		}
	}
	if got, err := ParsePrefixes(""); err != nil || len(got) != 0 {
		t.Errorf("ParsePrefixes(\"\") = %v, %v", got, err)
	}
}

func TestNAT64(t *testing.T) {
	wk := netip.MustParsePrefix("64:ff9b::/96")
	if got := MapNAT64(wk, netip.MustParseAddr("192.0.2.33")).String(); got != "64:ff9b::c000:221" {
		t.Errorf("mapped to %s", got)
	}
	// A prefix with host bits set is masked first.
	own := netip.MustParsePrefix("2001:db8:1:2:0:64:ffff:ffff/96")
	if got := MapNAT64(own, netip.MustParseAddr("198.51.100.7")).String(); got != "2001:db8:1:2:0:64:c633:6407" {
		t.Errorf("mapped to %s", got)
	}
	// IPv4-mapped input is the same address.
	if got := MapNAT64(wk, netip.MustParseAddr("::ffff:8.8.4.4")).String(); got != "64:ff9b::808:404" {
		t.Errorf("mapped to %s", got)
	}
	// Nothing to do: no prefix, or not IPv4.
	if got := MapNAT64(netip.Prefix{}, netip.MustParseAddr("8.8.8.8")).String(); got != "8.8.8.8" {
		t.Errorf("without a prefix: %s", got)
	}
	if got := MapNAT64(wk, netip.MustParseAddr("2001:db8::1")).String(); got != "2001:db8::1" {
		t.Errorf("an IPv6 address must stay: %s", got)
	}

	ap := netip.MustParseAddrPort("8.8.8.8:3128")
	if got := DialAddr(netip.Prefix{}, ap); got != "8.8.8.8:3128" {
		t.Errorf("DialAddr without a prefix = %s", got)
	}
	if got := DialAddr(wk, ap); got != "[64:ff9b::808:808]:3128" {
		t.Errorf("DialAddr with a prefix = %s", got)
	}

	for _, bad := range []string{"64:ff9b::/64", "64:ff9b::/128", "10.0.0.0/8", "::ffff:0:0/96", "nonsense", "64:ff9b::"} {
		if _, err := ParseNAT64(bad); err == nil {
			t.Errorf("ParseNAT64(%q) must fail", bad)
		}
	}
	if p, err := ParseNAT64(""); err != nil || p != (netip.Prefix{}) {
		t.Errorf("ParseNAT64(\"\") = %v, %v", p, err)
	}
	if p, err := ParseNAT64(" 64:ff9b::/96 "); err != nil || p != wk {
		t.Errorf("ParseNAT64 = %v, %v", p, err)
	}
	if CheckNAT64(netip.MustParsePrefix("64:ff9b::/48")) == nil {
		t.Error("a /48 must be refused: the IPv4 bits would land elsewhere")
	}
}

func TestTargetAllowed(t *testing.T) {
	p := New(mustPrefixes("25.10.0.0/16"))
	allowed := []string{
		"be.wizzair.com", "www.ryanair.com", "example.com.", "EXAMPLE.org",
		"cafe.de", "bad.be", "face.ee", // labels that are also hexadecimal words
		"8.8.8.8", "93.184.216.34",
		"xn--80ak6aa92e.com", "a-b.co.uk",
	}
	for _, h := range allowed {
		if err := p.TargetAllowed(h); err != nil {
			t.Errorf("TargetAllowed(%q) = %v, want allowed", h, err)
		}
	}
	refused := []string{
		"", " ", "localhost", "postgres", "kubernetes.default.svc", "db.namespace.svc.cluster.local",
		"printer.local", "router.lan", "nas.home.arpa", "x.internal", "y.localhost", "local", "z.test",
		"10.0.0.1", "127.0.0.1", "192.168.1.1", "169.254.169.254", "25.10.10.100", "0.0.0.0",
		"[::1]", "::1", "2001:db8::1", "[2001:4860:4860::8888]", "::ffff:8.8.8.8",
		"10.1", "0x7f.1", "0x7f000001", "2130706433", "017700000001", "1.2.3", "0X7F.0.0.1",
	}
	for _, h := range refused {
		if err := p.TargetAllowed(h); err == nil {
			t.Errorf("TargetAllowed(%q) must be refused", h)
		}
	}
}
