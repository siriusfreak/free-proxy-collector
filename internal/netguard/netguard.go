// Package netguard says which addresses the service may connect to, and maps
// them for an IPv6-only network.
//
// The proxy lists are written by strangers. Inside a cluster or a LAN a private
// address is not "some dead proxy": it is a host of the operator's own network,
// and a list that names one would make the service knock on it. So an address is a
// candidate only when it is a public unicast IPv4 address, and the same rule
// is checked again right before every connection.
package netguard

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// special are the IPv4 ranges that are never a public host (RFC 6890 and the
// IANA special-purpose registry).
var special = mustPrefixes(
	"0.0.0.0/8",       // "this network"
	"10.0.0.0/8",      // private
	"100.64.0.0/10",   // carrier-grade NAT
	"127.0.0.0/8",     // loopback
	"169.254.0.0/16",  // link-local
	"172.16.0.0/12",   // private
	"192.0.0.0/24",    // IETF protocol assignments
	"192.0.2.0/24",    // documentation (TEST-NET-1)
	"192.88.99.0/24",  // 6to4 relay anycast, deprecated
	"192.168.0.0/16",  // private
	"198.18.0.0/15",   // benchmarking
	"198.51.100.0/24", // documentation (TEST-NET-2)
	"203.0.113.0/24",  // documentation (TEST-NET-3)
	"224.0.0.0/4",     // multicast
	"240.0.0.0/4",     // reserved, and the limited broadcast address
)

func mustPrefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// Policy is the rule for addresses. The zero value and nil both mean "public
// unicast IPv4 only"; Deny adds ranges of the operator's own, for a network
// that uses public-looking addresses inside or that must never be reached
// through its own public address.
type Policy struct {
	deny []netip.Prefix
}

// New returns the policy with extra ranges that are never connected to.
func New(deny []netip.Prefix) *Policy {
	p := &Policy{}
	for _, d := range deny {
		p.deny = append(p.deny, d.Masked())
	}
	return p
}

// Deny lists the operator's extra ranges.
func (p *Policy) Deny() []netip.Prefix {
	if p == nil {
		return nil
	}
	return append([]netip.Prefix(nil), p.deny...)
}

// Public reports whether a is a public unicast IPv4 address the service may
// connect to. IPv6 is never accepted: the lists hold IPv4 proxies only, and an
// IPv6 literal could name anything in the cluster.
func (p *Policy) Public(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || !a.Is4() {
		return false
	}
	for _, s := range special {
		if s.Contains(a) {
			return false
		}
	}
	if p != nil {
		for _, d := range p.deny {
			if d.Contains(a) {
				return false
			}
		}
	}
	return true
}

// PublicAddrPort is Public for an address with a port, which must not be 0.
func (p *Policy) PublicAddrPort(ap netip.AddrPort) bool {
	return ap.Port() != 0 && p.Public(ap.Addr())
}

// ParsePrefixes reads a comma-separated list of IPv4 ranges ("203.0.113.0/24")
// or single addresses. Empty input is an empty list.
func ParsePrefixes(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		var pfx netip.Prefix
		if strings.Contains(part, "/") {
			p, err := netip.ParsePrefix(part)
			if err != nil {
				return nil, fmt.Errorf("%q is not an address range", part)
			}
			pfx = p
		} else {
			a, err := netip.ParseAddr(part)
			if err != nil {
				return nil, fmt.Errorf("%q is not an address or a range", part)
			}
			pfx = netip.PrefixFrom(a, a.BitLen())
		}
		if !pfx.Addr().Is4() {
			return nil, fmt.Errorf("%q: only IPv4 ranges are meaningful here, the service connects to IPv4 proxies only", part)
		}
		out = append(out, pfx.Masked())
	}
	return out, nil
}

// errNAT64 is the complaint about a prefix that cannot carry an IPv4 address.
var errNAT64 = errors.New("want an IPv6 /96, for example 64:ff9b::/96")

// CheckNAT64 says whether prefix can be mapped into: the zero prefix (no
// mapping) or an IPv6 /96 (RFC 6052). A prefix of another length would put the
// IPv4 bits in the wrong place and leave every proxy unreachable without a
// word, so it is an error at start and not a fallback.
func CheckNAT64(prefix netip.Prefix) error {
	if prefix == (netip.Prefix{}) {
		return nil
	}
	if !prefix.IsValid() || !prefix.Addr().Is6() || prefix.Addr().Is4In6() || prefix.Bits() != 96 {
		return fmt.Errorf("%s: %w", prefix, errNAT64)
	}
	return nil
}

// ParseNAT64 reads a NAT64 prefix; empty input is the zero prefix.
func ParseNAT64(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Prefix{}, nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q: %w", s, errNAT64)
	}
	if err := CheckNAT64(p); err != nil {
		return netip.Prefix{}, err
	}
	return p.Masked(), nil
}

// MapNAT64 puts an IPv4 address into prefix: 192.0.2.33 in 64:ff9b::/96 is
// 64:ff9b::c000:221. A pod of an IPv6-only cluster has no route to an IPv4
// literal, and nothing translates a literal for it the way DNS64 translates a
// name. With the zero prefix, and for anything that is not IPv4, the address
// comes back as it is.
func MapNAT64(prefix netip.Prefix, a netip.Addr) netip.Addr {
	if prefix == (netip.Prefix{}) || CheckNAT64(prefix) != nil {
		return a
	}
	a = a.Unmap()
	if !a.Is4() {
		return a
	}
	out := prefix.Masked().Addr().As16()
	v4 := a.As4()
	copy(out[12:], v4[:])
	return netip.AddrFrom16(out)
}

// DialAddr is the "host:port" to connect to for the proxy at ap.
func DialAddr(prefix netip.Prefix, ap netip.AddrPort) string {
	return netip.AddrPortFrom(MapNAT64(prefix, ap.Addr().Unmap()), ap.Port()).String()
}

// TargetAllowed says whether a program may be tunnelled to host (as a client
// names it in CONNECT). The name is resolved by the far proxy, in its network
// and not in ours, so this is not what keeps the home network safe: it keeps
// the service from being the tool that pokes at a stranger's own machine and
// LAN through their open proxy.
func (p *Policy) TargetAllowed(host string) error {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return errors.New("no host")
	}
	if strings.HasPrefix(host, "[") || strings.Contains(host, ":") {
		return errors.New("IPv6 literals are not tunnelled")
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if !p.Public(a) {
			return fmt.Errorf("%s is not a public address", a)
		}
		return nil
	}
	// "10.1", "0x7f.1" or "2130706433" are addresses to a resolver that
	// reads them the way inet_aton does.
	if looksNumeric(host) {
		return errors.New("a numeric host that is not a plain IPv4 address")
	}
	if !strings.Contains(host, ".") {
		return errors.New("a single-label name is local to some network")
	}
	for _, suffix := range localSuffixes {
		if host == suffix[1:] || strings.HasSuffix(host, suffix) {
			return fmt.Errorf("names under %s are local to some network", suffix)
		}
	}
	return nil
}

// localSuffixes are the special-use names that never mean a public site
// (RFC 6761, RFC 6762, RFC 8375) plus what home and cluster networks use.
var localSuffixes = []string{
	".localhost", ".local", ".localdomain", ".internal", ".intranet", ".lan",
	".home", ".home.arpa", ".corp", ".private", ".invalid", ".test", ".svc",
}

// looksNumeric reports whether every label of host is a number as inet_aton
// reads one: decimal (or octal) digits, or hexadecimal after "0x".
func looksNumeric(host string) bool {
	for _, label := range strings.Split(host, ".") {
		hex := strings.HasPrefix(label, "0x")
		if hex {
			label = label[2:]
		}
		if label == "" {
			return false
		}
		for _, r := range label {
			switch {
			case r >= '0' && r <= '9':
			case hex && r >= 'a' && r <= 'f':
			default:
				return false
			}
		}
	}
	return true
}
