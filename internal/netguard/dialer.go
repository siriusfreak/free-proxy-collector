package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// Dialer opens connections the service makes itself to a host by name (a
// list's server, a page the captcha collectors' browser loads): the name is
// checked with TargetAllowed, resolved to IPv4 here, and only an address the
// rule takes as public is dialled, mapped through NAT64. A name that holds a
// public and a private address is never dialled at the private one.
type Dialer struct {
	Policy *Policy
	NAT64  netip.Prefix
	// Ports, when not nil, are the only ports allowed ("443").
	Ports map[string]bool
	// Timeout bounds the lookup and each connection attempt; zero is 15 s.
	Timeout time.Duration

	// Allow, Resolve and Connect are the rule, the resolver and the dial;
	// nil is Policy.Public, the system resolver (IPv4 only) and a TCP dial.
	// Tests put their own in.
	Allow   func(netip.Addr) bool
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	Connect func(ctx context.Context, addr string) (net.Conn, error)
}

// Refusal is the rule saying no, as against a host that does not answer.
type Refusal struct{ Err error }

func (r Refusal) Error() string { return r.Err.Error() }
func (r Refusal) Unwrap() error { return r.Err }

// IsRefusal reports whether err is (or wraps) the rule's no.
func IsRefusal(err error) bool {
	var r Refusal
	return errors.As(err, &r)
}

func (d *Dialer) timeout() time.Duration {
	if d.Timeout > 0 {
		return d.Timeout
	}
	return 15 * time.Second
}

// DialContext has the signature of net.Dialer.DialContext, for an
// http.Transport. Only "tcp" networks are dialled.
func (d *Dialer) DialContext(ctx context.Context, network, hostport string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, Refusal{fmt.Errorf("network %s is not dialled", network)}
	}
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return nil, err
	}
	p, err := strconv.Atoi(port)
	if err != nil || p <= 0 || p > 65535 {
		return nil, Refusal{fmt.Errorf("port %q is not a port", port)}
	}
	if d.Ports != nil && !d.Ports[port] {
		return nil, Refusal{fmt.Errorf("port %s is not allowed", port)}
	}
	if err := d.Policy.TargetAllowed(host); err != nil {
		return nil, Refusal{err}
	}
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{a}
	} else {
		resolve := d.Resolve
		if resolve == nil {
			resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
				return net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
			}
		}
		rctx, cancel := context.WithTimeout(ctx, d.timeout())
		addrs, err = resolve(rctx, host)
		cancel()
		if err != nil {
			return nil, fmt.Errorf("%s does not resolve", host)
		}
	}
	allow := d.Allow
	if allow == nil {
		allow = d.Policy.Public
	}
	connect := d.Connect
	if connect == nil {
		connect = func(ctx context.Context, addr string) (net.Conn, error) {
			nd := net.Dialer{Timeout: d.timeout()}
			return nd.DialContext(ctx, "tcp", addr)
		}
	}
	var lastErr error = Refusal{fmt.Errorf("%s has no public IPv4 address", host)}
	for _, a := range addrs {
		a = a.Unmap()
		if !allow(a) {
			continue
		}
		c, err := connect(ctx, DialAddr(d.NAT64, netip.AddrPortFrom(a, uint16(p))))
		if err == nil {
			return c, nil
		}
		lastErr = err
	}
	return nil, lastErr
}
