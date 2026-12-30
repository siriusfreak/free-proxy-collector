package collection

import (
	"context"
	"fmt"
	"github.com/siriusfreak/free-proxy-collector/pkg/log"
	"go.uber.org/zap"
	"net"
)

type ProxyType int

const (
	ProxyTypeHTTP ProxyType = iota
	ProxyTypeHTTPS
	ProxyTypeSOCKS4
	ProxyTypeSOCKS5
)

func ParseProxyType(str string) ProxyType {
	switch str {
	case "http":
		return ProxyTypeHTTP
	case "https":
		return ProxyTypeHTTPS
	case "socks4":
		return ProxyTypeSOCKS4
	case "socks5":
		return ProxyTypeSOCKS5
	}
	return ProxyTypeHTTP
}

type AnonymousLevel int

const (
	AnonymousLevelTransparent AnonymousLevel = iota
	AnonymousLevelAnonymous
	AnonymousLevelElite
)

func ParseAnonymousLevel(str string) AnonymousLevel {
	switch str {
	case "transparent":
		return AnonymousLevelTransparent
	case "anonymous":
		return AnonymousLevelAnonymous
	case "elite":
		return AnonymousLevelElite
	}
	return AnonymousLevelTransparent
}

type Proxy struct {
	IP             net.IP
	Port           int
	Type           ProxyType
	AnonymousLevel AnonymousLevel
	Country        string
}

// Addr is "ip:port".
func (p Proxy) Addr() string { return net.JoinHostPort(p.IP.String(), fmt.Sprint(p.Port)) }

// Scheme is the URL scheme of the proxy protocol ("http", "https", "socks5").
func (p Proxy) Scheme() string {
	switch p.Type {
	case ProxyTypeHTTPS:
		return "https"
	case ProxyTypeSOCKS4:
		return "socks4"
	case ProxyTypeSOCKS5:
		return "socks5"
	}
	return "http"
}

// URL is the proxy in http.Transport form, e.g. "http://1.2.3.4:8080".
func (p Proxy) URL() string { return p.Scheme() + "://" + p.Addr() }

func (p ProxyType) String() string {
	switch p {
	case ProxyTypeHTTPS:
		return "https"
	case ProxyTypeSOCKS4:
		return "socks4"
	case ProxyTypeSOCKS5:
		return "socks5"
	}
	return "http"
}

func (a AnonymousLevel) String() string {
	switch a {
	case AnonymousLevelAnonymous:
		return "anonymous"
	case AnonymousLevelElite:
		return "elite"
	}
	return "transparent"
}

func (p Proxy) MarshalJSON() ([]byte, error) {
	return []byte(fmt.Sprintf(`{"ip":"%s","port":%d,"type":"%s","url":"%s","anonymousLevel":"%s","country":"%s"}`,
		p.IP.String(), p.Port, p.Type, p.URL(), p.AnonymousLevel, p.Country)), nil
}

type Collector interface {
	GetName() string
	Collect(ctx context.Context) ([]Proxy, error)
}

func Collect(ctx context.Context, Collectors []Collector) ([]Proxy, error) {
	res := make([]Proxy, 0)
	for _, collector := range Collectors {
		proxies, err := collector.Collect(ctx)
		if err != nil {
			log.Warn(ctx, "error while collecting proxies", zap.Error(err), zap.String("collector", collector.GetName()))
			continue
		}
		res = append(res, proxies...)
	}
	return res, nil
}
