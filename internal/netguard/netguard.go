// Package netguard protects outbound calls to addresses supplied by providers (their S3 staging
// endpoint) against SSRF: https only, no internal addresses, checked again at connect time (so DNS
// rebinding cannot slip a private address in after validation), no redirects, bounded timeouts.
package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

var ErrForbiddenAddress = errors.New("address not allowed")

// blocked lists the ranges a provider endpoint may never resolve to.
var blocked = mustPrefixes(
	"0.0.0.0/8",       // "this" network
	"10.0.0.0/8",      // private
	"100.64.0.0/10",   // CGNAT (also Alibaba metadata 100.100.100.200)
	"127.0.0.0/8",     // loopback
	"169.254.0.0/16",  // link-local (cloud metadata 169.254.169.254)
	"172.16.0.0/12",   // private
	"192.0.0.0/24",    // IETF protocol assignments
	"192.0.2.0/24",    // TEST-NET-1
	"192.88.99.0/24",  // 6to4 relay anycast
	"192.168.0.0/16",  // private
	"198.18.0.0/15",   // benchmarking
	"198.51.100.0/24", // TEST-NET-2
	"203.0.113.0/24",  // TEST-NET-3
	"224.0.0.0/4",     // multicast
	"240.0.0.0/4",     // reserved + broadcast
	"::/128",          // unspecified
	"::1/128",         // loopback
	"::ffff:0:0/96",   // IPv4-mapped (checked after unmapping too)
	"64:ff9b::/96",    // NAT64 (could reach private IPv4)
	"64:ff9b:1::/48",  // local-use NAT64
	"100::/64",        // discard
	"2001:db8::/32",   // documentation
	"2002::/16",       // 6to4 (embeds arbitrary IPv4)
	"fc00::/7",        // unique local (AWS metadata fd00:ec2::254)
	"fe80::/10",       // link-local
	"fec0::/10",       // site-local (deprecated)
	"ff00::/8",        // multicast
)

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// CheckIP returns ErrForbiddenAddress for loopback, private, link-local, CGNAT, metadata and other
// non-public ranges.
func CheckIP(ip netip.Addr) error {
	if !ip.IsValid() {
		return ErrForbiddenAddress
	}
	ip = ip.Unmap()
	if ip.Zone() != "" {
		return ErrForbiddenAddress
	}
	for _, p := range blocked {
		if p.Contains(ip) {
			return fmt.Errorf("%w: %s is in %s", ErrForbiddenAddress, ip, p)
		}
	}
	return nil
}

// Policy decides what provider endpoints may be used. AllowPrivate is only set in APP_ENV=dev so a
// local MinIO works; it also allows plain http.
type Policy struct {
	AllowPrivate bool
	Resolver     *net.Resolver // nil = net.DefaultResolver
}

// ValidateEndpoint checks a provider-typed S3 endpoint and returns it normalised (scheme://host[:port]).
func (p Policy) ValidateEndpoint(ctx context.Context, raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", errors.New("endpoint must be an absolute URL like https://s3.example.com")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !p.AllowPrivate {
			return "", errors.New("endpoint must use https")
		}
	default:
		return "", errors.New("endpoint must use https")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("endpoint must be scheme://host[:port] without credentials, path or query")
	}
	host := u.Hostname()
	if host == "" {
		return "", errors.New("endpoint host is empty")
	}
	if !p.AllowPrivate {
		res := p.Resolver
		if res == nil {
			res = net.DefaultResolver
		}
		rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		addrs, err := res.LookupNetIP(rctx, "ip", host)
		if err != nil || len(addrs) == 0 {
			return "", errors.New("endpoint host does not resolve")
		}
		for _, a := range addrs {
			if err := CheckIP(a); err != nil {
				return "", errors.New("endpoint resolves to a non-public address")
			}
		}
	}
	return u.Scheme + "://" + u.Host, nil
}

// Control is a net.Dialer Control function that refuses forbidden addresses at connect time,
// after DNS resolution: whatever the host resolved to, the socket never reaches an internal range.
func (p Policy) Control(_, address string, _ syscall.RawConn) error {
	if p.AllowPrivate {
		return nil
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return ErrForbiddenAddress
	}
	return CheckIP(ap.Addr())
}

// HTTPClient returns a client for provider endpoints: guarded dialer, no proxy, no redirects,
// bounded timeouts. timeout bounds a whole request (0 = none: large object transfers).
func (p Policy) HTTPClient(timeout time.Duration) *http.Client {
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second, Control: p.Control}
	tr := &http.Transport{
		Proxy:                 nil, // never route provider traffic through an env proxy
		DialContext:           d.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          50,
		MaxIdleConnsPerHost:   10,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("redirects are not followed")
		},
	}
}
