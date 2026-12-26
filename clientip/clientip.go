// Package clientip resolves X-Forwarded-For only through explicitly trusted peers.
// It changes RemoteAddr for client attribution, never Host, scheme or auth.
package clientip

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// Policy is immutable and safe for concurrent use. Zero and nil policies trust nobody.
type Policy struct{ trusted []netip.Prefix }

// New accepts explicit proxy CIDRs. Empty configuration trusts nobody. Configure
// only controlled proxies that append the observed peer or overwrite incoming
// X-Forwarded-For; trusting a proxy that preserves spoofed input is unsafe.
func New(cidrs ...string) (*Policy, error) {
	p := &Policy{}
	for _, cidr := range cidrs {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil || prefix.Addr().Is4In6() {
			return nil, fmt.Errorf("invalid trusted proxy CIDR %q", cidr)
		}
		p.trusted = append(p.trusted, prefix.Masked())
	}
	return p, nil
}

func (p *Policy) trusts(addr netip.Addr) bool {
	if p == nil {
		return false
	}
	for _, prefix := range p.trusted {
		if prefix.Contains(addr.Unmap()) {
			return true
		}
	}
	return false
}

// Middleware walks X-Forwarded-For right to left, stopping at the first untrusted
// hop; unused prefixes are ignored. Headers from untrusted socket peers are
// ignored. Missing headers preserve the socket address; malformed consumed hops
// or oversized headers from trusted peers get 400. Zoned socket peers are untrusted.
// Forwarded, X-Real-IP and X-Forwarded-Host are deliberately ignored. The request
// is cloned before changing RemoteAddr, whose original socket port is preserved.
func (p *Policy) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, port, err := net.SplitHostPort(r.RemoteAddr)
		peer, parseErr := netip.ParseAddr(host)
		if err != nil || parseErr != nil || !p.trusts(peer) {
			next.ServeHTTP(w, r)
			return
		}
		values := r.Header.Values("X-Forwarded-For")
		if len(values) == 0 {
			next.ServeHTTP(w, r)
			return
		}
		value := strings.Join(values, ",")
		if len(value) > 8192 {
			http.Error(w, "invalid X-Forwarded-For", 400)
			return
		}
		hops := strings.Split(value, ",")
		client := peer.Unmap()
		consumed := 0
		for i := len(hops) - 1; i >= 0 && p.trusts(client); i-- {
			consumed++
			addr, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
			if err != nil || addr.Zone() != "" || consumed > 32 {
				http.Error(w, "invalid X-Forwarded-For", 400)
				return
			}
			client = addr.Unmap()
		}
		clone := r.Clone(r.Context())
		clone.RemoteAddr = net.JoinHostPort(client.String(), port)
		next.ServeHTTP(w, clone)
	})
}
