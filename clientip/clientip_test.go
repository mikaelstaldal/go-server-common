package clientip

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProxyPolicy(t *testing.T) {
	p, err := New("127.0.0.1/32", "10.0.0.0/8", "2001:db8:1::/48")
	require.NoError(t, err)
	for _, tc := range []struct {
		name, peer, header, want string
		status                   int
	}{
		{"direct spoof", "192.0.2.1:9", "203.0.113.1", "192.0.2.1:9", 200},
		{"direct malformed ignored", "192.0.2.1:9", "garbage", "192.0.2.1:9", 200},
		{"single proxy", "127.0.0.1:9", "192.0.2.1", "192.0.2.1:9", 200},
		{"spoofed leftmost", "127.0.0.1:9", "203.0.113.1, 192.0.2.1", "192.0.2.1:9", 200},
		{"trusted chain", "127.0.0.1:9", "192.0.2.1, 10.1.2.3", "192.0.2.1:9", 200},
		{"ipv6", "[2001:db8:1::1]:9", "2001:db8:2::1", "[2001:db8:2::1]:9", 200},
		{"mapped peer", "[::ffff:127.0.0.1]:9", "::ffff:192.0.2.1", "192.0.2.1:9", 200},
		{"zoned peer ignored", "[fe80::1%eth0]:9", "192.0.2.1", "[fe80::1%eth0]:9", 200},
		{"unused unknown", "127.0.0.1:9", "unknown, 192.0.2.1", "192.0.2.1:9", 200},
		{"unused bracketed", "127.0.0.1:9", "[2001:db8::1], 192.0.2.1", "192.0.2.1:9", 200},
		{"no header", "127.0.0.1:9", "", "127.0.0.1:9", 200},
		{"empty hop", "127.0.0.1:9", "192.0.2.1,", "", 400},
		{"port disallowed", "127.0.0.1:9", "192.0.2.1:123", "", 400},
		{"zone disallowed", "127.0.0.1:9", "fe80::1%eth0", "", 400},
		{"unused malformed prefix", "127.0.0.1:9", "garbage, 192.0.2.1", "192.0.2.1:9", 200},
		{"too many hops", "127.0.0.1:9", strings.Repeat("10.1.2.3,", 33) + "10.1.2.3", "", 400},
		{"too large", "127.0.0.1:9", strings.Repeat(" ", 8193) + "192.0.2.1", "", 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "http://example.org/", nil)
			r.RemoteAddr = tc.peer
			if tc.header != "" {
				r.Header.Set("X-Forwarded-For", tc.header)
			}
			r.Header.Set("X-Forwarded-Host", "evil.example")
			r.Header.Set("X-Real-IP", "203.0.113.99")
			w := httptest.NewRecorder()
			called := false
			p.Middleware(http.HandlerFunc(func(w http.ResponseWriter, got *http.Request) {
				called = true
				assert.Equal(t, tc.want, got.RemoteAddr)
				assert.Equal(t, "example.org", got.Host)
			})).ServeHTTP(w, r)
			assert.Equal(t, tc.status, w.Code)
			assert.Equal(t, tc.status == 200, called)
			assert.Equal(t, tc.peer, r.RemoteAddr)
		})
	}
}

func TestConfigurationAndMultipleHeaders(t *testing.T) {
	for _, cidr := range []string{"127.0.0.1", "bad", "::ffff:127.0.0.1/128"} {
		_, err := New(cidr)
		assert.Error(t, err)
	}
	p, err := New("127.0.0.1/32", "10.0.0.0/8")
	require.NoError(t, err)
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:9"
	r.Header.Add("X-Forwarded-For", "192.0.2.1")
	r.Header.Add("X-Forwarded-For", "10.1.2.3")
	p.Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { assert.Equal(t, "192.0.2.1:9", r.RemoteAddr) })).ServeHTTP(httptest.NewRecorder(), r)
	var zero Policy
	zero.Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { assert.Equal(t, "127.0.0.1:9", r.RemoteAddr) })).ServeHTTP(httptest.NewRecorder(), r)
}

func TestNilPolicy(t *testing.T) {
	var p *Policy
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:9"
	r.Header.Set("X-Forwarded-For", "192.0.2.1")
	p.Middleware(http.HandlerFunc(func(_ http.ResponseWriter, got *http.Request) {
		assert.Equal(t, r.RemoteAddr, got.RemoteAddr)
	})).ServeHTTP(httptest.NewRecorder(), r)
}
