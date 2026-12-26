package devicegrant

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mikaelstaldal/go-server-common/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func issueFrom(s *Server, ip string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/", strings.NewReader("client_id=test&name=test"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.RemoteAddr = ip
	w := httptest.NewRecorder()
	s.Authorize(w, r)
	return w
}

func TestRequesterNormalization(t *testing.T) {
	for _, tc := range []struct {
		name string
		ips  []string
	}{
		{"ipv6 prefix", []string{"[2001:db8::1]:1", "[2001:0db8:0:0::2]:2", "[2001:db8::ffff]:3", "[2001:db8::4]:4"}},
		{"mapped ipv4", []string{"192.0.2.1:1", "[::ffff:192.0.2.1]:2", "192.0.2.1:3", "[::ffff:c000:201]:4"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := setup(t)
			for i, ip := range tc.ips {
				expected := 200
				if i == 3 {
					expected = 429
				}
				assert.Equal(t, expected, issueFrom(s, ip).Code)
			}
			assert.Equal(t, 200, issueFrom(s, "[2001:db8:0:1::1]:5").Code)
		})
	}
}

func TestDecisionsFreePendingCapacityButRetainResults(t *testing.T) {
	for _, decision := range []bool{false, true} {
		t.Run(map[bool]string{false: "denied", true: "approved"}[decision], func(t *testing.T) {
			s, _ := setup(t)
			s.MaxPending, s.MaxPerRequester = 1, 1
			a := start(t, s)
			body := `{"approve":false}`
			if decision {
				body = `{"approve":true,"scope":["calendar:0"],"lifetime":"30d"}`
			}
			require.Equal(t, 200, approve(s, a.UserCode, body).Code)
			start(t, s)
			w := poll(s, a.DeviceCode)
			if decision {
				assert.Equal(t, 200, w.Code, w.Body.String())
			} else {
				assert.Contains(t, w.Body.String(), "access_denied")
			}
		})
	}
}

func TestRetainedBoundNeverEvictsApproved(t *testing.T) {
	s, now := setup(t)
	s.MaxRetained = 2
	a := start(t, s)
	require.Equal(t, 200, approve(s, a.UserCode, `{"approve":true,"scope":["calendar:0"],"lifetime":"30d"}`).Code)
	b := start(t, s)
	require.Equal(t, 200, approve(s, b.UserCode, `{"approve":false}`).Code)
	assert.Equal(t, 429, issueFrom(s, "192.0.2.1:1").Code)
	require.Equal(t, 200, poll(s, a.DeviceCode).Code)
	start(t, s)
	*now = now.Add(600 * time.Second)
	start(t, s)
	var count int
	require.NoError(t, s.DB.QueryRow(`SELECT count(*) FROM device_authorizations`).Scan(&count))
	assert.Equal(t, 1, count)
}

func TestPendingManagement(t *testing.T) {
	s, _ := setup(t)
	a := start(t, s)
	b := start(t, s)
	require.Equal(t, 200, approve(s, b.UserCode, `{"approve":true,"scope":["calendar:0"],"lifetime":"30d"}`).Code)
	w := httptest.NewRecorder()
	s.Pending(w, httptest.NewRequest("GET", "/", nil))
	require.Equal(t, 200, w.Code)
	var requests []Request
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &requests))
	require.Len(t, requests, 1)
	assert.Equal(t, a.UserCode, requests[0].UserCode)
	assert.NotContains(t, w.Body.String(), a.DeviceCode)
	assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	w = httptest.NewRecorder()
	s.ClearPending(w, httptest.NewRequest("POST", "/", nil))
	assert.JSONEq(t, `{"cleared":1}`, w.Body.String())
	assert.Contains(t, poll(s, a.DeviceCode).Body.String(), "invalid_grant")
	assert.Equal(t, 200, poll(s, b.DeviceCode).Code)
	for _, handler := range []http.HandlerFunc{s.Pending, s.ClearPending} {
		w = httptest.NewRecorder()
		handler(w, httptest.NewRequest("DELETE", "/", nil))
		assert.Equal(t, 405, w.Code)
	}
	w = httptest.NewRecorder()
	s.Pending(w, httptest.NewRequest("GET", "/", nil))
	assert.JSONEq(t, `[]`, w.Body.String())
}

func TestIssuanceRateLimitsPersistAndExpire(t *testing.T) {
	s, now := setup(t)
	_, err := s.DB.Exec(AdmissionDDL)
	require.NoError(t, err)
	s.RateLimits = &AuthorizationRateLimits{Global: 3, PerRequester: 2, Window: time.Minute}
	issueAndDeny := func(ip string) {
		w := issueFrom(s, ip)
		require.Equal(t, 200, w.Code, w.Body.String())
		var a Authorization
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &a))
		require.Equal(t, 200, approve(s, a.UserCode, `{"approve":false}`).Code)
		// Consuming the row must not refund the issuance counter.
		assert.Contains(t, poll(s, a.DeviceCode).Body.String(), "access_denied")
	}
	issueAndDeny("[2001:db8::1]:1")
	issueAndDeny("[2001:db8::2]:1")
	assert.Equal(t, 429, issueFrom(s, "[2001:db8::3]:1").Code)
	// A new Server using the same database sees the existing counters.
	copyServer := *s
	assert.Equal(t, 429, issueFrom(&copyServer, "[2001:db8::4]:1").Code)
	issueAndDeny("192.0.2.1:1")
	assert.Equal(t, 429, issueFrom(s, "192.0.2.2:1").Code)
	*now = now.Add(time.Minute)
	issueAndDeny("192.0.2.2:1")
	var count int
	require.NoError(t, s.DB.QueryRow(`SELECT count(*) FROM device_authorization_rates`).Scan(&count))
	assert.Equal(t, 2, count)
}

func TestMissingRateMigrationFailsClosed(t *testing.T) {
	s, _ := setup(t)
	s.RateLimits = &AuthorizationRateLimits{}
	assert.Equal(t, 500, issueFrom(s, "192.0.2.1:1").Code)
}

func TestConcurrentAdmissionAcrossConnections(t *testing.T) {
	for _, rateLimit := range []bool{false, true} {
		t.Run(map[bool]string{false: "capacity", true: "issuance rate"}[rateLimit], func(t *testing.T) {
			s, _ := setup(t)
			var seq int
			var name, path string
			require.NoError(t, s.DB.QueryRow("PRAGMA database_list").Scan(&seq, &name, &path))
			otherDB, err := sqlite.Open(path, 5000, nil)
			require.NoError(t, err)
			t.Cleanup(func() { _ = otherDB.Close() })
			s.MaxPending, s.MaxPerRequester = 2, 2
			if rateLimit {
				_, err = s.DB.Exec(AdmissionDDL)
				require.NoError(t, err)
				s.MaxPending, s.MaxPerRequester = 50, 50
				s.RateLimits = &AuthorizationRateLimits{Global: 2, PerRequester: 2}
			}
			copyServer := *s
			copyServer.DB = otherDB
			results := make(chan int, 12)
			for i := range 12 {
				server := s
				if i%2 == 0 {
					server = &copyServer
				}
				go func() { results <- issueFrom(server, "192.0.2.1:1").Code }()
			}
			successes := 0
			for range 12 {
				status := <-results
				if status == 200 {
					successes++
				} else {
					assert.Equal(t, 429, status)
				}
			}
			assert.Equal(t, 2, successes)
		})
	}
}

func TestClearingReclaimsRetainedCapacity(t *testing.T) {
	s, _ := setup(t)
	s.MaxRetained = 2
	approved := start(t, s)
	require.Equal(t, 200, approve(s, approved.UserCode, `{"approve":true,"scope":["calendar:0"],"lifetime":"30d"}`).Code)
	for range 5 {
		a := start(t, s)
		require.Equal(t, 200, approve(s, a.UserCode, `{"approve":false}`).Code)
		assert.Equal(t, 429, issueFrom(s, "192.0.2.1:1").Code)
		w := httptest.NewRecorder()
		s.ClearPending(w, httptest.NewRequest("POST", "/", nil))
		require.Equal(t, 200, w.Code)
		assert.JSONEq(t, `{"cleared":1}`, w.Body.String())
		assert.Contains(t, poll(s, a.DeviceCode).Body.String(), "invalid_grant")
	}
	assert.Equal(t, 200, poll(s, approved.DeviceCode).Code)
}

func TestManagementIgnoresExpiredRequests(t *testing.T) {
	s, now := setup(t)
	expired := start(t, s)
	*now = now.Add(600 * time.Second)
	w := httptest.NewRecorder()
	s.Pending(w, httptest.NewRequest("GET", "/", nil))
	assert.JSONEq(t, `[]`, w.Body.String())
	w = httptest.NewRecorder()
	s.ClearPending(w, httptest.NewRequest("POST", "/", nil))
	assert.JSONEq(t, `{"cleared":0}`, w.Body.String())
	assert.Contains(t, poll(s, expired.DeviceCode).Body.String(), "expired_token")
}
