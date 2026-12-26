package devicegrant

import (
	"context"
	"database/sql"
	"net/netip"
	"strings"
	"time"
)

// AdmissionDDL is a separate migration, not a replacement for immutable DDL.
// Install it before configuring Server.RateLimits. Counters survive restarts
// and are shared by all processes using the database.
const AdmissionDDL = `CREATE TABLE device_authorization_rates (
 requester TEXT PRIMARY KEY NOT NULL,
 window_start TEXT NOT NULL,
 issued INTEGER NOT NULL
)`

// AuthorizationRateLimits limits successful issuance in fixed windows measured
// from the first issuance in each bucket. A boundary can admit two window quotas
// close together. Nonpositive counts default to 30 global and 6 per requester;
// windows below one second default to one minute. It does not limit failed requests or polling traffic;
// deployments still need HTTP request rate limits at their ingress.
type AuthorizationRateLimits struct {
	Global       int
	PerRequester int
	Window       time.Duration
}

func canonicalIP(ip string) string {
	if a, err := netip.ParseAddr(ip); err == nil {
		return a.Unmap().String()
	}
	return ip
}

func requesterKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return "unknown"
	}
	a = a.Unmap()
	if a.Is6() {
		return netip.PrefixFrom(a.WithZone(""), 64).Masked().String()
	}
	return a.String()
}

// admit runs under Authorize's SQLite write transaction, acquired by expiry
// cleanup before any counts. Counting and insertion cannot race across processes.
func (s *Server) admit(ctx context.Context, tx *sql.Tx, ip string, now time.Time) (bool, error) {
	maxPending, perRequester, retained := s.MaxPending, s.MaxPerRequester, s.MaxRetained
	if maxPending <= 0 {
		maxPending = 10
	}
	if perRequester <= 0 {
		perRequester = 3
	}
	if retained <= 0 {
		retained = 100
	}
	rows, err := tx.QueryContext(ctx, `SELECT status,requester FROM device_authorizations`)
	if err != nil {
		return false, err
	}
	total, pending, own := 0, 0, 0
	key := requesterKey(ip)
	for rows.Next() {
		var status, requester string
		if err = rows.Scan(&status, &requester); err != nil {
			_ = rows.Close()
			return false, err
		}
		total++
		if status == "pending" {
			pending++
			addr, _, _ := strings.Cut(requester, " | ")
			if requesterKey(addr) == key {
				own++
			}
		}
	}
	err = rows.Err()
	closeErr := rows.Close()
	if err != nil {
		return false, err
	}
	if closeErr != nil {
		return false, closeErr
	}
	if total >= retained || pending >= maxPending || own >= perRequester {
		return false, nil
	}
	if s.RateLimits == nil {
		return true, nil
	}
	limits := *s.RateLimits
	if limits.Global <= 0 {
		limits.Global = 30
	}
	if limits.PerRequester <= 0 {
		limits.PerRequester = 6
	}
	if limits.Window < time.Second {
		limits.Window = time.Minute
	}
	// Delete inactive buckets so a stream of different IPs cannot grow the table.
	if _, err = tx.ExecContext(ctx, `DELETE FROM device_authorization_rates WHERE window_start <= ?`, now.Add(-limits.Window).Format(time.RFC3339)); err != nil {
		return false, err
	}
	for _, bucket := range []struct {
		key string
		max int
	}{{"global", limits.Global}, {"ip:" + key, limits.PerRequester}} {
		var count int
		err = tx.QueryRowContext(ctx, `SELECT issued FROM device_authorization_rates WHERE requester=?`, bucket.key).Scan(&count)
		if err != nil && err != sql.ErrNoRows {
			return false, err
		}
		if count >= bucket.max {
			return false, nil
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO device_authorization_rates(requester,window_start,issued) VALUES(?,?,1) ON CONFLICT(requester) DO UPDATE SET issued=issued+1`, bucket.key, now.Format(time.RFC3339)); err != nil {
			return false, err
		}
	}
	return true, nil
}
