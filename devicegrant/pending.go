package devicegrant

import (
	"net/http"
	"strings"
	"time"
)

// Pending lists unexpired pending requests, never device codes or token secrets.
// Mount GET behind full-access authentication, never bearer authentication.
func (s *Server) Pending(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		failure(w, 405, "invalid_request")
		return
	}
	rows, err := s.DB.QueryContext(r.Context(), `SELECT user_code,client_id,name,requested_scope,requested_lifetime,requester,created_at,expires_at FROM device_authorizations WHERE status='pending' AND expires_at>? ORDER BY created_at,user_code`, s.now().Format(time.RFC3339))
	if err != nil {
		failure(w, 500, "server_error")
		return
	}
	defer rows.Close()
	requests := []Request{}
	for rows.Next() {
		var req Request
		var scope string
		if err = rows.Scan(&req.UserCode, &req.ClientID, &req.Name, &scope, &req.Lifetime, &req.Requester, &req.CreatedAt, &req.ExpiresAt); err != nil {
			failure(w, 500, "server_error")
			return
		}
		req.Scope = strings.Fields(scope)
		if req.Scope == nil {
			req.Scope = []string{}
		}
		requests = append(requests, req)
	}
	if rows.Err() != nil {
		failure(w, 500, "server_error")
		return
	}
	write(w, 200, requests)
}

// ClearPending deletes live pending and denied requests. It frees both pending
// and retained capacity without invalidating approved exchanges. Affected polling
// clients receive invalid_grant, including clients whose denial was cleared.
// Mount POST behind full-access authentication and CSRF, never bearer auth.
func (s *Server) ClearPending(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		failure(w, 405, "invalid_request")
		return
	}
	result, err := s.DB.ExecContext(r.Context(), `DELETE FROM device_authorizations WHERE status IN ('pending','denied') AND expires_at>?`, s.now().Format(time.RFC3339))
	if err != nil {
		failure(w, 500, "server_error")
		return
	}
	count, err := result.RowsAffected()
	if err != nil {
		failure(w, 500, "server_error")
		return
	}
	write(w, 200, map[string]int64{"cleared": count})
}
