package db

import "strings"

const defaultListLimit = 200
const maxListLimit = 1000

func clampLimit(limit int) int {
	if limit <= 0 {
		return defaultListLimit
	}
	if limit > maxListLimit {
		return maxListLimit
	}
	return limit
}

type Counts struct {
	Clients  int `json:"clients"`
	Groups   int `json:"groups"`
	Trips    int `json:"trips"`
	Decoys   int `json:"decoys"`
	Canaries int `json:"canaries"`
}

func (s *Store) Counts() (Counts, error) {
	var c Counts
	if s == nil {
		return c, nil
	}
	queries := []struct {
		dst *int
		q   string
	}{
		{&c.Clients, `SELECT COUNT(*) FROM clients`},
		{&c.Groups, `SELECT COUNT(*) FROM groups`},
		{&c.Trips, `SELECT COUNT(*) FROM trips`},
		{&c.Decoys, `SELECT COUNT(*) FROM decoy_assignments`},
		{&c.Canaries, `SELECT COUNT(*) FROM canaries`},
	}
	for _, q := range queries {
		if err := s.QueryRow(q.q).Scan(q.dst); err != nil {
			return c, err
		}
	}
	return c, nil
}

func (s *Store) ListClients(limit int) ([]Client, error) {
	if s == nil {
		return nil, nil
	}
	rows, err := s.Query(`SELECT id, cookie, ip, user_agent, seed, hmac_token, created_at, last_seen_at
		FROM clients ORDER BY last_seen_at DESC LIMIT ?`, clampLimit(limit))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Client
	for rows.Next() {
		var c Client
		if err := rows.Scan(&c.ID, &c.Cookie, &c.IP, &c.UserAgent, &c.Seed, &c.HMACToken, &c.CreatedAt, &c.LastSeenAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

type TripQuery struct {
	Q          string
	Hostname   string
	DecoyType  string
	HasHTTPLog bool
	Since      int64
	Limit      int
}

func (s *Store) ListTrips(limit int) ([]Trip, error) {
	return s.ListTripsQuery(TripQuery{Limit: limit})
}

func (s *Store) ListTripsQuery(q TripQuery) ([]Trip, error) {
	if s == nil {
		return nil, nil
	}
	var where []string
	var args []any
	if q.Hostname != "" {
		where = append(where, "hostname = ?")
		args = append(args, q.Hostname)
	}
	if q.DecoyType != "" {
		where = append(where, "decoy_type = ?")
		args = append(args, q.DecoyType)
	}
	if q.Since > 0 {
		where = append(where, "created_at >= ?")
		args = append(args, q.Since)
	}
	if q.HasHTTPLog {
		where = append(where, "http_log IS NOT NULL AND http_log != ''")
	}
	if q.Q != "" {
		like := "%" + escapeLike(q.Q) + "%"
		where = append(where, `(hostname LIKE ? ESCAPE '\' OR path LIKE ? ESCAPE '\' OR ip LIKE ? ESCAPE '\' OR decoy_type LIKE ? ESCAPE '\' OR method LIKE ? ESCAPE '\' OR url LIKE ? ESCAPE '\' OR COALESCE(http_log,'') LIKE ? ESCAPE '\')`)
		for range 7 {
			args = append(args, like)
		}
	}
	sql := `SELECT ` + tripSelectCols + ` FROM trips`
	if len(where) > 0 {
		sql += " WHERE " + strings.Join(where, " AND ")
	}
	sql += " ORDER BY created_at DESC, id DESC LIMIT ?"
	args = append(args, clampLimit(q.Limit))
	rows, err := s.Query(sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Trip
	for rows.Next() {
		t, err := scanTrip(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func escapeLike(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	s = strings.ReplaceAll(s, `_`, `\_`)
	return s
}

func (s *Store) ListCanaries(limit int) ([]Canary, error) {
	if s == nil {
		return nil, nil
	}
	rows, err := s.Query(`SELECT value, client_id, decoy_type, name, created_at
		FROM canaries ORDER BY created_at DESC LIMIT ?`, clampLimit(limit))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Canary
	for rows.Next() {
		var c Canary
		if err := rows.Scan(&c.Value, &c.ClientID, &c.DecoyType, &c.Name, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) ListAllAssignments(limit int) ([]DecoyAssignment, error) {
	if s == nil {
		return nil, nil
	}
	rows, err := s.Query(`SELECT id, client_id, decoy_type, decoy_id, path, created_at
		FROM decoy_assignments ORDER BY created_at DESC LIMIT ?`, clampLimit(limit))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DecoyAssignment
	for rows.Next() {
		var a DecoyAssignment
		if err := rows.Scan(&a.ID, &a.ClientID, &a.DecoyType, &a.DecoyID, &a.Path, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
