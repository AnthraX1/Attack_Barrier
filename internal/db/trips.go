package db

import (
	"time"

	"github.com/AnthraX1/Attack_Barrier/internal/util"
)

type Trip struct {
	ID            string `json:"id"`
	ClientID      string `json:"client_id"`
	GroupID       string `json:"group_id"`
	DecoyType     string `json:"decoy_type"`
	IP            string `json:"ip"`
	Path          string `json:"path"`
	Hostname      string `json:"hostname"`
	Method        string `json:"method"`
	URL           string `json:"url"`
	HTTPLog       string `json:"http_log"`
	BodyTruncated bool   `json:"body_truncated"`
	CreatedAt     int64  `json:"created_at"`
}

const tripSelectCols = `id, COALESCE(client_id,''), COALESCE(group_id,''), COALESCE(decoy_type,''), COALESCE(ip,''), COALESCE(path,''),
		COALESCE(hostname,''), COALESCE(method,''), COALESCE(url,''), COALESCE(http_log,''), COALESCE(body_truncated,0), created_at`

func (s *Store) RecordTrip(t Trip) error {
	if t.ID == "" {
		t.ID = util.NewID()
	}
	if t.CreatedAt == 0 {
		t.CreatedAt = time.Now().Unix()
	}
	trunc := 0
	if t.BodyTruncated {
		trunc = 1
	}
	_, err := s.Exec(`INSERT INTO trips(id, client_id, group_id, decoy_type, ip, path, hostname, method, url, http_log, body_truncated, created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
		t.ID, nullIfEmpty(t.ClientID), nullIfEmpty(t.GroupID), t.DecoyType, t.IP, t.Path,
		t.Hostname, t.Method, t.URL, t.HTTPLog, trunc, t.CreatedAt)
	return err
}

func (s *Store) GetTrip(id string) (*Trip, error) {
	t, err := scanTrip(s.QueryRow(`SELECT `+tripSelectCols+` FROM trips WHERE id=?`, id))
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func scanTrip(row interface{ Scan(dest ...any) error }) (Trip, error) {
	var t Trip
	var trunc int
	err := row.Scan(&t.ID, &t.ClientID, &t.GroupID, &t.DecoyType, &t.IP, &t.Path,
		&t.Hostname, &t.Method, &t.URL, &t.HTTPLog, &trunc, &t.CreatedAt)
	if err != nil {
		return Trip{}, err
	}
	t.BodyTruncated = trunc != 0
	return t, nil
}

func (s *Store) DistinctDecoyTypes(clientID string) (int, error) {
	var n int
	err := s.QueryRow(`SELECT COUNT(DISTINCT decoy_type) FROM trips
		WHERE client_id=? AND decoy_type IS NOT NULL AND decoy_type != '' AND decoy_type != 'group-join'`, clientID).Scan(&n)
	return n, err
}

func (s *Store) DistinctDecoyTypesByGroup(groupID string) (int, error) {
	var n int
	err := s.QueryRow(`SELECT COUNT(DISTINCT decoy_type) FROM trips
		WHERE group_id=? AND decoy_type IS NOT NULL AND decoy_type != '' AND decoy_type != 'group-join'`, groupID).Scan(&n)
	return n, err
}

func (s *Store) TripTypesInOrder(clientID string) ([]string, error) {
	return s.tripTypes(`SELECT decoy_type FROM trips
		WHERE client_id=? AND decoy_type IS NOT NULL AND decoy_type != '' AND decoy_type != 'group-join'
		ORDER BY created_at ASC, id ASC`, clientID)
}

func (s *Store) GroupTripTypesInOrder(groupID string) ([]string, error) {
	return s.tripTypes(`SELECT decoy_type FROM trips
		WHERE group_id=? AND decoy_type IS NOT NULL AND decoy_type != '' AND decoy_type != 'group-join'
		ORDER BY created_at ASC, id ASC`, groupID)
}

func (s *Store) tripTypes(q, id string) ([]string, error) {
	rows, err := s.Query(q, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	seen := map[string]struct{}{}
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, err
		}
		if _, ok := seen[t]; ok {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	return out, rows.Err()
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}
