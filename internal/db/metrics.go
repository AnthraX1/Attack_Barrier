package db

import (
	"time"
)

type NamedCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type MetricPoint struct {
	Bucket int64 `json:"bucket"`
	Count  int   `json:"count"`
}

type Metrics struct {
	Counts        Counts        `json:"counts"`
	Last24h       int           `json:"last_24h"`
	Last7d        int           `json:"last_7d"`
	UniqueHosts   int           `json:"unique_hosts"`
	UniqueIPs     int           `json:"unique_ips"`
	HTTPLogs      int           `json:"http_logs"`
	CanaryTrips   int           `json:"canary_trips"`
	DecoyTrips    int           `json:"decoy_trips"`
	TrippedGroups int           `json:"tripped_groups"`
	ByType        []NamedCount  `json:"by_type"`
	ByHost        []NamedCount  `json:"by_host"`
	ByIP          []NamedCount  `json:"by_ip"`
	Hourly        []MetricPoint `json:"hourly"`
	Daily         []MetricPoint `json:"daily"`
}

const detectionSQL = `decoy_type IS NOT NULL AND decoy_type != '' AND decoy_type != 'group-join'`

func (s *Store) TripMetrics(now int64) (Metrics, error) {
	var m Metrics
	m.ByType = []NamedCount{}
	m.ByHost = []NamedCount{}
	m.ByIP = []NamedCount{}
	m.Hourly = []MetricPoint{}
	m.Daily = []MetricPoint{}
	if s == nil {
		return m, nil
	}
	if now <= 0 {
		now = time.Now().Unix()
	}
	counts, err := s.Counts()
	if err != nil {
		return m, err
	}
	m.Counts = counts
	since24 := now - 24*3600
	since7 := now - 7*86400

	if err := s.QueryRow(`SELECT COUNT(*) FROM trips WHERE `+detectionSQL+` AND created_at>=?`, since24).Scan(&m.Last24h); err != nil {
		return m, err
	}
	if err := s.QueryRow(`SELECT COUNT(*) FROM trips WHERE `+detectionSQL+` AND created_at>=?`, since7).Scan(&m.Last7d); err != nil {
		return m, err
	}
	if err := s.QueryRow(`SELECT COUNT(DISTINCT hostname) FROM trips WHERE ` + detectionSQL + ` AND hostname IS NOT NULL AND hostname != ''`).Scan(&m.UniqueHosts); err != nil {
		return m, err
	}
	if err := s.QueryRow(`SELECT COUNT(DISTINCT ip) FROM trips WHERE ` + detectionSQL + ` AND ip IS NOT NULL AND ip != ''`).Scan(&m.UniqueIPs); err != nil {
		return m, err
	}
	if err := s.QueryRow(`SELECT COUNT(*) FROM trips WHERE http_log IS NOT NULL AND http_log != ''`).Scan(&m.HTTPLogs); err != nil {
		return m, err
	}
	if err := s.QueryRow(`SELECT COUNT(*) FROM trips WHERE decoy_type='canary'`).Scan(&m.CanaryTrips); err != nil {
		return m, err
	}
	if err := s.QueryRow(`SELECT COUNT(*) FROM trips WHERE ` + detectionSQL + ` AND decoy_type != 'canary'`).Scan(&m.DecoyTrips); err != nil {
		return m, err
	}
	if err := s.QueryRow(`SELECT COUNT(*) FROM groups WHERE trip_reason IS NOT NULL AND trip_reason != ''`).Scan(&m.TrippedGroups); err != nil {
		return m, err
	}

	m.ByType, err = s.namedCounts(`SELECT COALESCE(NULLIF(decoy_type,''),'unknown'), COUNT(*) FROM trips WHERE `+detectionSQL+` GROUP BY 1 ORDER BY 2 DESC LIMIT 12`)
	if err != nil {
		return m, err
	}
	m.ByHost, err = s.namedCounts(`SELECT COALESCE(NULLIF(hostname,''),'unknown'), COUNT(*) FROM trips WHERE `+detectionSQL+` GROUP BY 1 ORDER BY 2 DESC LIMIT 8`)
	if err != nil {
		return m, err
	}
	m.ByIP, err = s.namedCounts(`SELECT COALESCE(NULLIF(ip,''),'unknown'), COUNT(*) FROM trips WHERE `+detectionSQL+` GROUP BY 1 ORDER BY 2 DESC LIMIT 8`)
	if err != nil {
		return m, err
	}

	hourly, err := s.bucketCounts(3600, since24)
	if err != nil {
		return m, err
	}
	m.Hourly = fillSeries(now, 24*3600, 3600, hourly)
	daily, err := s.bucketCounts(86400, since7)
	if err != nil {
		return m, err
	}
	m.Daily = fillSeries(now, 7*86400, 86400, daily)
	return m, nil
}

func (s *Store) namedCounts(q string, args ...any) ([]NamedCount, error) {
	rows, err := s.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []NamedCount{}
	for rows.Next() {
		var n NamedCount
		if err := rows.Scan(&n.Name, &n.Count); err != nil {
			return nil, err
		}
		if n.Name == "" {
			n.Name = "unknown"
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (s *Store) bucketCounts(step, since int64) ([]MetricPoint, error) {
	rows, err := s.Query(`SELECT (created_at / ?) * ?, COUNT(*) FROM trips
		WHERE `+detectionSQL+` AND created_at>=? GROUP BY 1 ORDER BY 1`, step, step, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MetricPoint
	for rows.Next() {
		var p MetricPoint
		if err := rows.Scan(&p.Bucket, &p.Count); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func fillSeries(now, window, step int64, raw []MetricPoint) []MetricPoint {
	end := now / step * step
	start := end - (window/step-1)*step
	by := make(map[int64]int, len(raw))
	for _, p := range raw {
		by[p.Bucket] = p.Count
	}
	out := make([]MetricPoint, 0, int(window/step))
	for t := start; t <= end; t += step {
		out = append(out, MetricPoint{Bucket: t, Count: by[t]})
	}
	return out
}
