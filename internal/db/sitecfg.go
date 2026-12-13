package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

type SiteDecoy struct {
	Type string `json:"type"`
	Path string `json:"path"`
}

type SiteConfig struct {
	Hostname       string      `json:"hostname"`
	Origin         string      `json:"origin"`
	PreserveHost   bool        `json:"preserve_host"`
	InjectComments bool        `json:"inject_comments"`
	SinkletIDs     []string    `json:"sinklet_ids"`
	Deny           []string    `json:"origin_route_denylist"`
	Decoys         []SiteDecoy `json:"decoys"`
	Policy         string      `json:"policy"`
	DefaultMode    string      `json:"default_mode"`
	AfterTrip      string      `json:"after_trip"`
	TripThreshold  int         `json:"trip_threshold"`
	IsolateOrigin  string      `json:"isolate_origin"`
	AttackAck      bool        `json:"attack_mode_acknowledged"`
	CreatedAt      int64       `json:"created_at"`
	UpdatedAt      int64       `json:"updated_at"`
}

func (s *Store) ListSiteConfigs() ([]SiteConfig, error) {
	if s == nil {
		return nil, nil
	}
	rows, err := s.Query(`SELECT hostname, origin, preserve_host, inject_comments, sinklet_ids,
		origin_route_denylist, decoys, policy, default_mode, after_trip, trip_threshold,
		isolate_origin, attack_mode_acknowledged, created_at, updated_at
		FROM sites ORDER BY hostname`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SiteConfig
	for rows.Next() {
		c, err := scanSite(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) GetSiteConfig(hostname string) (SiteConfig, error) {
	var zero SiteConfig
	if s == nil {
		return zero, sql.ErrNoRows
	}
	row := s.QueryRow(`SELECT hostname, origin, preserve_host, inject_comments, sinklet_ids,
		origin_route_denylist, decoys, policy, default_mode, after_trip, trip_threshold,
		isolate_origin, attack_mode_acknowledged, created_at, updated_at
		FROM sites WHERE hostname=?`, strings.ToLower(strings.TrimSpace(hostname)))
	return scanSite(row)
}

func (s *Store) UpsertSiteConfig(c SiteConfig) error {
	if s == nil {
		return fmt.Errorf("db closed")
	}
	c.Hostname = strings.ToLower(strings.TrimSpace(c.Hostname))
	if c.Hostname == "" {
		return fmt.Errorf("hostname is required")
	}
	if c.Origin == "" {
		return fmt.Errorf("origin is required")
	}
	if c.TripThreshold <= 0 {
		c.TripThreshold = 2
	}
	if c.SinkletIDs == nil {
		c.SinkletIDs = []string{}
	}
	if c.Deny == nil {
		c.Deny = []string{}
	}
	if c.Decoys == nil {
		c.Decoys = []SiteDecoy{}
	}
	now := time.Now().Unix()
	if c.CreatedAt == 0 {
		c.CreatedAt = now
	}
	c.UpdatedAt = now
	_, err := s.Exec(`INSERT INTO sites(
		hostname, origin, preserve_host, inject_comments, sinklet_ids, origin_route_denylist, decoys,
		policy, default_mode, after_trip, trip_threshold, isolate_origin, attack_mode_acknowledged,
		created_at, updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(hostname) DO UPDATE SET
		origin=excluded.origin,
		preserve_host=excluded.preserve_host,
		inject_comments=excluded.inject_comments,
		sinklet_ids=excluded.sinklet_ids,
		origin_route_denylist=excluded.origin_route_denylist,
		decoys=excluded.decoys,
		policy=excluded.policy,
		default_mode=excluded.default_mode,
		after_trip=excluded.after_trip,
		trip_threshold=excluded.trip_threshold,
		isolate_origin=excluded.isolate_origin,
		attack_mode_acknowledged=excluded.attack_mode_acknowledged,
		updated_at=excluded.updated_at`,
		c.Hostname, c.Origin, boolInt(c.PreserveHost), boolInt(c.InjectComments),
		marshalJSON(c.SinkletIDs), marshalJSON(c.Deny), marshalJSON(c.Decoys),
		c.Policy, c.DefaultMode, c.AfterTrip, c.TripThreshold, c.IsolateOrigin, boolInt(c.AttackAck),
		c.CreatedAt, c.UpdatedAt)
	return err
}

func (s *Store) DeleteSiteConfig(hostname string) error {
	if s == nil {
		return nil
	}
	host := strings.ToLower(strings.TrimSpace(hostname))
	if err := s.DeletePathRewrites(host); err != nil {
		return err
	}
	_, err := s.Exec(`DELETE FROM sites WHERE hostname=?`, host)
	return err
}

func (s *Store) SeedSites(rows []SiteConfig) error {
	if s == nil {
		return nil
	}
	for _, c := range rows {
		_, err := s.GetSiteConfig(c.Hostname)
		if err == nil {
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err := s.UpsertSiteConfig(c); err != nil {
			return err
		}
	}
	return nil
}

type siteScanner interface {
	Scan(dest ...any) error
}

func scanSite(row siteScanner) (SiteConfig, error) {
	var c SiteConfig
	var preserve, inject, ack int
	var ids, deny, decoys string
	err := row.Scan(&c.Hostname, &c.Origin, &preserve, &inject, &ids, &deny, &decoys,
		&c.Policy, &c.DefaultMode, &c.AfterTrip, &c.TripThreshold, &c.IsolateOrigin, &ack,
		&c.CreatedAt, &c.UpdatedAt)
	if err != nil {
		return c, err
	}
	c.PreserveHost = preserve != 0
	c.InjectComments = inject != 0
	c.AttackAck = ack != 0
	c.SinkletIDs = parseJSONStrings(ids)
	c.Deny = parseJSONStrings(deny)
	if decoys != "" && decoys != "null" {
		_ = json.Unmarshal([]byte(decoys), &c.Decoys)
	}
	if c.Decoys == nil {
		c.Decoys = []SiteDecoy{}
	}
	return c, nil
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func marshalJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil || string(b) == "null" {
		return "[]"
	}
	return string(b)
}

func parseJSONStrings(s string) []string {
	if s == "" || s == "null" {
		return []string{}
	}
	var out []string
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		return []string{}
	}
	if out == nil {
		return []string{}
	}
	return out
}
