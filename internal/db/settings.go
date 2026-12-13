package db

import (
	"strconv"
	"time"
)

type Settings struct {
	Policy        string   `json:"policy"`
	DefaultMode   string   `json:"default_mode"`
	AfterTrip     string   `json:"after_trip"`
	TripThreshold int      `json:"trip_threshold"`
	IsolateOrigin string   `json:"isolate_origin"`
	AttackAck     bool     `json:"attack_mode_acknowledged"`
	SinkletIDs    []string `json:"default_sinklet_ids"`
}

func DefaultSettings() Settings {
	return Settings{
		Policy:        "observe",
		DefaultMode:   "pass-through",
		AfterTrip:     "labyrinth",
		TripThreshold: 2,
		SinkletIDs:    []string{},
	}
}

func (s *Store) SettingsCount() (int, error) {
	if s == nil {
		return 0, nil
	}
	var n int
	err := s.QueryRow(`SELECT COUNT(*) FROM settings`).Scan(&n)
	return n, err
}

func (s *Store) GetSettings() (Settings, error) {
	out := DefaultSettings()
	if s == nil {
		return out, nil
	}
	rows, err := s.Query(`SELECT key, value FROM settings`)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	kv := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return out, err
		}
		kv[k] = v
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	if v, ok := kv["policy"]; ok {
		out.Policy = v
	}
	if v, ok := kv["default_mode"]; ok {
		out.DefaultMode = v
	}
	if v, ok := kv["after_trip"]; ok {
		out.AfterTrip = v
	}
	if v, ok := kv["trip_threshold"]; ok {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			out.TripThreshold = n
		}
	}
	if v, ok := kv["isolate_origin"]; ok {
		out.IsolateOrigin = v
	}
	if v, ok := kv["attack_mode_acknowledged"]; ok {
		out.AttackAck = v == "1" || v == "true"
	}
	if v, ok := kv["default_sinklet_ids"]; ok {
		out.SinkletIDs = parseJSONStrings(v)
	}
	return out, nil
}

func (s *Store) PutSettings(in Settings) error {
	return s.putSettingsPairs([][2]string{
		{"policy", in.Policy},
		{"default_mode", in.DefaultMode},
		{"after_trip", in.AfterTrip},
		{"trip_threshold", strconv.Itoa(max(in.TripThreshold, 1))},
		{"isolate_origin", in.IsolateOrigin},
		{"attack_mode_acknowledged", bool01(in.AttackAck)},
		{"default_sinklet_ids", marshalJSON(in.SinkletIDs)},
	})
}

func (s *Store) SeedSettings(in Settings) error {
	if s == nil {
		return nil
	}
	var n int
	if err := s.QueryRow(`SELECT COUNT(*) FROM settings`).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	return s.PutSettings(in)
}

func bool01(v bool) string {
	if v {
		return "1"
	}
	return "0"
}

func (s *Store) putSettingsPairs(pairs [][2]string) error {
	if s == nil {
		return nil
	}
	now := time.Now().Unix()
	for _, p := range pairs {
		if _, err := s.Exec(`INSERT INTO settings(key, value, updated_at) VALUES(?,?,?)
			ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
			p[0], p[1], now); err != nil {
			return err
		}
	}
	return nil
}
