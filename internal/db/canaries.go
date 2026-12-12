package db

import (
	"database/sql"
	"time"
)

type Canary struct {
	Value     string `json:"value"`
	ClientID  string `json:"client_id"`
	DecoyType string `json:"decoy_type"`
	Name      string `json:"name"`
	CreatedAt int64  `json:"created_at"`
}

type CanaryDef struct {
	Value     string
	DecoyType string
	Name      string
}

func (s *Store) EnsureCanaries(clientID string, defs []CanaryDef) error {
	if clientID == "" || len(defs) == 0 {
		return nil
	}
	now := time.Now().Unix()
	for _, d := range defs {
		if d.Value == "" {
			continue
		}
		_, err := s.Exec(`INSERT INTO canaries(value, client_id, decoy_type, name, created_at)
			VALUES(?,?,?,?,?) ON CONFLICT(value) DO NOTHING`, d.Value, clientID, d.DecoyType, d.Name, now)
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) LookupCanary(value string) (*Canary, error) {
	c := &Canary{}
	err := s.QueryRow(`SELECT value, client_id, decoy_type, name, created_at FROM canaries WHERE value=?`, value).
		Scan(&c.Value, &c.ClientID, &c.DecoyType, &c.Name, &c.CreatedAt)
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (s *Store) LookupCanaryOptional(value string) (*Canary, error) {
	c, err := s.LookupCanary(value)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return c, err
}
