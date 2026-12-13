package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

var ErrDuplicateCanary = errors.New("canary value already planted")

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
	have, err := s.canaryNames(clientID)
	if err != nil {
		return err
	}
	blocked, err := s.suppressedSet(clientID, SuppressCanary)
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	for _, d := range defs {
		if d.Value == "" || d.Name == "" {
			continue
		}
		key := suppressedKey(d.DecoyType, d.Name)
		if _, ok := have[key]; ok {
			continue
		}
		if _, ok := blocked[key]; ok {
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

func (s *Store) canaryNames(clientID string) (map[string]struct{}, error) {
	out := map[string]struct{}{}
	if s == nil || clientID == "" {
		return out, nil
	}
	rows, err := s.Query(`SELECT decoy_type, name FROM canaries WHERE client_id=?`, clientID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var typ, name string
		if err := rows.Scan(&typ, &name); err != nil {
			return nil, err
		}
		out[suppressedKey(typ, name)] = struct{}{}
	}
	return out, rows.Err()
}

func (s *Store) CanaryOverlay(clientID, decoyType string) (map[string]string, error) {
	out := map[string]string{}
	if s == nil || clientID == "" {
		return out, nil
	}
	rows, err := s.Query(`SELECT name, value FROM canaries WHERE client_id=? AND decoy_type=?`, clientID, decoyType)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name, value string
		if err := rows.Scan(&name, &value); err != nil {
			return nil, err
		}
		if name != "" && value != "" {
			out[name] = value
		}
	}
	return out, rows.Err()
}

func (s *Store) PutCanary(in Canary, previousValue string) (*Canary, error) {
	if s == nil {
		return nil, nil
	}
	in.Value = strings.TrimSpace(in.Value)
	in.ClientID = strings.TrimSpace(in.ClientID)
	in.DecoyType = strings.TrimSpace(in.DecoyType)
	in.Name = strings.TrimSpace(in.Name)
	if in.Value == "" || in.ClientID == "" || in.Name == "" {
		return nil, fmt.Errorf("value, client_id, and name are required")
	}
	if in.DecoyType == "" {
		in.DecoyType = "canary"
	}
	if in.ClientID == OperatorClientID {
		if err := s.ensureOperatorClient(); err != nil {
			return nil, err
		}
	}
	lookup := strings.TrimSpace(previousValue)
	if lookup == "" {
		lookup = in.Value
	}
	old, err := s.LookupCanaryOptional(lookup)
	if err != nil {
		return nil, err
	}
	if clash, err := s.LookupCanaryOptional(in.Value); err != nil {
		return nil, err
	} else if clash != nil && clash.ClientID != in.ClientID {
		return nil, ErrDuplicateCanary
	}
	if old != nil && (old.Name != in.Name || old.DecoyType != in.DecoyType) {
		if err := s.SuppressPlant(old.ClientID, SuppressCanary, old.DecoyType, old.Name); err != nil {
			return nil, err
		}
	}
	if err := s.UnsuppressPlant(in.ClientID, SuppressCanary, in.DecoyType, in.Name); err != nil {
		return nil, err
	}
	prev := strings.TrimSpace(previousValue)
	if prev != "" && prev != in.Value {
		if _, err := s.Exec(`DELETE FROM canaries WHERE value=? AND client_id=?`, prev, in.ClientID); err != nil {
			return nil, err
		}
	}
	now := time.Now().Unix()
	_, err = s.Exec(`INSERT INTO canaries(value, client_id, decoy_type, name, created_at)
		VALUES(?,?,?,?,?)
		ON CONFLICT(value) DO UPDATE SET client_id=excluded.client_id, decoy_type=excluded.decoy_type, name=excluded.name`,
		in.Value, in.ClientID, in.DecoyType, in.Name, now)
	if err != nil {
		return nil, err
	}
	return s.LookupCanary(in.Value)
}

func (s *Store) DeleteCanary(value string) error {
	cur, err := s.LookupCanary(value)
	if err != nil {
		return err
	}
	if err := s.SuppressPlant(cur.ClientID, SuppressCanary, cur.DecoyType, cur.Name); err != nil {
		return err
	}
	_, err = s.Exec(`DELETE FROM canaries WHERE value=?`, value)
	return err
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
