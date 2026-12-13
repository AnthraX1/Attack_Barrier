package db

import "time"

const (
	SuppressDecoy  = "decoy"
	SuppressCanary = "canary"
)

func (s *Store) SuppressPlant(clientID, kind, decoyType, name string) error {
	if s == nil || clientID == "" || kind == "" || decoyType == "" {
		return nil
	}
	_, err := s.Exec(`INSERT INTO suppressed_plants(client_id, kind, decoy_type, name, created_at)
		VALUES(?,?,?,?,?) ON CONFLICT(client_id, kind, decoy_type, name) DO NOTHING`,
		clientID, kind, decoyType, name, time.Now().Unix())
	return err
}

func (s *Store) UnsuppressPlant(clientID, kind, decoyType, name string) error {
	if s == nil {
		return nil
	}
	_, err := s.Exec(`DELETE FROM suppressed_plants WHERE client_id=? AND kind=? AND decoy_type=? AND name=?`,
		clientID, kind, decoyType, name)
	return err
}

func (s *Store) suppressedSet(clientID, kind string) (map[string]struct{}, error) {
	out := map[string]struct{}{}
	if s == nil || clientID == "" {
		return out, nil
	}
	rows, err := s.Query(`SELECT decoy_type, name FROM suppressed_plants WHERE client_id=? AND kind=?`, clientID, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var typ, name string
		if err := rows.Scan(&typ, &name); err != nil {
			return nil, err
		}
		out[typ+"\x00"+name] = struct{}{}
	}
	return out, rows.Err()
}

func suppressedKey(decoyType, name string) string {
	return decoyType + "\x00" + name
}
