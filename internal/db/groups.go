package db

import (
	"database/sql"
	"errors"
	"time"

	"github.com/AnthraX1/Attack_Barrier/internal/util"
)

type Group struct {
	ID         string
	Token      string
	Stage      string
	Mode       string
	TripReason string
	CreatedAt  int64
	UpdatedAt  int64
}

type StageEvent struct {
	ID        string
	GroupID   string
	Stage     string
	Reason    string
	CreatedAt int64
}

func (s *Store) JoinGroupByToken(token, ip string) (*Group, error) {
	if token == "" {
		return nil, sql.ErrNoRows
	}
	g, err := s.GetGroupByToken(token)
	if errors.Is(err, sql.ErrNoRows) {
		g, err = s.createGroup(token)
	}
	if err != nil {
		return nil, err
	}
	if ip != "" {
		_, _ = s.Exec(`INSERT INTO trips(id, client_id, group_id, decoy_type, ip, path, created_at)
			SELECT ?, NULL, ?, 'group-join', ?, '', ? WHERE NOT EXISTS (
				SELECT 1 FROM trips WHERE group_id=? AND ip=? AND decoy_type='group-join'
			)`, util.NewID(), g.ID, ip, time.Now().Unix(), g.ID, ip)
	}
	return g, nil
}

func (s *Store) GetGroupByToken(token string) (*Group, error) {
	return s.scanGroup(s.QueryRow(`SELECT id, token, stage, mode, COALESCE(trip_reason,''), created_at, updated_at FROM groups WHERE token=?`, token))
}

func (s *Store) GetGroup(id string) (*Group, error) {
	return s.scanGroup(s.QueryRow(`SELECT id, token, stage, mode, COALESCE(trip_reason,''), created_at, updated_at FROM groups WHERE id=?`, id))
}

func (s *Store) createGroup(token string) (*Group, error) {
	now := time.Now().Unix()
	g := &Group{
		ID:        util.NewID(),
		Token:     token,
		Stage:     "observe",
		Mode:      "pass-through",
		CreatedAt: now,
		UpdatedAt: now,
	}
	_, err := s.Exec(`INSERT INTO groups(id, token, stage, mode, created_at, updated_at) VALUES(?,?,?,?,?,?)`,
		g.ID, g.Token, g.Stage, g.Mode, g.CreatedAt, g.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return g, nil
}

func (s *Store) scanGroup(row *sql.Row) (*Group, error) {
	g := &Group{}
	err := row.Scan(&g.ID, &g.Token, &g.Stage, &g.Mode, &g.TripReason, &g.CreatedAt, &g.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if g.Mode == "" {
		g.Mode = "pass-through"
	}
	return g, nil
}

func (s *Store) ListGroups() ([]Group, error) {
	rows, err := s.Query(`SELECT id, token, stage, mode, COALESCE(trip_reason,''), created_at, updated_at FROM groups ORDER BY updated_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Group
	for rows.Next() {
		var g Group
		if err := rows.Scan(&g.ID, &g.Token, &g.Stage, &g.Mode, &g.TripReason, &g.CreatedAt, &g.UpdatedAt); err != nil {
			return nil, err
		}
		if g.Mode == "" {
			g.Mode = "pass-through"
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *Store) ListGroupIPs(groupID string) ([]string, error) {
	rows, err := s.Query(`SELECT DISTINCT ip FROM trips WHERE group_id=? AND ip IS NOT NULL AND ip != '' ORDER BY ip`, groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ips []string
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			return nil, err
		}
		ips = append(ips, ip)
	}
	return ips, rows.Err()
}

func (s *Store) RecordStageEvent(groupID, stage, reason string) error {
	now := time.Now().Unix()
	_, err := s.Exec(`INSERT INTO stages(id, group_id, stage, reason, created_at) VALUES(?,?,?,?,?)`,
		util.NewID(), groupID, stage, reason, now)
	if err != nil {
		return err
	}
	_, err = s.Exec(`UPDATE groups SET stage=?, updated_at=? WHERE id=?`, stage, now, groupID)
	return err
}

func (s *Store) SetGroupMode(groupID, modeName, reason string) error {
	now := time.Now().Unix()
	_, err := s.Exec(`UPDATE groups SET mode=?, trip_reason=?, updated_at=? WHERE id=?`,
		modeName, reason, now, groupID)
	return err
}

func (s *Store) SetTripReason(groupID, reason string) error {
	now := time.Now().Unix()
	_, err := s.Exec(`UPDATE groups SET trip_reason=?, updated_at=? WHERE id=?`, reason, now, groupID)
	return err
}

func (s *Store) ListStageEvents(groupID string) ([]StageEvent, error) {
	rows, err := s.Query(`SELECT id, group_id, stage, reason, created_at FROM stages WHERE group_id=? ORDER BY created_at`, groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StageEvent
	for rows.Next() {
		var e StageEvent
		if err := rows.Scan(&e.ID, &e.GroupID, &e.Stage, &e.Reason, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
