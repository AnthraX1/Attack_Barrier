package db

import (
	"database/sql"
	"errors"
	"time"

	"github.com/AnthraX1/Attack_Barrier/internal/util"
)

type Client struct {
	ID         string
	Cookie     string
	IP         string
	UserAgent  string
	Seed       []byte
	HMACToken  string
	CreatedAt  int64
	LastSeenAt int64
}

// Identify resolves a client. Order: identity cookie, HMAC token from a
// decoy URL (groups different IPs), then IP+User-Agent fallback, else create.
func (s *Store) Identify(cookie, token, ip, ua string) (*Client, bool, error) {
	if cookie != "" {
		c, err := s.GetClientByCookie(cookie)
		if err == nil {
			s.touch(c, ip, ua)
			s.joinQuiet(c, token, ip)
			return c, false, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, false, err
		}
	}
	if token != "" {
		c, err := s.GetClientByToken(token)
		if err == nil {
			s.touch(c, ip, ua)
			s.joinQuiet(c, token, ip)
			return c, false, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, false, err
		}
	}
	if ip != "" && ua != "" {
		c, err := s.GetClientByIPUA(ip, ua)
		if err == nil {
			s.touch(c, ip, ua)
			s.joinQuiet(c, token, ip)
			return c, false, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, false, err
		}
	}
	c, err := s.createClient(ip, ua)
	if err != nil {
		return nil, false, err
	}
	s.joinQuiet(c, token, ip)
	return c, true, nil
}

func (s *Store) touch(c *Client, ip, ua string) {
	now := time.Now().Unix()
	_, _ = s.Exec(`UPDATE clients SET ip=?, user_agent=?, last_seen_at=? WHERE id=?`, ip, ua, now, c.ID)
	c.IP = ip
	c.UserAgent = ua
	c.LastSeenAt = now
}

func (s *Store) joinQuiet(c *Client, token, ip string) {
	if c == nil {
		return
	}
	tok := token
	if tok == "" {
		tok = c.HMACToken
	}
	_, _ = s.JoinGroupByToken(tok, ip)
}

func (s *Store) GetClientByCookie(cookie string) (*Client, error) {
	return s.scanClient(s.QueryRow(`SELECT id, cookie, ip, user_agent, seed, hmac_token, created_at, last_seen_at
		FROM clients WHERE cookie=?`, cookie))
}

func (s *Store) GetClientByID(id string) (*Client, error) {
	return s.scanClient(s.QueryRow(`SELECT id, cookie, ip, user_agent, seed, hmac_token, created_at, last_seen_at
		FROM clients WHERE id=?`, id))
}

func (s *Store) GetClientByToken(token string) (*Client, error) {
	return s.scanClient(s.QueryRow(`SELECT id, cookie, ip, user_agent, seed, hmac_token, created_at, last_seen_at
		FROM clients WHERE hmac_token=?`, token))
}

func (s *Store) GetClientByIPUA(ip, ua string) (*Client, error) {
	return s.scanClient(s.QueryRow(`SELECT id, cookie, ip, user_agent, seed, hmac_token, created_at, last_seen_at
		FROM clients WHERE ip=? AND user_agent=? ORDER BY created_at LIMIT 1`, ip, ua))
}

func (s *Store) createClient(ip, ua string) (*Client, error) {
	now := time.Now().Unix()
	c := &Client{
		ID:         util.NewID(),
		Cookie:     util.NewID() + util.NewID(),
		IP:         ip,
		UserAgent:  ua,
		Seed:       util.NewSeed(32),
		CreatedAt:  now,
		LastSeenAt: now,
	}
	c.HMACToken = s.ClientToken(c.ID)
	_, err := s.Exec(`INSERT INTO clients(id, cookie, ip, user_agent, seed, hmac_token, created_at, last_seen_at)
		VALUES(?,?,?,?,?,?,?,?)`,
		c.ID, c.Cookie, c.IP, c.UserAgent, c.Seed, c.HMACToken, c.CreatedAt, c.LastSeenAt)
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (s *Store) scanClient(row *sql.Row) (*Client, error) {
	c := &Client{}
	err := row.Scan(&c.ID, &c.Cookie, &c.IP, &c.UserAgent, &c.Seed, &c.HMACToken, &c.CreatedAt, &c.LastSeenAt)
	if err != nil {
		return nil, err
	}
	return c, nil
}
