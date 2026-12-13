package db

import (
	"strings"
	"time"
)

const (
	OperatorClientID = "operator"
	ssrfCanaryType   = "ssrf"

	canaryNameRole      = "iam_role"
	canaryNameAccessKey = "access_key_id"
	canaryNameSecret    = "secret_access_key"
	canaryNameToken     = "session_token"

	legacySettingSSRFRole      = "ssrf_iam_role"
	legacySettingSSRFAccessKey = "ssrf_access_key_id"
	legacySettingSSRFSecret    = "ssrf_secret_access_key"
	legacySettingSSRFToken     = "ssrf_session_token"
)

// SSRFCanary is optional operator-planted AWS instance-profile bait
// stored as rows in canaries (client_id=operator, decoy_type=ssrf).
type SSRFCanary struct {
	Role            string `json:"role"`
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	SessionToken    string `json:"session_token"`
}

func (c SSRFCanary) Empty() bool {
	return strings.TrimSpace(c.AccessKeyID) == "" &&
		strings.TrimSpace(c.SecretAccessKey) == "" &&
		strings.TrimSpace(c.SessionToken) == ""
}

func (c SSRFCanary) Overlay() map[string]string {
	out := map[string]string{}
	if v := strings.TrimSpace(c.AccessKeyID); v != "" {
		out[canaryNameAccessKey] = v
	}
	if v := strings.TrimSpace(c.SecretAccessKey); v != "" {
		out[canaryNameSecret] = v
	}
	if v := strings.TrimSpace(c.SessionToken); v != "" {
		out[canaryNameToken] = v
	}
	if v := strings.TrimSpace(c.Role); v != "" {
		out[canaryNameRole] = v
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (c SSRFCanary) WatchValues() []string {
	var out []string
	for _, v := range []string{c.AccessKeyID, c.SecretAccessKey, c.SessionToken} {
		v = strings.TrimSpace(v)
		if len(v) >= 16 {
			out = append(out, v)
		}
	}
	return out
}

func (s *Store) GetSSRFCanary() (SSRFCanary, error) {
	var out SSRFCanary
	if s == nil {
		return out, nil
	}
	rows, err := s.Query(`SELECT name, value FROM canaries WHERE client_id=? AND decoy_type=?`,
		OperatorClientID, ssrfCanaryType)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var name, value string
		if err := rows.Scan(&name, &value); err != nil {
			return out, err
		}
		switch name {
		case canaryNameRole:
			out.Role = value
		case canaryNameAccessKey:
			out.AccessKeyID = value
		case canaryNameSecret:
			out.SecretAccessKey = value
		case canaryNameToken:
			out.SessionToken = value
		}
	}
	return out, rows.Err()
}

func (s *Store) PutSSRFCanary(in SSRFCanary) error {
	if s == nil {
		return nil
	}
	in.Role = strings.TrimSpace(in.Role)
	in.AccessKeyID = strings.TrimSpace(in.AccessKeyID)
	in.SecretAccessKey = strings.TrimSpace(in.SecretAccessKey)
	in.SessionToken = strings.TrimSpace(in.SessionToken)
	if err := s.ensureOperatorClient(); err != nil {
		return err
	}
	if _, err := s.Exec(`DELETE FROM canaries WHERE client_id=? AND decoy_type=?`,
		OperatorClientID, ssrfCanaryType); err != nil {
		return err
	}
	if in.Empty() && in.Role == "" {
		return nil
	}
	now := time.Now().Unix()
	defs := []CanaryDef{
		{Value: in.Role, DecoyType: ssrfCanaryType, Name: canaryNameRole},
		{Value: in.AccessKeyID, DecoyType: ssrfCanaryType, Name: canaryNameAccessKey},
		{Value: in.SecretAccessKey, DecoyType: ssrfCanaryType, Name: canaryNameSecret},
		{Value: in.SessionToken, DecoyType: ssrfCanaryType, Name: canaryNameToken},
	}
	for _, d := range defs {
		if d.Value == "" {
			continue
		}
		if _, err := s.Exec(`INSERT INTO canaries(value, client_id, decoy_type, name, created_at)
			VALUES(?,?,?,?,?)
			ON CONFLICT(value) DO UPDATE SET client_id=excluded.client_id, decoy_type=excluded.decoy_type, name=excluded.name`,
			d.Value, OperatorClientID, d.DecoyType, d.Name, now); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) ensureOperatorClient() error {
	if s == nil {
		return nil
	}
	now := time.Now().Unix()
	seed := make([]byte, 32)
	token := s.ClientToken(OperatorClientID)
	_, err := s.Exec(`INSERT INTO clients(id, cookie, ip, user_agent, seed, hmac_token, created_at, last_seen_at)
		VALUES(?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO NOTHING`,
		OperatorClientID, "operator-cookie", "", "operator", seed, token, now, now)
	return err
}

func (s *Store) migrateAWSCanaryFromSettings() error {
	if s == nil {
		return nil
	}
	cur, err := s.GetSSRFCanary()
	if err != nil {
		return err
	}
	if !cur.Empty() || cur.Role != "" {
		return s.deleteLegacySSRFSettings()
	}
	legacy := SSRFCanary{
		Role:            settingValue(s, legacySettingSSRFRole),
		AccessKeyID:     settingValue(s, legacySettingSSRFAccessKey),
		SecretAccessKey: settingValue(s, legacySettingSSRFSecret),
		SessionToken:    settingValue(s, legacySettingSSRFToken),
	}
	if legacy.Empty() && legacy.Role == "" {
		return nil
	}
	if err := s.PutSSRFCanary(legacy); err != nil {
		return err
	}
	return s.deleteLegacySSRFSettings()
}

func (s *Store) migrateAWSCanaryIntoCanaries() error {
	ok, err := s.tableExists("aws_canaries")
	if err != nil || !ok {
		return err
	}
	cur, err := s.GetSSRFCanary()
	if err != nil {
		return err
	}
	if cur.Empty() && cur.Role == "" {
		var legacy SSRFCanary
		err := s.QueryRow(`SELECT role, access_key_id, secret_access_key, session_token FROM aws_canaries WHERE id=?`, "default").
			Scan(&legacy.Role, &legacy.AccessKeyID, &legacy.SecretAccessKey, &legacy.SessionToken)
		if err == nil && (!legacy.Empty() || legacy.Role != "") {
			if err := s.PutSSRFCanary(legacy); err != nil {
				return err
			}
		}
	}
	_, err = s.Exec(`DROP TABLE IF EXISTS aws_canaries`)
	return err
}

func settingValue(s *Store, key string) string {
	if s == nil {
		return ""
	}
	var v string
	err := s.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&v)
	if err != nil {
		return ""
	}
	return v
}

func (s *Store) deleteLegacySSRFSettings() error {
	_, err := s.Exec(`DELETE FROM settings WHERE key IN (?,?,?,?)`,
		legacySettingSSRFRole, legacySettingSSRFAccessKey, legacySettingSSRFSecret, legacySettingSSRFToken)
	return err
}
