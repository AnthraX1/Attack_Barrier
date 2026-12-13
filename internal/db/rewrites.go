package db

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"time"

	"github.com/AnthraX1/Attack_Barrier/internal/sinklet"
)

type PathRewrite struct {
	Hostname   string
	PackID     string
	FromPrefix string
	ToPrefix   string
}

func (s *Store) ListPathRewrites(hostname string) ([]PathRewrite, error) {
	if s == nil {
		return nil, nil
	}
	rows, err := s.Query(`SELECT hostname, pack_id, from_prefix, to_prefix
		FROM path_rewrites WHERE hostname=? ORDER BY pack_id, from_prefix`, hostname)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PathRewrite
	for rows.Next() {
		var r PathRewrite
		if err := rows.Scan(&r.Hostname, &r.PackID, &r.FromPrefix, &r.ToPrefix); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) DeletePathRewrites(hostname string) error {
	if s == nil {
		return nil
	}
	_, err := s.Exec(`DELETE FROM path_rewrites WHERE hostname=?`, strings.ToLower(strings.TrimSpace(hostname)))
	return err
}

func (s *Store) DeletePackRewrite(hostname, packID string, froms ...string) error {
	if s == nil || hostname == "" || packID == "" {
		return nil
	}
	for _, from := range froms {
		from = strings.TrimSpace(from)
		if from == "" {
			continue
		}
		if _, err := s.Exec(`DELETE FROM path_rewrites WHERE hostname=? AND pack_id=? AND from_prefix=?`,
			hostname, packID, from); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) UpsertPathRewrite(r PathRewrite) error {
	if s == nil {
		return nil
	}
	now := time.Now().Unix()
	_, err := s.Exec(`INSERT INTO path_rewrites(hostname, pack_id, from_prefix, to_prefix, created_at, updated_at)
		VALUES(?,?,?,?,?,?)
		ON CONFLICT(hostname, pack_id, from_prefix) DO UPDATE SET
			to_prefix=excluded.to_prefix, updated_at=excluded.updated_at`,
		r.Hostname, r.PackID, r.FromPrefix, r.ToPrefix, now, now)
	return err
}

func (s *Store) RewriteAssignmentPaths(decoyType, from, to string) error {
	if s == nil || decoyType == "" || from == "" || to == "" || from == to {
		return nil
	}
	from = strings.TrimSuffix(from, "/")
	to = strings.TrimSuffix(to, "/")
	_, err := s.Exec(`UPDATE decoy_assignments SET path = CASE
		WHEN path = ? THEN ?
		WHEN path LIKE ? ESCAPE '\' THEN ? || substr(path, ?)
		ELSE path END
		WHERE decoy_type=?`, from, to, likePrefix(from), to, len(from)+1, decoyType)
	return err
}

func likePrefix(prefix string) string {
	esc := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(prefix)
	return esc + "/%"
}

func RewriteSetFrom(rows []PathRewrite) sinklet.RewriteSet {
	out := make(sinklet.RewriteSet, 0, len(rows))
	for _, r := range rows {
		out = append(out, sinklet.PrefixMap{PackID: r.PackID, From: r.FromPrefix, To: r.ToPrefix})
	}
	return out
}

func NextRewritePrefix(from, hostname, packID string, n int) string {
	from = strings.TrimSuffix(from, "/")
	if from == "" || from == "/" {
		from = "/internal/export"
	}
	mac := hmac.New(sha256.New, []byte(hostname+"|"+packID+"|"+from))
	_, _ = mac.Write([]byte(strconv.Itoa(n)))
	sum := hex.EncodeToString(mac.Sum(nil)[:3])
	return from + "-" + sum
}
