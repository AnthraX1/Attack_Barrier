package db

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"time"

	"github.com/AnthraX1/Attack_Barrier/internal/util"
)

// DecoyDef is a config-side decoy (type + path). YAML packs are Phase 2.
type DecoyDef struct {
	Type string
	Path string
}

type DecoyAssignment struct {
	ID        string `json:"id"`
	ClientID  string `json:"client_id"`
	DecoyType string `json:"decoy_type"`
	DecoyID   string `json:"decoy_id"`
	Path      string `json:"path"`
	CreatedAt int64  `json:"created_at"`
}

type PathDenyFunc func(path string) bool

// AssignmentID is HMAC(client key, decoy type). Same client always gets the same ID.
func AssignmentID(clientKey []byte, decoyType string) string {
	mac := hmac.New(sha256.New, clientKey)
	_, _ = mac.Write([]byte(decoyType))
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *Store) EnsureDecoys(client *Client, defs []DecoyDef, deny PathDenyFunc) ([]DecoyAssignment, error) {
	existing, err := s.ListAssignments(client.ID)
	if err != nil {
		return nil, err
	}
	have := make(map[string]DecoyAssignment, len(existing))
	for _, a := range existing {
		have[a.DecoyType] = a
	}
	now := time.Now().Unix()
	for _, def := range defs {
		if def.Type == "" {
			continue
		}
		if _, ok := have[def.Type]; ok {
			continue
		}
		p := def.Path
		if p == "" {
			p = GenerateDecoyPath(client.Seed, def.Type)
		}
		if deny != nil && deny(p) {
			continue
		}
		a := DecoyAssignment{
			ID:        util.NewID(),
			ClientID:  client.ID,
			DecoyType: def.Type,
			DecoyID:   AssignmentID(client.Seed, def.Type),
			Path:      p,
			CreatedAt: now,
		}
		_, err := s.Exec(`INSERT INTO decoy_assignments(id, client_id, decoy_type, decoy_id, path, created_at)
			VALUES(?,?,?,?,?,?)`, a.ID, a.ClientID, a.DecoyType, a.DecoyID, a.Path, a.CreatedAt)
		if err != nil {
			return nil, err
		}
	}
	return s.ListAssignments(client.ID)
}

func (s *Store) ListAssignments(clientID string) ([]DecoyAssignment, error) {
	rows, err := s.Query(`SELECT id, client_id, decoy_type, decoy_id, path, created_at
		FROM decoy_assignments WHERE client_id=? ORDER BY decoy_type`, clientID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DecoyAssignment
	for rows.Next() {
		var a DecoyAssignment
		if err := rows.Scan(&a.ID, &a.ClientID, &a.DecoyType, &a.DecoyID, &a.Path, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) LookupDecoyPath(clientID, reqPath string) (*DecoyAssignment, error) {
	a := &DecoyAssignment{}
	err := s.QueryRow(`SELECT id, client_id, decoy_type, decoy_id, path, created_at
		FROM decoy_assignments WHERE client_id=? AND path=?`, clientID, reqPath).
		Scan(&a.ID, &a.ClientID, &a.DecoyType, &a.DecoyID, &a.Path, &a.CreatedAt)
	if err != nil {
		return nil, err
	}
	return a, nil
}

func GenerateDecoyPath(seed []byte, decoyType string) string {
	sum := pathHMAC(seed, decoyType)
	prefixes := []string{"/internal/export", "/internal/cache", "/internal/maps"}
	prefix := prefixes[int(sum[0])%len(prefixes)]
	year := 2020 + int(sum[2])%6
	ticket := 10000 + int(binary16(sum[3], sum[4]))%90000
	hash := hex.EncodeToString(sum[5:8])
	switch decoyType {
	case "git", "git-exposure":
		return "/.git/HEAD"
	case "env", "env-secrets":
		return "/.env"
	case "packed-js":
		return "/internal/bundle/app.min.js"
	case "source-map":
		return "/internal/sourcemaps/app.min.js.map"
	}
	switch int(sum[1]) % 4 {
	case 0:
		return fmt.Sprintf("%s/internal/reports?id=RPT-%d-%d", prefix, year, ticket)
	case 1:
		return path.Join(prefix, ".cache", "config.old")
	case 2:
		return fmt.Sprintf("%s/build/app.%s.js.map", prefix, hash)
	default:
		return fmt.Sprintf("%s/internal/export?job=%s", prefix, hash)
	}
}

func pathHMAC(seed []byte, name string) []byte {
	mac := hmac.New(sha256.New, seed)
	_, _ = mac.Write([]byte(name))
	return mac.Sum(nil)
}

func binary16(a, b byte) int {
	return int(a)<<8 | int(b)
}
