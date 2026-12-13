package db

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type MigrateResult struct {
	Rows   int            `json:"rows"`
	Tables map[string]int `json:"tables"`
}

func (r MigrateResult) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "copied %d rows", r.Rows)
	for _, t := range migrateTables {
		fmt.Fprintf(&b, "\n  %s: %d", t.Name, r.Tables[t.Name])
	}
	return b.String()
}

var migrateTables = []struct {
	Name string
	Cols []string
	FK   []string
}{
	{"meta", []string{"key", "value"}, nil},
	{"clients", []string{"id", "cookie", "ip", "user_agent", "seed", "hmac_token", "created_at", "last_seen_at"}, nil},
	{"groups", []string{"id", "token", "stage", "mode", "trip_reason", "created_at", "updated_at"}, nil},
	{"decoy_assignments", []string{"id", "client_id", "decoy_type", "decoy_id", "path", "created_at"}, []string{"client_id"}},
	{"canaries", []string{"value", "client_id", "decoy_type", "name", "created_at"}, []string{"client_id"}},
	{"suppressed_plants", []string{"client_id", "kind", "decoy_type", "name", "created_at"}, nil},
	{"trips", []string{"id", "client_id", "group_id", "decoy_type", "ip", "path", "hostname", "method", "url", "http_log", "body_truncated", "created_at"}, []string{"client_id", "group_id"}},
	{"stages", []string{"id", "group_id", "stage", "reason", "created_at"}, []string{"group_id"}},
	{"settings", []string{"key", "value", "updated_at"}, nil},
	{"sites", []string{"hostname", "origin", "preserve_host", "inject_comments", "sinklet_ids", "origin_route_denylist", "decoys", "policy", "default_mode", "after_trip", "trip_threshold", "isolate_origin", "attack_mode_acknowledged", "created_at", "updated_at"}, nil},
	{"path_rewrites", []string{"hostname", "pack_id", "from_prefix", "to_prefix", "created_at", "updated_at"}, nil},
}

// MigrateSQLiteToPostgres copies the SQLite file in dataDir into postgresURL.
// hmac.key stays in dataDir; keep that file when switching the process to Postgres.
func MigrateSQLiteToPostgres(dataDir, postgresURL string) (MigrateResult, error) {
	var zero MigrateResult
	if strings.TrimSpace(postgresURL) == "" {
		return zero, fmt.Errorf("postgres url is required")
	}
	sqlitePath := filepath.Join(dataDir, "attack-barrier.db")
	if _, err := os.Stat(sqlitePath); err != nil {
		return zero, fmt.Errorf("sqlite source %s: %w", sqlitePath, err)
	}
	src, err := Open(dataDir)
	if err != nil {
		return zero, fmt.Errorf("open sqlite: %w", err)
	}
	defer src.Close()
	dst, err := OpenWith(Options{DataDir: dataDir, Driver: DriverPostgres, URL: postgresURL})
	if err != nil {
		return zero, fmt.Errorf("open postgres: %w", err)
	}
	defer dst.Close()
	return Migrate(src, dst)
}

// Migrate copies every operational table from src into dst.
// Existing destination rows with the same primary key are left unchanged.
func Migrate(src, dst *Store) (MigrateResult, error) {
	out := MigrateResult{Tables: map[string]int{}}
	if src == nil || dst == nil {
		return out, fmt.Errorf("src and dst stores are required")
	}
	tx, err := dst.sql.Begin()
	if err != nil {
		return out, err
	}
	defer func() { _ = tx.Rollback() }()

	for _, t := range migrateTables {
		n, err := copyTable(src, dst, tx, t.Name, t.Cols, t.FK)
		if err != nil {
			return out, fmt.Errorf("%s: %w", t.Name, err)
		}
		out.Tables[t.Name] = n
		out.Rows += n
	}
	if err := tx.Commit(); err != nil {
		return out, err
	}
	return out, nil
}

func copyTable(src, dst *Store, tx *sql.Tx, table string, cols, fk []string) (int, error) {
	selectSQL := "SELECT " + strings.Join(cols, ", ") + " FROM " + table
	rows, err := src.Query(selectSQL)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(cols)), ",")
	insertSQL := dst.rebind("INSERT INTO " + table + "(" + strings.Join(cols, ", ") + ") VALUES(" + placeholders + ") ON CONFLICT DO NOTHING")
	fkSet := map[string]struct{}{}
	for _, c := range fk {
		fkSet[c] = struct{}{}
	}

	n := 0
	for rows.Next() {
		raw := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range raw {
			ptrs[i] = &raw[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return n, err
		}
		args := make([]any, len(raw))
		for i, v := range raw {
			args[i] = cloneArg(v)
			if _, ok := fkSet[cols[i]]; ok {
				args[i] = emptyToNil(args[i])
			}
		}
		if _, err := tx.Exec(insertSQL, args...); err != nil {
			return n, err
		}
		n++
	}
	return n, rows.Err()
}

func cloneArg(v any) any {
	switch x := v.(type) {
	case []byte:
		b := make([]byte, len(x))
		copy(b, x)
		return b
	default:
		return v
	}
}

func emptyToNil(v any) any {
	switch x := v.(type) {
	case string:
		if x == "" {
			return nil
		}
	case []byte:
		if len(x) == 0 {
			return nil
		}
		return string(x)
	}
	return v
}
