package db

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/AnthraX1/Attack_Barrier/internal/util"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

type Store struct {
	sql     *sql.DB
	hmacKey []byte
	path    string
	driver  string
}

type Options struct {
	DataDir string
	Driver  string
	URL     string
}

func Open(dataDir string) (*Store, error) {
	return OpenWith(Options{DataDir: dataDir, Driver: DriverSQLite})
}

func OpenWith(opt Options) (*Store, error) {
	driver, err := NormalizeDriver(opt.Driver, opt.URL)
	if err != nil {
		return nil, err
	}
	if opt.DataDir == "" {
		return nil, fmt.Errorf("data dir is required")
	}
	if err := util.EnsureDir(opt.DataDir); err != nil {
		return nil, err
	}

	var sqldb *sql.DB
	var path string
	switch driver {
	case DriverPostgres:
		if strings.TrimSpace(opt.URL) == "" {
			return nil, fmt.Errorf("database.url is required for postgres")
		}
		sqldb, err = sql.Open("pgx", opt.URL)
		if err != nil {
			return nil, err
		}
		sqldb.SetMaxOpenConns(25)
		sqldb.SetMaxIdleConns(5)
		sqldb.SetConnMaxLifetime(time.Hour)
		path = redactURL(opt.URL)
	default:
		path = filepath.Join(opt.DataDir, "attack-barrier.db")
		f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, util.FileMode)
		if err != nil {
			return nil, err
		}
		_ = f.Close()
		if err := util.EnsureFileMode(path); err != nil {
			return nil, err
		}
		dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)", path)
		sqldb, err = sql.Open("sqlite", dsn)
		if err != nil {
			return nil, err
		}
		sqldb.SetMaxOpenConns(1)
	}

	if err := sqldb.Ping(); err != nil {
		_ = sqldb.Close()
		return nil, fmt.Errorf("db ping: %w", err)
	}
	if err := execScript(sqldb, dialectSchema(driver)); err != nil {
		_ = sqldb.Close()
		return nil, fmt.Errorf("schema: %w", err)
	}
	if driver == DriverSQLite {
		if err := util.EnsureFileMode(path); err != nil {
			_ = sqldb.Close()
			return nil, err
		}
	}

	key, err := loadOrCreateHMACKey(opt.DataDir)
	if err != nil {
		_ = sqldb.Close()
		return nil, err
	}

	s := &Store{sql: sqldb, hmacKey: key, path: path, driver: driver}
	if err := s.migrate(); err != nil {
		_ = sqldb.Close()
		return nil, err
	}
	if err := s.setMeta("schema_version", "9"); err != nil {
		_ = sqldb.Close()
		return nil, err
	}
	return s, nil
}

func NormalizeDriver(driver, url string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(driver))
	switch d {
	case "", "sqlite", "sqlite3":
		if d == "" && strings.TrimSpace(url) != "" {
			return DriverPostgres, nil
		}
		return DriverSQLite, nil
	case "postgres", "postgresql", "pgx":
		return DriverPostgres, nil
	default:
		return "", fmt.Errorf("database.driver %q (sqlite or postgres)", driver)
	}
}

func (s *Store) migrate() error {
	if err := s.ensureColumn("groups", "mode", "TEXT NOT NULL DEFAULT 'pass-through'"); err != nil {
		return err
	}
	if err := s.ensureColumn("groups", "trip_reason", "TEXT"); err != nil {
		return err
	}
	for _, col := range [][2]string{
		{"hostname", "TEXT"},
		{"method", "TEXT"},
		{"url", "TEXT"},
		{"http_log", "TEXT"},
		{"body_truncated", "INTEGER NOT NULL DEFAULT 0"},
	} {
		if err := s.ensureColumn("trips", col[0], col[1]); err != nil {
			return err
		}
	}
	if err := s.migrateAWSCanaryFromSettings(); err != nil {
		return err
	}
	return s.migrateAWSCanaryIntoCanaries()
}

func (s *Store) ensureColumn(table, name, decl string) error {
	ok, err := s.columnExists(table, name)
	if err != nil {
		return err
	}
	if ok {
		return nil
	}
	_, err = s.Exec("ALTER TABLE " + table + " ADD COLUMN " + name + " " + dialectColumnDecl(s.driver, decl))
	return err
}

func (s *Store) columnExists(table, name string) (bool, error) {
	if s.driver == DriverPostgres {
		var n int
		err := s.QueryRow(`SELECT COUNT(*) FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name = ? AND column_name = ?`, table, name).Scan(&n)
		return n > 0, err
	}
	rows, err := s.sql.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var col, ctype string
		var notnull, pk int
		var dflt any
		if err := rows.Scan(&cid, &col, &ctype, &notnull, &dflt, &pk); err != nil {
			return false, err
		}
		if col == name {
			return true, rows.Err()
		}
	}
	return false, rows.Err()
}

func (s *Store) tableExists(name string) (bool, error) {
	if s == nil {
		return false, nil
	}
	if s.driver == DriverPostgres {
		var n int
		err := s.QueryRow(`SELECT COUNT(*) FROM information_schema.tables
			WHERE table_schema = current_schema() AND table_name = ?`, name).Scan(&n)
		return n > 0, err
	}
	var n int
	err := s.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&n)
	return n > 0, err
}

func (s *Store) Close() error {
	if s == nil || s.sql == nil {
		return nil
	}
	return s.sql.Close()
}

func (s *Store) Path() string {
	return s.path
}

func (s *Store) HMACKey() []byte {
	return s.hmacKey
}

func (s *Store) setMeta(key, value string) error {
	_, err := s.Exec(`INSERT INTO meta(key, value) VALUES(?, ?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

func loadOrCreateHMACKey(dataDir string) ([]byte, error) {
	path := filepath.Join(dataDir, "hmac.key")
	if b, err := os.ReadFile(path); err == nil {
		_ = util.EnsureFileMode(path)
		if len(b) < 32 {
			return nil, fmt.Errorf("hmac.key too short")
		}
		return b, nil
	}
	key := util.NewSeed(32)
	if err := util.WriteFile0600(path, key); err != nil {
		return nil, err
	}
	return key, nil
}

func redactURL(raw string) string {
	u := raw
	if i := strings.Index(u, "://"); i >= 0 {
		rest := u[i+3:]
		if at := strings.LastIndex(rest, "@"); at >= 0 {
			user := rest[:at]
			if colon := strings.Index(user, ":"); colon >= 0 {
				user = user[:colon] + ":***"
			}
			return u[:i+3] + user + "@" + rest[at+1:]
		}
	}
	return raw
}
