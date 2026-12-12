package db

import (
	"database/sql"
	"strconv"
	"strings"
)

const (
	DriverSQLite   = "sqlite"
	DriverPostgres = "postgres"
)

func (s *Store) Driver() string {
	if s == nil || s.driver == "" {
		return DriverSQLite
	}
	return s.driver
}

func (s *Store) Exec(q string, args ...any) (sql.Result, error) {
	return s.sql.Exec(s.rebind(q), args...)
}

func (s *Store) Query(q string, args ...any) (*sql.Rows, error) {
	return s.sql.Query(s.rebind(q), args...)
}

func (s *Store) QueryRow(q string, args ...any) *sql.Row {
	return s.sql.QueryRow(s.rebind(q), args...)
}

func (s *Store) rebind(q string) string {
	if s == nil || s.driver != DriverPostgres {
		return q
	}
	return rebindPostgres(q)
}

func rebindPostgres(q string) string {
	var b strings.Builder
	b.Grow(len(q) + 8)
	n := 0
	for i := 0; i < len(q); i++ {
		if q[i] == '?' {
			n++
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(n))
			continue
		}
		b.WriteByte(q[i])
	}
	return b.String()
}

func dialectSchema(driver string) string {
	s := schema
	if driver == DriverPostgres {
		s = strings.ReplaceAll(s, "BLOB", "BYTEA")
		s = strings.ReplaceAll(s, "INTEGER", "BIGINT")
	}
	return s
}

func execScript(sqldb *sql.DB, script string) error {
	for _, stmt := range strings.Split(script, ";") {
		stmt = strings.TrimSpace(stmt)
		if stmt == "" {
			continue
		}
		if _, err := sqldb.Exec(stmt); err != nil {
			return err
		}
	}
	return nil
}

func dialectColumnDecl(driver, decl string) string {
	if driver != DriverPostgres {
		return decl
	}
	return strings.ReplaceAll(decl, "INTEGER", "BIGINT")
}
