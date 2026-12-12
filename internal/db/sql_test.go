package db

import (
	"strings"
	"testing"
)

func TestNormalizeDriver(t *testing.T) {
	got, err := NormalizeDriver("", "")
	if err != nil || got != DriverSQLite {
		t.Fatalf("default %s %v", got, err)
	}
	got, err = NormalizeDriver("", "postgres://localhost/db")
	if err != nil || got != DriverPostgres {
		t.Fatalf("url implies postgres %s %v", got, err)
	}
	got, err = NormalizeDriver("sqlite", "postgres://localhost/db")
	if err != nil || got != DriverSQLite {
		t.Fatalf("explicit sqlite %s %v", got, err)
	}
	got, err = NormalizeDriver("postgresql", "postgres://localhost/db")
	if err != nil || got != DriverPostgres {
		t.Fatalf("postgresql alias %s %v", got, err)
	}
	if _, err := NormalizeDriver("mysql", ""); err == nil {
		t.Fatal("mysql must be rejected")
	}
}

func TestRebindPostgres(t *testing.T) {
	got := rebindPostgres(`SELECT a FROM t WHERE x=? AND y=?`)
	if got != `SELECT a FROM t WHERE x=$1 AND y=$2` {
		t.Fatalf("got %s", got)
	}
	if rebindPostgres(`SELECT 1`) != `SELECT 1` {
		t.Fatal("no placeholders")
	}
}

func TestRedactURL(t *testing.T) {
	got := redactURL("postgres://ab:secret@localhost:5432/db?sslmode=disable")
	if got != "postgres://ab:***@localhost:5432/db?sslmode=disable" {
		t.Fatalf("got %s", got)
	}
	plain := "postgres://localhost:5432/db"
	if redactURL(plain) != plain {
		t.Fatal("no password should be unchanged")
	}
}

func TestOpenWithPostgresRequiresURL(t *testing.T) {
	_, err := OpenWith(Options{DataDir: t.TempDir(), Driver: DriverPostgres})
	if err == nil {
		t.Fatal("expected url error")
	}
}

func TestDialectSchemaPostgres(t *testing.T) {
	s := dialectSchema(DriverPostgres)
	if !strings.Contains(s, "BYTEA") || !strings.Contains(s, "BIGINT") {
		t.Fatal("postgres schema missing BYTEA/BIGINT")
	}
	if strings.Contains(s, "BLOB") {
		t.Fatal("postgres schema still has BLOB")
	}
}
