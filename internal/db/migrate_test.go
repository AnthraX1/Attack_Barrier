package db

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMigrateSQLiteToSQLite(t *testing.T) {
	src := mustOpen(t)
	c, _, err := src.Identify("", "", "10.0.0.1", "migrate-ua")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := src.EnsureDecoys(c, []DecoyDef{{Type: "git", Path: "/.git/HEAD"}}, nil); err != nil {
		t.Fatal(err)
	}
	if err := src.EnsureCanaries(c.ID, []CanaryDef{{Value: "canary-1", DecoyType: "env", Name: "db_password"}}); err != nil {
		t.Fatal(err)
	}
	g, err := src.JoinGroupByToken(c.HMACToken, "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if err := src.RecordTrip(Trip{ClientID: c.ID, GroupID: g.ID, DecoyType: "git", IP: "10.0.0.1", Path: "/.git/HEAD", Hostname: "app.example.local"}); err != nil {
		t.Fatal(err)
	}
	if err := src.UpsertSiteConfig(SiteConfig{Hostname: "app.example.local", Origin: "http://127.0.0.1:9000", PreserveHost: true}); err != nil {
		t.Fatal(err)
	}
	if err := src.UpsertPathRewrite(PathRewrite{Hostname: "app.example.local", PackID: "pickled-backups", FromPrefix: "/internal/celery", ToPrefix: "/internal/celery-a3f2"}); err != nil {
		t.Fatal(err)
	}
	if err := src.PutSettings(Settings{Policy: "observe", DefaultMode: "pass-through", AfterTrip: "labyrinth", TripThreshold: 2, SinkletIDs: []string{"git", "env"}}); err != nil {
		t.Fatal(err)
	}
	if err := src.PutSSRFCanary(SSRFCanary{Role: "prod-worker", AccessKeyID: "AKIAIOSFODNN7EXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}); err != nil {
		t.Fatal(err)
	}

	dst := mustOpen(t)
	got, err := Migrate(src, dst)
	if err != nil {
		t.Fatal(err)
	}
	if got.Rows == 0 {
		t.Fatal("copied no rows")
	}
	if got.Tables["clients"] != 2 || got.Tables["trips"] < 1 || got.Tables["sites"] != 1 {
		t.Fatalf("tables %+v", got.Tables)
	}

	cloned, err := dst.GetClientByID(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cloned.HMACToken != c.HMACToken || string(cloned.Seed) != string(c.Seed) {
		t.Fatal("client seed/token not copied")
	}
	asg, err := dst.ListAssignments(c.ID)
	if err != nil || len(asg) != 1 || asg[0].Path != "/.git/HEAD" {
		t.Fatalf("assignments %+v %v", asg, err)
	}
	can, err := dst.LookupCanary("canary-1")
	if err != nil || can.ClientID != c.ID {
		t.Fatalf("canary %+v %v", can, err)
	}
	site, err := dst.GetSiteConfig("app.example.local")
	if err != nil || site.Origin != "http://127.0.0.1:9000" {
		t.Fatalf("site %+v %v", site, err)
	}
	rewrites, err := dst.ListPathRewrites("app.example.local")
	if err != nil || len(rewrites) != 1 || rewrites[0].ToPrefix != "/internal/celery-a3f2" {
		t.Fatalf("rewrites %+v %v", rewrites, err)
	}
	st, err := dst.GetSettings()
	if err != nil || st.TripThreshold != 2 || len(st.SinkletIDs) != 2 {
		t.Fatalf("settings %+v %v", st, err)
	}
	aws, err := dst.GetSSRFCanary()
	if err != nil || aws.AccessKeyID != "AKIAIOSFODNN7EXAMPLE" || aws.Role != "prod-worker" {
		t.Fatalf("aws canary %+v %v", aws, err)
	}

	again, err := Migrate(src, dst)
	if err != nil {
		t.Fatal(err)
	}
	if again.Tables["clients"] != 2 {
		t.Fatalf("rerun should still see source rows, got %+v", again.Tables)
	}
	counts, err := dst.Counts()
	if err != nil || counts.Clients != 2 {
		t.Fatalf("idempotent dest counts %+v %v", counts, err)
	}
}

func TestMigrateSQLiteToPostgresRequiresSource(t *testing.T) {
	dir := t.TempDir()
	_, err := MigrateSQLiteToPostgres(dir, "postgres://127.0.0.1:1/none")
	if err == nil {
		t.Fatal("expected missing sqlite error")
	}
}

func TestPostgresOptional(t *testing.T) {
	url := os.Getenv("ATTACK_BARRIER_TEST_POSTGRES_URL")
	if url == "" {
		t.Skip("set ATTACK_BARRIER_TEST_POSTGRES_URL to run")
	}
	src := mustOpen(t)
	c, _, err := src.Identify("", "", "10.9.8.7", "pg-ua")
	if err != nil {
		t.Fatal(err)
	}
	if err := src.RecordTrip(Trip{ClientID: c.ID, DecoyType: "git", Path: "/.git/HEAD"}); err != nil {
		t.Fatal(err)
	}
	dstDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dstDir, "hmac.key"), src.HMACKey(), 0600); err != nil {
		t.Fatal(err)
	}
	dst, err := OpenWith(Options{DataDir: dstDir, Driver: DriverPostgres, URL: url})
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	if dst.Driver() != DriverPostgres {
		t.Fatal(dst.Driver())
	}
	if _, err := Migrate(src, dst); err != nil {
		t.Fatal(err)
	}
	got, err := dst.GetClientByID(c.ID)
	if err != nil || got.HMACToken != c.HMACToken {
		t.Fatalf("postgres client %+v %v", got, err)
	}
}
