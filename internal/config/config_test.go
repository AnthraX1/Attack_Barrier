package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEnforceLoopback(t *testing.T) {
	got, err := EnforceLoopback("127.0.0.1:8081")
	if err != nil || got != "127.0.0.1:8081" {
		t.Fatalf("loopback: %q %v", got, err)
	}
	if _, err := EnforceLoopback("0.0.0.0:8081"); err == nil {
		t.Fatal("non-loopback must be rejected")
	}
	got, err = EnforceLoopback(":8081")
	if err != nil || got != "127.0.0.1:8081" {
		t.Fatalf("empty host should default to loopback: %q %v", got, err)
	}
}

func TestLoadConfigDefaults(t *testing.T) {
	t.Setenv("ATTACK_BARRIER_DATABASE_URL", "")
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("listen:\n  public: \":8080\"\n  admin: \"127.0.0.1:8081\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen.Admin != "127.0.0.1:8081" {
		t.Fatalf("admin %s", cfg.Listen.Admin)
	}
	if cfg.Identity.CookieName != "sid" {
		t.Fatalf("cookie %s", cfg.Identity.CookieName)
	}
	if cfg.SinkletsDir != "sinklets" {
		t.Fatalf("sinklets dir %s", cfg.SinkletsDir)
	}
	if cfg.Mode.Policy != "observe" || cfg.Mode.Default != "pass-through" {
		t.Fatalf("mode %+v", cfg.Mode)
	}
	if cfg.Mode.SignaturesFile != "signatures/deny.yaml" {
		t.Fatalf("signatures %s", cfg.Mode.SignaturesFile)
	}
	if cfg.Database.Driver != "sqlite" {
		t.Fatalf("database driver %s", cfg.Database.Driver)
	}
}

func TestLoadConfigIgnoresEmptyDatabaseURLEnv(t *testing.T) {
	t.Setenv("ATTACK_BARRIER_DATABASE_URL", "")
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("listen:\n  admin: \"127.0.0.1:8081\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Database.Driver != "sqlite" {
		t.Fatalf("empty env must stay sqlite, got %s", cfg.Database.Driver)
	}
}

func TestLoadDatabasePostgres(t *testing.T) {
	t.Setenv("ATTACK_BARRIER_DATABASE_URL", "")
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	body := `
listen:
  admin: "127.0.0.1:8081"
database:
  driver: postgres
  url: postgres://ab:secret@127.0.0.1:5432/attack_barrier?sslmode=disable
`
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Database.Driver != "postgres" {
		t.Fatalf("driver %s", cfg.Database.Driver)
	}
	if cfg.DatabaseOptions().URL == "" {
		t.Fatal("url")
	}
}

func TestLoadDatabasePostgresRequiresURL(t *testing.T) {
	t.Setenv("ATTACK_BARRIER_DATABASE_URL", "")
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("listen:\n  admin: \"127.0.0.1:8081\"\ndatabase:\n  driver: postgres\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("expected missing url error")
	}
}

func TestLoadDatabaseURLEnv(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("listen:\n  admin: \"127.0.0.1:8081\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ATTACK_BARRIER_DATABASE_URL", "postgres://ab:secret@127.0.0.1:5432/attack_barrier")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Database.Driver != "postgres" || cfg.Database.URL == "" {
		t.Fatalf("env url should select postgres: %+v", cfg.Database)
	}
}

func TestLoadModePolicyAndIsolate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	body := `
listen:
  admin: "127.0.0.1:8081"
mode:
  policy: enforce
  default: pass-through
  after_trip: honeypot
  isolate_origin: http://127.0.0.1:9100
attack_mode_acknowledged: true
`
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Mode.Policy != "enforce" || cfg.Mode.AfterTrip != "honeypot" {
		t.Fatalf("mode %+v", cfg.Mode)
	}
	ctrl := cfg.ModeController()
	if ctrl.Observing() || ctrl.AfterTripMode() != "honeypot" {
		t.Fatal("controller")
	}
	if ctrl.IsolateURL() == nil {
		t.Fatal("isolate origin should parse")
	}
	if ctrl.AllowAttack("honeypot") {
		t.Fatal("honeypot is not isolate")
	}
}

func TestLoadConfigRejectsPublicAdmin(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("listen:\n  admin: \"0.0.0.0:8081\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("expected admin bind error")
	}
}

func TestLoadSitesDecoyPaths(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sites.yaml")
	body := `
sites:
  - hostname: app.example.local
    origin: http://127.0.0.1:9000
    decoys:
      - type: git
        path: /.git/HEAD
    decoy_paths:
      - /.env
    origin_route_denylist:
      - /healthz
`
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	sites, err := LoadSites(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(sites) != 1 {
		t.Fatalf("sites %d", len(sites))
	}
	s := sites[0]
	if !s.IsDecoyPath("/.git/HEAD") || !s.IsDecoyPath("/.env") {
		t.Fatal("decoy paths not recognized")
	}
	if s.IsDecoyPath("/") {
		t.Fatal("origin path marked decoy")
	}
	if s.IsDeniedOriginRoute("/healthz") && s.IsDecoyPath("/healthz") {
		t.Fatal("denylisted origin route must not be a decoy")
	}
	if LookupSite(sites, "app.example.local:443").Hostname != "app.example.local" {
		t.Fatal("lookup failed")
	}
	if !s.IsDeniedOriginRoute("/healthz/ready") {
		t.Fatal("denylist must cover child paths")
	}
	if !s.IsDeniedOriginRoute("/payments") || !s.IsDeniedOriginRoute("/payments/checkout") {
		t.Fatal("product trees must stay on origin")
	}
	if !s.IsDeniedOriginRoute("/console/login") || !s.IsDeniedOriginRoute("/api/v1/charge") {
		t.Fatal("console and api trees must stay on origin")
	}
	if s.IsDeniedOriginRoute("/internal/repo-export") || s.IsDeniedOriginRoute("/.git/HEAD") {
		t.Fatal("decoy paths must not be origin-protected")
	}
	if !AlwaysIntercept("/.git/HEAD") || !AlwaysIntercept("/.env") || !AlwaysIntercept("/.aws/config") {
		t.Fatal("sealed exposure paths must always intercept")
	}
	if AlwaysIntercept("/internal/celery") || AlwaysIntercept("/payments") {
		t.Fatal("non-sealed paths must observe origin")
	}
	if s.IsDeniedOriginRoute("/payments-old") {
		t.Fatal("protect must not prefix-match sibling names")
	}
}
