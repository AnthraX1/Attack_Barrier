package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AnthraX1/Attack_Barrier/internal/config"
	"github.com/AnthraX1/Attack_Barrier/internal/db"
	"github.com/AnthraX1/Attack_Barrier/internal/mode"
)

func TestEnsureCredHashOnlyAndOnce(t *testing.T) {
	dir := t.TempDir()
	c1, err := EnsureCred(dir)
	if err != nil {
		t.Fatal(err)
	}
	if c1.PasswordOnce == "" || c1.PasswordHash == "" {
		t.Fatal("first start must return password and hash")
	}
	path := filepath.Join(dir, credFileName)
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0600 {
		t.Fatalf("cred mode %o", st.Mode().Perm())
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := string(body)
	if strings.Contains(s, c1.PasswordOnce) {
		t.Fatal("plaintext password stored")
	}
	if !strings.Contains(s, "password_hash=") {
		t.Fatal("missing password_hash")
	}
	if strings.Contains(s, "\npassword=") {
		t.Fatal("plaintext password= field")
	}
	c2, err := EnsureCred(dir)
	if err != nil {
		t.Fatal(err)
	}
	if c2.PasswordOnce != "" {
		t.Fatal("second start must not return plaintext password")
	}
	if c2.PasswordHash != c1.PasswordHash {
		t.Fatal("hash changed")
	}
	if !credOK(c1, "admin", c1.PasswordOnce) {
		t.Fatal("generated password does not match hash")
	}
	if credOK(c1, "admin", "wrong") {
		t.Fatal("wrong password accepted")
	}
}

func TestAdminBindsLoopbackAndAuth(t *testing.T) {
	if _, err := NewServer("0.0.0.0:8081", &Cred{Username: "admin", PasswordHash: "x"}); err == nil {
		t.Fatal("admin must reject non-loopback")
	}
	dir := t.TempDir()
	cred, err := EnsureCred(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer("127.0.0.1:0", cred)
	if err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	srv.Handler.ServeHTTP(rr, req)
	if rr.Code != 200 || strings.TrimSpace(rr.Body.String()) != "ok" {
		t.Fatalf("health %d %s", rr.Code, rr.Body.String())
	}

	rr = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/status", nil)
	srv.Handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("unauth status %d", rr.Code)
	}

	rr = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	srv.Handler.ServeHTTP(rr, req)
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "Attack Barrier") {
		t.Fatalf("spa stub %d %s", rr.Code, rr.Body.String())
	}

	rr = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/legacy", nil)
	req.SetBasicAuth("admin", cred.PasswordOnce)
	srv.Handler.ServeHTTP(rr, req)
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "Attack Barrier") {
		t.Fatalf("auth page %d %s", rr.Code, rr.Body.String())
	}
}

func TestAdminStatusShowsGroupMode(t *testing.T) {
	dir := t.TempDir()
	cred, err := EnsureCred(dir)
	if err != nil {
		t.Fatal(err)
	}
	store, err := db.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	c, _, err := store.Identify("", "", "10.0.0.9", "ua")
	if err != nil {
		t.Fatal(err)
	}
	g, err := store.JoinGroupByToken(c.HMACToken, "10.0.0.9")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RecordStageEvent(g.ID, "recon", "decoy-sequence"); err != nil {
		t.Fatal(err)
	}
	if err := store.SetGroupMode(g.ID, "labyrinth", "decoy-threshold"); err != nil {
		t.Fatal(err)
	}
	ctrl := mode.NewController(mode.PassThrough, mode.PolicyEnforce, mode.Labyrinth, false, nil)
	srv, err := New("127.0.0.1:0", Options{Cred: cred, DB: store, Mode: ctrl})
	if err != nil {
		t.Fatal(err)
	}

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	req.SetBasicAuth("admin", cred.PasswordOnce)
	srv.Handler.ServeHTTP(rr, req)
	if rr.Code != 200 {
		t.Fatalf("status %d %s", rr.Code, rr.Body.String())
	}
	var st statusView
	if err := json.Unmarshal(rr.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.Phase != 3 || st.Policy != mode.PolicyEnforce || len(st.Groups) != 1 {
		t.Fatalf("%+v", st)
	}
	if st.Groups[0].Mode != "labyrinth" || st.Groups[0].Stage != "recon" || st.Groups[0].TripReason != "decoy-threshold" {
		t.Fatalf("group %+v", st.Groups[0])
	}

	rr = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/legacy", nil)
	req.SetBasicAuth("admin", cred.PasswordOnce)
	srv.Handler.ServeHTTP(rr, req)
	page := rr.Body.String()
	if !strings.Contains(page, "labyrinth") || !strings.Contains(page, "recon") || !strings.Contains(page, "decoy-threshold") {
		t.Fatalf("html %s", page)
	}
}

func TestAdminLoginAndBearerAPI(t *testing.T) {
	dir := t.TempDir()
	cred, err := EnsureCred(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New("127.0.0.1:0", Options{Cred: cred})
	if err != nil {
		t.Fatal(err)
	}

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(`{"username":"admin","password":"wrong"}`))
	srv.Handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("bad login %d", rr.Code)
	}

	rr = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(`{"username":"admin","password":"`+cred.PasswordOnce+`"}`))
	srv.Handler.ServeHTTP(rr, req)
	if rr.Code != 200 {
		t.Fatalf("login %d %s", rr.Code, rr.Body.String())
	}
	var login struct {
		Token    string `json:"token"`
		Username string `json:"username"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &login); err != nil {
		t.Fatal(err)
	}
	if login.Token == "" || login.Username != "admin" {
		t.Fatalf("login body %+v", login)
	}

	rr = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/status", nil)
	req.Header.Set("Authorization", "Bearer "+login.Token)
	srv.Handler.ServeHTTP(rr, req)
	if rr.Code != 200 {
		t.Fatalf("bearer status %d %s", rr.Code, rr.Body.String())
	}

	rr = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/clients", nil)
	req.Header.Set("Authorization", "Bearer "+login.Token)
	srv.Handler.ServeHTTP(rr, req)
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), `"clients"`) {
		t.Fatalf("clients %d %s", rr.Code, rr.Body.String())
	}
}

func TestAdminTripsIncludeHTTPLog(t *testing.T) {
	dir := t.TempDir()
	cred, err := EnsureCred(dir)
	if err != nil {
		t.Fatal(err)
	}
	store, err := db.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	c, _, err := store.Identify("", "", "10.0.0.2", "ua")
	if err != nil {
		t.Fatal(err)
	}
	dump := "POST /.git/HEAD HTTP/1.1\r\nHost: app.example.local\r\n\r\nprobe=1"
	if err := store.RecordTrip(db.Trip{
		ClientID:  c.ID,
		DecoyType: "git",
		IP:        "10.0.0.2",
		Path:      "/.git/HEAD",
		Hostname:  "app.example.local",
		Method:    "POST",
		URL:       "http://app.example.local/.git/HEAD",
		HTTPLog:   dump,
	}); err != nil {
		t.Fatal(err)
	}
	srv, err := New("127.0.0.1:0", Options{Cred: cred, DB: store})
	if err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/trips", nil)
	req.SetBasicAuth("admin", cred.PasswordOnce)
	srv.Handler.ServeHTTP(rr, req)
	body := rr.Body.String()
	if rr.Code != 200 || !strings.Contains(body, "app.example.local") || !strings.Contains(body, "probe=1") || !strings.Contains(body, "http_log") {
		t.Fatalf("trips %d %s", rr.Code, body)
	}
	trips, err := store.ListTrips(10)
	if err != nil {
		t.Fatal(err)
	}
	var gitID string
	for _, tr := range trips {
		if tr.DecoyType == "git" {
			gitID = tr.ID
			break
		}
	}
	if gitID == "" {
		t.Fatalf("missing git trip %v", trips)
	}
	rr = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/trips/"+gitID, nil)
	req.SetBasicAuth("admin", cred.PasswordOnce)
	srv.Handler.ServeHTTP(rr, req)
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), `"http_log"`) || !strings.Contains(rr.Body.String(), "probe=1") {
		t.Fatalf("trip %d %s", rr.Code, rr.Body.String())
	}

	rr = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/trips?has_log=1&q=probe", nil)
	req.SetBasicAuth("admin", cred.PasswordOnce)
	srv.Handler.ServeHTTP(rr, req)
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "probe=1") {
		t.Fatalf("filtered trips %d %s", rr.Code, rr.Body.String())
	}

	rr = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/metrics", nil)
	req.SetBasicAuth("admin", cred.PasswordOnce)
	srv.Handler.ServeHTTP(rr, req)
	metricsBody := rr.Body.String()
	if rr.Code != 200 || !strings.Contains(metricsBody, "last_24h") || !strings.Contains(metricsBody, "http_logs") {
		t.Fatalf("metrics %d %s", rr.Code, metricsBody)
	}
}

func TestAdminSiteAndSettingsPersist(t *testing.T) {
	dir := t.TempDir()
	cred, err := EnsureCred(dir)
	if err != nil {
		t.Fatal(err)
	}
	store, err := db.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	cat := config.NewCatalog(nil)
	srv, err := New("127.0.0.1:0", Options{Cred: cred, DB: store, Catalog: cat})
	if err != nil {
		t.Fatal(err)
	}
	auth := func(method, path, body string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.SetBasicAuth("admin", cred.PasswordOnce)
		srv.Handler.ServeHTTP(rr, req)
		return rr
	}
	rr := auth(http.MethodPut, "/api/settings", `{"policy":"enforce","default_mode":"pass-through","after_trip":"block","trip_threshold":5}`)
	if rr.Code != 200 {
		t.Fatalf("settings %d %s", rr.Code, rr.Body.String())
	}
	rr = auth(http.MethodPost, "/api/sites", `{"hostname":"app.example.local","origin":"http://127.0.0.1:9000","preserve_host":true,"inject_comments":true,"sinklet_ids":["git"],"decoys":[{"type":"git","path":"/.git/HEAD"}]}`)
	if rr.Code != 200 {
		t.Fatalf("create site %d %s", rr.Code, rr.Body.String())
	}
	if cat.Lookup("app.example.local") == nil {
		t.Fatal("catalog missing site")
	}
	got := cat.Lookup("app.example.local")
	if got.Controller() == nil || got.Controller().Policy != mode.PolicyEnforce {
		t.Fatalf("inherited policy %+v", got)
	}
	rr = auth(http.MethodPut, "/api/sites/app.example.local", `{"origin":"http://127.0.0.1:9001","preserve_host":true,"inject_comments":false,"policy":"observe","default_mode":"pass-through","after_trip":"labyrinth","trip_threshold":2,"sinklet_ids":["env"]}`)
	if rr.Code != 200 {
		t.Fatalf("put site %d %s", rr.Code, rr.Body.String())
	}
	got = cat.Lookup("app.example.local")
	if got.Origin != "http://127.0.0.1:9001" || got.ShouldInjectComments() || got.SinkletIDs[0] != "env" {
		t.Fatalf("live site %+v ids=%v", got, got.SinkletIDs)
	}
}
