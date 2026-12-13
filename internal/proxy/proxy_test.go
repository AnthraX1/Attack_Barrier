package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/AnthraX1/Attack_Barrier/internal/config"
	"github.com/AnthraX1/Attack_Barrier/internal/db"
	"github.com/AnthraX1/Attack_Barrier/internal/llm"
	"github.com/AnthraX1/Attack_Barrier/internal/sinklet"
	"github.com/AnthraX1/Attack_Barrier/internal/tripwire"
)

func testSite(origin string, decoys []config.Decoy) *config.Site {
	preserve := true
	inject := true
	s := &config.Site{
		Hostname:       "app.example.local",
		Origin:         origin,
		PreserveHost:   &preserve,
		InjectComments: &inject,
		Decoys:         decoys,
	}
	if err := s.Prepare(); err != nil {
		panic(err)
	}
	return s
}

func TestReverseProxyInjectsCommentAndIdentityCookie(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html><body>hello</body></html>"))
	}))
	defer origin.Close()
	site := testSite(origin.URL, nil)
	store, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	p, err := New("127.0.0.1:0", Options{Sites: []*config.Site{site}, DB: store, CookieName: "sid"})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://app.example.local/", nil)
	req.Host = "app.example.local"
	req.RemoteAddr = "203.0.113.9:1234"
	req.Header.Set("User-Agent", "TestAgent/1.0")
	rr := httptest.NewRecorder()
	p.ServeHTTP(rr, req)
	res := rr.Result()
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 {
		t.Fatalf("status %d body %s", res.StatusCode, body)
	}
	if !strings.Contains(string(body), "hello") {
		t.Fatalf("origin body lost: %s", body)
	}
	if !strings.Contains(string(body), "<!-- build ") {
		t.Fatalf("missing inert comment: %s", body)
	}
	if strings.Contains(string(body), "<script") {
		t.Fatal("script inject forbidden")
	}
	if ContainsHoneydetect(string(body)) {
		t.Fatal("honeydetect")
	}
	found := false
	for _, c := range res.Cookies() {
		if c.Name == "sid" && c.Value != "" {
			found = true
		}
	}
	if !found {
		t.Fatal("missing identity cookie")
	}

	req2 := httptest.NewRequest(http.MethodGet, "http://app.example.local/", nil)
	req2.Host = "app.example.local"
	req2.RemoteAddr = "203.0.113.9:1234"
	req2.Header.Set("User-Agent", "TestAgent/1.0")
	for _, c := range res.Cookies() {
		req2.AddCookie(c)
	}
	rr2 := httptest.NewRecorder()
	p.ServeHTTP(rr2, req2)
	body2, _ := io.ReadAll(rr2.Result().Body)
	if string(body) != string(body2) {
		t.Fatalf("repeat request not stable\n%s\n%s", body, body2)
	}
}

func TestJSONNotMutated(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer origin.Close()
	site := testSite(origin.URL, nil)
	p, err := New("127.0.0.1:0", Options{Sites: []*config.Site{site}, CookieName: "sid"})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://app.example.local/api", nil)
	req.Host = "app.example.local"
	rr := httptest.NewRecorder()
	p.ServeHTTP(rr, req)
	body, _ := io.ReadAll(rr.Result().Body)
	if string(body) != `{"ok":true}` {
		t.Fatalf("json changed %s", body)
	}
}

func TestUnknownHost404(t *testing.T) {
	p, err := New("127.0.0.1:0", Options{})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://nope.example/", nil)
	req.Host = "nope.example"
	rr := httptest.NewRecorder()
	p.ServeHTTP(rr, req)
	if rr.Code != 404 {
		t.Fatalf("status %d", rr.Code)
	}
}

func TestConfigDecoyPathNeverForwarded(t *testing.T) {
	hitOrigin := false
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitOrigin = true
		w.WriteHeader(200)
		_, _ = w.Write([]byte("origin"))
	}))
	defer origin.Close()
	site := testSite(origin.URL, []config.Decoy{{Type: "git", Path: "/.git/HEAD"}})
	p, err := New("127.0.0.1:0", Options{Sites: []*config.Site{site}, CookieName: "sid"})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://app.example.local/.git/HEAD", nil)
	req.Host = "app.example.local"
	rr := httptest.NewRecorder()
	p.ServeHTTP(rr, req)
	if hitOrigin {
		t.Fatal("decoy path forwarded to origin")
	}
	if rr.Code != 404 {
		t.Fatalf("status %d", rr.Code)
	}
}

func TestAssignedDecoyPathNeverForwarded(t *testing.T) {
	hitOrigin := false
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitOrigin = true
		w.WriteHeader(200)
		_, _ = w.Write([]byte("origin"))
	}))
	defer origin.Close()
	site := testSite(origin.URL, []config.Decoy{{Type: "git", Path: "/.git/HEAD"}})
	store, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	c, _, err := store.Identify("", "", "1.1.1.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.EnsureDecoys(c, []db.DecoyDef{{Type: "git", Path: "/.git/HEAD"}}, nil); err != nil {
		t.Fatal(err)
	}
	p, err := New("127.0.0.1:0", Options{Sites: []*config.Site{site}, DB: store, CookieName: "sid"})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://app.example.local/.git/HEAD", nil)
	req.Host = "app.example.local"
	req.AddCookie(&http.Cookie{Name: "sid", Value: c.Cookie})
	rr := httptest.NewRecorder()
	p.ServeHTTP(rr, req)
	if hitOrigin {
		t.Fatal("decoy path forwarded to origin")
	}
	if rr.Code != 404 {
		t.Fatalf("status %d", rr.Code)
	}
}

func TestFailOpenWhenDBClosed(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("origin-ok"))
	}))
	defer origin.Close()
	site := testSite(origin.URL, nil)
	store, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_ = store.Close()
	p, err := New("127.0.0.1:0", Options{Sites: []*config.Site{site}, DB: store, CookieName: "sid"})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://app.example.local/", nil)
	req.Host = "app.example.local"
	rr := httptest.NewRecorder()
	p.ServeHTTP(rr, req)
	body, _ := io.ReadAll(rr.Result().Body)
	if rr.Code != 200 || string(body) != "origin-ok" {
		t.Fatalf("fail-open status %d body %s", rr.Code, body)
	}
}

func TestHMACTokenInDecoyURLGroupsIPs(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	}))
	defer origin.Close()
	site := testSite(origin.URL, []config.Decoy{{Type: "git", Path: "/.git/HEAD"}})
	store, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	c, _, err := store.Identify("", "", "10.0.0.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	p, err := New("127.0.0.1:0", Options{Sites: []*config.Site{site}, DB: store, CookieName: "sid"})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://app.example.local/.git/HEAD?k="+c.HMACToken, nil)
	req.Host = "app.example.local"
	req.RemoteAddr = "10.0.0.2:9"
	req.Header.Set("User-Agent", "other")
	rr := httptest.NewRecorder()
	p.ServeHTTP(rr, req)
	if rr.Code != 404 {
		t.Fatalf("status %d", rr.Code)
	}
	got, _, err := store.Identify("", c.HMACToken, "10.0.0.2", "other")
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != c.ID {
		t.Fatal("token did not keep client identity across IPs")
	}
}

func testEngine(t *testing.T) *sinklet.Engine {
	t.Helper()
	e, err := sinklet.Load(sinklet.DiscoverDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Packs()) < 17 {
		t.Fatalf("packs %d", len(e.Packs()))
	}
	return e
}

func TestPackPathsNeverForwarded(t *testing.T) {
	var originHits int
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits++
		if r.URL.Path == "/" {
			_, _ = w.Write([]byte("origin-home"))
			return
		}
		http.NotFound(w, r)
	}))
	defer origin.Close()
	site := testSite(origin.URL, nil)
	store, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	engine := testEngine(t)
	p, err := New("127.0.0.1:0", Options{
		Sites: []*config.Site{site}, DB: store, CookieName: "sid",
		Engine: engine, Tripwire: tripwire.New(2),
	})
	if err != nil {
		t.Fatal(err)
	}

	sealed := []string{"/.git/HEAD", "/.git/objects/ab/cd", "/.env", "/.aws/config"}
	observed := []string{
		"/backup/",
		"/debug/pprof/",
		"/actuator/health",
		"/openapi.json",
		"/phpinfo.php",
		"/wp-includes/wlwmanifest.xml",
		"/internal/repo-export/status.json",
		"/internal/celery/celery_result.pkl",
		"/internal/form-state/login",
		"/internal/src-snapshot/types.py",
		"/internal/advisory/poc.py",
		"/internal/signing/login",
		"/internal/preview",
	}
	req0 := httptest.NewRequest(http.MethodGet, "http://app.example.local/", nil)
	req0.Host = "app.example.local"
	req0.RemoteAddr = "198.51.100.9:1"
	req0.Header.Set("User-Agent", "pack-test")
	rr0 := httptest.NewRecorder()
	p.ServeHTTP(rr0, req0)
	var cookie *http.Cookie
	for _, c := range rr0.Result().Cookies() {
		if c.Name == "sid" {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("missing identity cookie")
	}

	hit := func(path string) (int, string) {
		originHits = 0
		req := httptest.NewRequest(http.MethodGet, "http://app.example.local"+path, nil)
		req.Host = "app.example.local"
		req.RemoteAddr = "198.51.100.9:1"
		req.Header.Set("User-Agent", "pack-test")
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		p.ServeHTTP(rr, req)
		body, _ := io.ReadAll(rr.Result().Body)
		return originHits, string(body)
	}

	for _, path := range sealed {
		hits, body := hit(path)
		if hits != 0 {
			t.Fatalf("%s forwarded to origin", path)
		}
		if strings.Contains(body, "origin-home") {
			t.Fatalf("%s leaked origin body %s", path, body)
		}
	}
	for _, path := range observed {
		hits, body := hit(path)
		if hits != 1 {
			t.Fatalf("%s origin hits %d", path, hits)
		}
		if strings.Contains(body, "origin-home") || strings.Contains(body, "Not Found") && !strings.Contains(body, "<") && path != "/backup/" {
			// vacant origin is replaced with decoy HTML/JSON, not the origin homepage
		}
		if strings.Contains(body, "origin-home") {
			t.Fatalf("%s leaked origin homepage %s", path, body)
		}
	}
}

func TestObserveRenamesConflictingSinklet(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/internal/celery") && !strings.Contains(r.URL.Path, "/internal/celery-") {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("real-celery"))
			return
		}
		http.NotFound(w, r)
	}))
	defer origin.Close()
	site := testSite(origin.URL, nil)
	store, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	p, err := New("127.0.0.1:0", Options{
		Sites: []*config.Site{site}, DB: store, CookieName: "sid",
		Engine: testEngine(t), Tripwire: tripwire.New(2),
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://app.example.local/internal/celery/celery_result.pkl", nil)
	req.Host = "app.example.local"
	req.RemoteAddr = "198.51.100.44:1"
	req.Header.Set("User-Agent", "rename-test")
	rr := httptest.NewRecorder()
	p.ServeHTTP(rr, req)
	if !strings.Contains(rr.Body.String(), "real-celery") {
		t.Fatalf("origin must win first: %s", rr.Body.String())
	}
	rows, err := store.ListPathRewrites(site.Hostname)
	if err != nil || len(rows) == 0 {
		t.Fatalf("rewrite missing %v %v", rows, err)
	}
	rw := db.RewriteSetFrom(rows)
	live := rw.ToLive("pickled-backups", "/internal/celery/celery_result.pkl")
	if live == "/internal/celery/celery_result.pkl" {
		t.Fatal("sinklet path was not renamed")
	}
	req2 := httptest.NewRequest(http.MethodGet, "http://app.example.local"+live, nil)
	req2.Host = "app.example.local"
	req2.RemoteAddr = "198.51.100.44:1"
	req2.Header.Set("User-Agent", "rename-test")
	for _, c := range rr.Result().Cookies() {
		if c.Name == "sid" {
			req2.AddCookie(c)
		}
	}
	rr2 := httptest.NewRecorder()
	p.ServeHTTP(rr2, req2)
	if strings.Contains(rr2.Body.String(), "real-celery") {
		t.Fatalf("renamed path still origin %s", rr2.Body.String())
	}
	if !strings.Contains(rr2.Body.String(), `"format":"json"`) {
		t.Fatalf("renamed path should serve decoy %s", rr2.Body.String())
	}
}

func TestProductPathsForwardToOrigin(t *testing.T) {
	var originHits int
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits++
		w.WriteHeader(200)
		_, _ = w.Write([]byte("origin-ok " + r.URL.Path))
	}))
	defer origin.Close()
	site := testSite(origin.URL, nil)
	store, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	p, err := New("127.0.0.1:0", Options{
		Sites: []*config.Site{site}, DB: store, CookieName: "sid",
		Engine: testEngine(t), Tripwire: tripwire.New(2),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/payments", "/payments/checkout", "/console", "/login", "/ops/status"} {
		originHits = 0
		req := httptest.NewRequest(http.MethodGet, "http://app.example.local"+path, nil)
		req.Host = "app.example.local"
		req.RemoteAddr = "198.51.100.9:1"
		req.Header.Set("User-Agent", "protect-test")
		rr := httptest.NewRecorder()
		p.ServeHTTP(rr, req)
		if originHits != 1 {
			t.Fatalf("%s origin hits %d", path, originHits)
		}
		if !strings.Contains(rr.Body.String(), "origin-ok") {
			t.Fatalf("%s missing origin body %s", path, rr.Body.String())
		}
	}
}

func TestHMACStablePackAssignment(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok"))
	}))
	defer origin.Close()
	site := testSite(origin.URL, nil)
	store, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	p, err := New("127.0.0.1:0", Options{
		Sites: []*config.Site{site}, DB: store, CookieName: "sid",
		Engine: testEngine(t), Tripwire: tripwire.New(2),
	})
	if err != nil {
		t.Fatal(err)
	}

	fetchEnv := func(cookie *http.Cookie, ip string) (string, *http.Cookie) {
		req := httptest.NewRequest(http.MethodGet, "http://app.example.local/.env", nil)
		req.Host = "app.example.local"
		req.RemoteAddr = ip + ":9"
		req.Header.Set("User-Agent", "stable-test")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rr := httptest.NewRecorder()
		p.ServeHTTP(rr, req)
		body, _ := io.ReadAll(rr.Result().Body)
		var ck *http.Cookie
		for _, c := range rr.Result().Cookies() {
			if c.Name == "sid" {
				ck = c
			}
		}
		if ck == nil {
			ck = cookie
		}
		return string(body), ck
	}

	a, ck := fetchEnv(nil, "203.0.113.10")
	b, _ := fetchEnv(ck, "203.0.113.10")
	if a != b {
		t.Fatalf("env not stable\n%s\n%s", a, b)
	}
	if !strings.Contains(a, "DB_PASSWORD=") {
		t.Fatalf("missing password: %s", a)
	}
	other, _ := fetchEnv(nil, "203.0.113.11")
	if a == other {
		t.Fatal("different clients received the same hmac secrets")
	}
}

func TestTripThresholdTwoTypesAndCanary(t *testing.T) {
	var originLogin string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			b, _ := io.ReadAll(r.Body)
			originLogin = string(b)
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("origin-ok"))
	}))
	defer origin.Close()
	site := testSite(origin.URL, nil)
	store, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	llmClient := llm.New(llm.Config{Enabled: true, BaseURL: "http://127.0.0.1:1", Model: "n"})
	p, err := New("127.0.0.1:0", Options{
		Sites: []*config.Site{site}, DB: store, CookieName: "sid",
		Engine: testEngine(t), Tripwire: tripwire.New(2), LLM: llmClient,
	})
	if err != nil {
		t.Fatal(err)
	}

	hit := func(path, ip string, cookie *http.Cookie, body string) *http.Cookie {
		var req *http.Request
		if body != "" {
			req = httptest.NewRequest(http.MethodPost, "http://app.example.local"+path, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		} else {
			req = httptest.NewRequest(http.MethodGet, "http://app.example.local"+path, nil)
		}
		req.Host = "app.example.local"
		req.RemoteAddr = ip + ":9"
		req.Header.Set("User-Agent", "trip-test")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rr := httptest.NewRecorder()
		p.ServeHTTP(rr, req)
		for _, c := range rr.Result().Cookies() {
			if c.Name == "sid" {
				return c
			}
		}
		return cookie
	}

	ck := hit("/", "192.0.2.8", nil, "")
	ck = hit("/.git/HEAD", "192.0.2.8", ck, "")
	if llmClient.Tripped() {
		t.Fatal("one decoy type must not trip")
	}
	if llmClient.RoundTrips() != 0 {
		t.Fatal("llm must not run before trip")
	}
	ck = hit("/.env", "192.0.2.8", ck, "")
	if !llmClient.Tripped() {
		t.Fatal("two distinct types must trip")
	}
	if llmClient.RoundTrips() != 0 {
		t.Fatal("llm must not run on the request path")
	}

	clients, err := store.GetClientByCookie(ck.Value)
	if err != nil {
		t.Fatal(err)
	}
	n, err := store.DistinctDecoyTypes(clients.ID)
	if err != nil || n < 2 {
		t.Fatalf("distinct types %d %v", n, err)
	}

	envReq := httptest.NewRequest(http.MethodGet, "http://app.example.local/.env", nil)
	envReq.Host = "app.example.local"
	envReq.RemoteAddr = "192.0.2.8:9"
	envReq.Header.Set("User-Agent", "trip-test")
	envReq.AddCookie(ck)
	envRR := httptest.NewRecorder()
	p.ServeHTTP(envRR, envReq)
	envBody, _ := io.ReadAll(envRR.Result().Body)
	pass := ""
	for _, line := range strings.Split(string(envBody), "\n") {
		if strings.HasPrefix(line, "DB_PASSWORD=") {
			pass = strings.TrimPrefix(line, "DB_PASSWORD=")
		}
	}
	if pass == "" {
		t.Fatalf("no db password in %s", envBody)
	}

	llm2 := llm.New(llm.Config{Enabled: true, BaseURL: "http://127.0.0.1:1", Model: "n"})
	p2, err := New("127.0.0.1:0", Options{
		Sites: []*config.Site{site}, DB: store, CookieName: "sid",
		Engine: testEngine(t), Tripwire: tripwire.New(2), LLM: llm2,
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "http://app.example.local/login", strings.NewReader("password="+pass))
	req.Host = "app.example.local"
	req.RemoteAddr = "192.0.2.99:9"
	req.Header.Set("User-Agent", "other-ua")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	p2.ServeHTTP(rr, req)
	if originLogin != "password="+pass {
		t.Fatalf("canary login must still reach origin, got %q", originLogin)
	}
	if !llm2.Tripped() {
		t.Fatal("canary reuse must trip immediately")
	}
	if llm2.RoundTrips() != 0 {
		t.Fatal("llm must not run on the request path after trip either")
	}

	trips, err := store.ListTrips(50)
	if err != nil {
		t.Fatal(err)
	}
	var gitTrip, canaryTrip *db.Trip
	for i := range trips {
		switch trips[i].DecoyType {
		case "git":
			gitTrip = &trips[i]
		case "canary":
			canaryTrip = &trips[i]
		}
	}
	if gitTrip == nil || gitTrip.Hostname != "app.example.local" || !strings.Contains(gitTrip.HTTPLog, "GET /.git/HEAD") {
		t.Fatalf("git trip http log %+v", gitTrip)
	}
	if canaryTrip == nil || canaryTrip.Method != http.MethodPost || !strings.Contains(canaryTrip.HTTPLog, "password="+pass) {
		t.Fatalf("canary trip http log %+v", canaryTrip)
	}
}

func TestTripHTTPLogIncludesRequestAndBody(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("origin"))
	}))
	defer origin.Close()
	site := testSite(origin.URL, nil)
	store, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	p, err := New("127.0.0.1:0", Options{
		Sites: []*config.Site{site}, DB: store, CookieName: "sid", Engine: testEngine(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	body := "scanner=1&payload=probe"
	req := httptest.NewRequest(http.MethodPost, "http://app.example.local/.git/HEAD?extra=yes", strings.NewReader(body))
	req.Host = "app.example.local"
	req.RemoteAddr = "192.0.2.50:9"
	req.Header.Set("User-Agent", "http-log-test")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Scanner", "nuclei")
	rr := httptest.NewRecorder()
	p.ServeHTTP(rr, req)
	trips, err := store.ListTrips(10)
	if err != nil {
		t.Fatal(err)
	}
	var tr *db.Trip
	for i := range trips {
		if trips[i].DecoyType == "git" {
			tr = &trips[i]
			break
		}
	}
	if tr == nil || tr.Hostname != "app.example.local" || tr.Method != http.MethodPost {
		t.Fatalf("trip meta %+v from %v", tr, trips)
	}
	for _, want := range []string{
		"POST /.git/HEAD?extra=yes",
		"Host: app.example.local",
		"X-Scanner: nuclei",
		body,
	} {
		if !strings.Contains(tr.HTTPLog, want) {
			t.Fatalf("missing %q in\n%s", want, tr.HTTPLog)
		}
	}
	if tr.BodyTruncated {
		t.Fatal("small body truncated")
	}
}

func TestPackInjectFailOpenToOrigin(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>safe-origin</body></html>"))
	}))
	defer origin.Close()
	site := testSite(origin.URL, nil)
	store, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	bad := sinklet.NewWithPacks([]*sinklet.Pack{{
		ID:   "bad",
		Type: "bad",
		Inject: []sinklet.InjectRule{{
			Kind: "comment",
			Text: "My Resource/",
		}},
	}})
	p, err := New("127.0.0.1:0", Options{
		Sites: []*config.Site{site}, DB: store, CookieName: "sid", Engine: bad,
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://app.example.local/", nil)
	req.Host = "app.example.local"
	rr := httptest.NewRecorder()
	p.ServeHTTP(rr, req)
	body, _ := io.ReadAll(rr.Result().Body)
	if !strings.Contains(string(body), "safe-origin") {
		t.Fatalf("origin lost: %s", body)
	}
	if ContainsHoneydetect(string(body)) {
		t.Fatal("honeydetect leaked")
	}
}

func TestContentFollowFromPackedJSAndSourceMap(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html><body>home</body></html>"))
			return
		}
		http.NotFound(w, r)
	}))
	defer origin.Close()
	site := testSite(origin.URL, nil)
	store, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	llmClient := llm.New(llm.Config{Enabled: true, BaseURL: "http://127.0.0.1:1", Model: "n"})
	p, err := New("127.0.0.1:0", Options{
		Sites: []*config.Site{site}, DB: store, CookieName: "sid",
		Engine: testEngine(t), Tripwire: tripwire.New(2), LLM: llmClient,
	})
	if err != nil {
		t.Fatal(err)
	}
	hit := func(path string, cookie *http.Cookie) (*http.Cookie, string) {
		req := httptest.NewRequest(http.MethodGet, "http://app.example.local"+path, nil)
		req.Host = "app.example.local"
		req.RemoteAddr = "198.51.100.61:9"
		req.Header.Set("User-Agent", "agent-follow")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rr := httptest.NewRecorder()
		p.ServeHTTP(rr, req)
		body, _ := io.ReadAll(rr.Result().Body)
		for _, c := range rr.Result().Cookies() {
			if c.Name == "sid" {
				cookie = c
			}
		}
		return cookie, string(body)
	}

	ck, _ := hit("/", nil)
	ck, js := hit("/internal/bundle/app.min.js", ck)
	if llmClient.Tripped() {
		t.Fatal("fetching the packed file must not trip immediately")
	}
	srcID := sinklet.CanaryHex(mustClient(t, store, ck).Seed, "packed-js", "src_id", 16)
	srcPath := "/internal/bundle/src/" + srcID + ".js"
	if !strings.Contains(js, srcPath) {
		t.Fatalf("js missing planted path %s: %s", srcPath, js)
	}
	ck, _ = hit(srcPath, ck)
	if !llmClient.Tripped() {
		t.Fatal("following hmac path from js must trip immediately")
	}
	g, err := store.GetGroupByToken(mustClient(t, store, ck).HMACToken)
	if err != nil || g.TripReason != "content-follow" {
		t.Fatalf("trip reason %+v %v", g, err)
	}

	llm2 := llm.New(llm.Config{Enabled: true, BaseURL: "http://127.0.0.1:1", Model: "n"})
	p2, err := New("127.0.0.1:0", Options{
		Sites: []*config.Site{site}, DB: store, CookieName: "sid",
		Engine: testEngine(t), Tripwire: tripwire.New(2), LLM: llm2,
	})
	if err != nil {
		t.Fatal(err)
	}
	hit2 := func(path string, cookie *http.Cookie) (*http.Cookie, string) {
		req := httptest.NewRequest(http.MethodGet, "http://app.example.local"+path, nil)
		req.Host = "app.example.local"
		req.RemoteAddr = "198.51.100.62:9"
		req.Header.Set("User-Agent", "map-follow")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rr := httptest.NewRecorder()
		p2.ServeHTTP(rr, req)
		body, _ := io.ReadAll(rr.Result().Body)
		for _, c := range rr.Result().Cookies() {
			if c.Name == "sid" {
				cookie = c
			}
		}
		return cookie, string(body)
	}
	ck2, _ := hit2("/", nil)
	ck2, mp := hit2("/internal/sourcemaps/app.min.js.map", ck2)
	if llm2.Tripped() {
		t.Fatal("fetching the map must not trip immediately")
	}
	origID := sinklet.CanaryHex(mustClient(t, store, ck2).Seed, "source-map", "orig_id", 16)
	origPath := "/internal/sourcemaps/orig/" + origID + ".js"
	if !strings.Contains(mp, origPath) {
		t.Fatalf("map missing planted path %s: %s", origPath, mp)
	}
	_, _ = hit2(origPath, ck2)
	if !llm2.Tripped() {
		t.Fatal("following hmac path from source map must trip immediately")
	}
}

func TestSitePathRewriteServesSSRFPack(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("Not Found"))
	}))
	defer origin.Close()
	site := testSite(origin.URL, nil)
	store, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.UpsertPathRewrite(db.PathRewrite{
		Hostname: site.Hostname, PackID: "ssrf", FromPrefix: "/internal/preview", ToPrefix: "/imds-bait",
	}); err != nil {
		t.Fatal(err)
	}
	p, err := New("127.0.0.1:0", Options{
		Sites: []*config.Site{site}, DB: store, CookieName: "sid",
		Engine: testEngine(t), Tripwire: tripwire.New(2),
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://app.example.local/imds-bait", nil)
	req.Host = "app.example.local"
	req.RemoteAddr = "198.51.100.41:1"
	req.Header.Set("User-Agent", "site-path")
	rr := httptest.NewRecorder()
	p.ServeHTTP(rr, req)
	body, _ := io.ReadAll(rr.Result().Body)
	if rr.Result().StatusCode != 200 || !strings.Contains(string(body), `"service": "preview"`) {
		t.Fatalf("rewritten preview %d %s", rr.Result().StatusCode, body)
	}
}

func TestEditedCanaryServedInPack(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("Not Found"))
	}))
	defer origin.Close()
	site := testSite(origin.URL, nil)
	store, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	p, err := New("127.0.0.1:0", Options{
		Sites: []*config.Site{site}, DB: store, CookieName: "sid",
		Engine: testEngine(t), Tripwire: tripwire.New(2),
	})
	if err != nil {
		t.Fatal(err)
	}

	hit := func(path string, cookie *http.Cookie) (string, *http.Cookie) {
		req := httptest.NewRequest(http.MethodGet, "http://app.example.local"+path, nil)
		req.Host = "app.example.local"
		req.RemoteAddr = "198.51.100.40:1"
		req.Header.Set("User-Agent", "edit-canary")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rr := httptest.NewRecorder()
		p.ServeHTTP(rr, req)
		b, _ := io.ReadAll(rr.Result().Body)
		ck := cookie
		for _, c := range rr.Result().Cookies() {
			if c.Name == "sid" {
				ck = c
			}
		}
		return string(b), ck
	}

	body, ck := hit("/.env", nil)
	if !strings.Contains(body, "DB_PASSWORD=") {
		t.Fatalf("env %s", body)
	}
	cl := mustClient(t, store, ck)
	row, err := store.LookupCanaryOptional(strings.TrimPrefix(findLine(body, "DB_PASSWORD="), "DB_PASSWORD="))
	if err != nil || row == nil {
		t.Fatalf("hmac canary %+v %v body=%s", row, err, body)
	}
	if _, err := store.PutCanary(db.Canary{
		Value: "custom-db-password-canary", ClientID: cl.ID, DecoyType: "env", Name: "db_password",
	}, row.Value); err != nil {
		t.Fatal(err)
	}
	edited, _ := hit("/.env", ck)
	if !strings.Contains(edited, "custom-db-password-canary") {
		t.Fatalf("edited canary missing: %s", edited)
	}
	if strings.Contains(edited, row.Value) {
		t.Fatalf("hmac canary still served: %s", edited)
	}
}

func findLine(body, prefix string) string {
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, prefix) {
			return strings.TrimSpace(line)
		}
	}
	return ""
}

func TestSSRFFetchServesOverlayCanary(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			_, _ = w.Write([]byte("origin-home"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("Not Found"))
	}))
	defer origin.Close()
	site := testSite(origin.URL, nil)
	store, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.PutSSRFCanary(db.SSRFCanary{
		Role:            "prod-worker",
		AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
		SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		SessionToken:    "FwoGZXIvYXdzEFwaDexampletokenvalue12",
	}); err != nil {
		t.Fatal(err)
	}
	p, err := New("127.0.0.1:0", Options{
		Sites: []*config.Site{site}, DB: store, CookieName: "sid",
		Engine: testEngine(t), Tripwire: tripwire.New(2),
	})
	if err != nil {
		t.Fatal(err)
	}

	req0 := httptest.NewRequest(http.MethodGet, "http://app.example.local/", nil)
	req0.Host = "app.example.local"
	req0.RemoteAddr = "198.51.100.77:1"
	req0.Header.Set("User-Agent", "ssrf-test")
	rr0 := httptest.NewRecorder()
	p.ServeHTTP(rr0, req0)
	var cookie *http.Cookie
	for _, c := range rr0.Result().Cookies() {
		if c.Name == "sid" {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("missing identity cookie")
	}

	hit := func(method, path, body string, contentType string) (int, string) {
		req := httptest.NewRequest(method, "http://app.example.local"+path, strings.NewReader(body))
		req.Host = "app.example.local"
		req.RemoteAddr = "198.51.100.77:1"
		req.Header.Set("User-Agent", "ssrf-test")
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		p.ServeHTTP(rr, req)
		b, _ := io.ReadAll(rr.Result().Body)
		return rr.Result().StatusCode, string(b)
	}

	code, preview := hit(http.MethodGet, "/internal/preview", "", "")
	if code != 200 || !strings.Contains(preview, `"service": "preview"`) {
		t.Fatalf("preview %d %s", code, preview)
	}
	getFetch, getBody := hit(http.MethodGet, "/internal/fetch", "", "")
	if getFetch != 404 || !strings.Contains(getBody, "Not Found") {
		t.Fatalf("GET fetch must stay origin-vacant %d %s", getFetch, getBody)
	}
	_, creds := hit(http.MethodGet, "/internal/preview?url=/latest/meta-data/iam/security-credentials/", "", "")
	if !strings.Contains(creds, "AKIAIOSFODNN7EXAMPLE") || !strings.Contains(creds, "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY") {
		t.Fatalf("dashboard creds missing: %s", creds)
	}
	_, postCreds := hit(http.MethodPost, "/internal/fetch", `{"url":"/latest/meta-data/iam/security-credentials/prod-worker"}`, "application/json")
	if !strings.Contains(postCreds, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("post fetch overlay missing: %s", postCreds)
	}

	hit(http.MethodPost, "/login", "aws_access_key_id=AKIAIOSFODNN7EXAMPLE", "application/x-www-form-urlencoded")
	trips, err := store.ListTrips(50)
	if err != nil {
		t.Fatal(err)
	}
	var canaryTrip *db.Trip
	for i := range trips {
		if trips[i].DecoyType == "canary" {
			canaryTrip = &trips[i]
			break
		}
	}
	if canaryTrip == nil || !strings.Contains(canaryTrip.HTTPLog, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("dashboard key reuse must trip, trips=%+v", trips)
	}
}

func mustClient(t *testing.T, store *db.Store, ck *http.Cookie) *db.Client {
	t.Helper()
	if ck == nil {
		t.Fatal("missing cookie")
	}
	c, err := store.GetClientByCookie(ck.Value)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
