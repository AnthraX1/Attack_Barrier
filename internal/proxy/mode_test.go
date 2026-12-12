package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AnthraX1/Attack_Barrier/internal/config"
	"github.com/AnthraX1/Attack_Barrier/internal/db"
	"github.com/AnthraX1/Attack_Barrier/internal/mode"
	"github.com/AnthraX1/Attack_Barrier/internal/signatures"
	"github.com/AnthraX1/Attack_Barrier/internal/sinklet"
	"github.com/AnthraX1/Attack_Barrier/internal/tripwire"
)

func testProxy(t *testing.T, originURL string, ctrl *mode.Controller) (*Proxy, *db.Store) {
	t.Helper()
	site := testSite(originURL, nil)
	store, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	p, err := New("127.0.0.1:0", Options{
		Sites:      []*config.Site{site},
		DB:         store,
		CookieName: "sid",
		Engine:     testEngine(t),
		Tripwire:   tripwire.New(2),
		Mode:       ctrl,
		Signatures: signatures.Builtin(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return p, store
}

func hitProxy(p *Proxy, path, ip, ua string, cookie *http.Cookie) (*http.Response, []byte, *http.Cookie) {
	req := httptest.NewRequest(http.MethodGet, "http://app.example.local"+path, nil)
	req.Host = "app.example.local"
	req.RemoteAddr = ip + ":9"
	if ua == "" {
		ua = "mode-test"
	}
	req.Header.Set("User-Agent", ua)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rr := httptest.NewRecorder()
	p.ServeHTTP(rr, req)
	res := rr.Result()
	body, _ := io.ReadAll(res.Body)
	ck := cookie
	for _, c := range res.Cookies() {
		if c.Name == "sid" {
			ck = c
		}
	}
	return res, body, ck
}

func tripClient(t *testing.T, p *Proxy, ip string) *http.Cookie {
	t.Helper()
	_, _, ck := hitProxy(p, "/", ip, "", nil)
	_, _, ck = hitProxy(p, "/.git/HEAD", ip, "", ck)
	_, _, ck = hitProxy(p, "/.env", ip, "", ck)
	return ck
}

func TestObserveDoesNotSwitchMode(t *testing.T) {
	var originHits int
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits++
		_, _ = w.Write([]byte("origin-ok"))
	}))
	defer origin.Close()
	ctrl := mode.NewController(mode.PassThrough, mode.PolicyObserve, mode.Block, false, nil)
	p, store := testProxy(t, origin.URL, ctrl)
	ck := tripClient(t, p, "198.51.100.20")
	originHits = 0
	res, body, _ := hitProxy(p, "/", "198.51.100.20", "", ck)
	if originHits == 0 || res.StatusCode != 200 || !strings.Contains(string(body), "origin-ok") {
		t.Fatalf("observe must stay pass-through status=%d hits=%d body=%s", res.StatusCode, originHits, body)
	}
	cl, err := store.GetClientByCookie(ck.Value)
	if err != nil {
		t.Fatal(err)
	}
	g, err := store.GetGroupByToken(cl.HMACToken)
	if err != nil {
		t.Fatal(err)
	}
	if g.Mode != mode.PassThrough {
		t.Fatalf("observe mutated mode %s", g.Mode)
	}
	if g.TripReason == "" {
		t.Fatal("observe should still record trip reason")
	}
}

func TestEnforceBlockAfterTrip(t *testing.T) {
	var originHits int
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits++
		_, _ = w.Write([]byte("origin-ok"))
	}))
	defer origin.Close()
	ctrl := mode.NewController(mode.PassThrough, mode.PolicyEnforce, mode.Block, false, nil)
	p, _ := testProxy(t, origin.URL, ctrl)
	ck := tripClient(t, p, "198.51.100.21")
	originHits = 0
	res, body, _ := hitProxy(p, "/", "198.51.100.21", "", ck)
	if originHits != 0 {
		t.Fatal("block forwarded to origin")
	}
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("status %d", res.StatusCode)
	}
	if string(body) != "Not Found\n" {
		t.Fatalf("distinctive block banner %q", body)
	}
	for k, vs := range res.Header {
		joined := strings.ToLower(k + " " + strings.Join(vs, " "))
		if strings.Contains(joined, "honeypot") || strings.Contains(joined, "tarpit") || strings.Contains(joined, "defense proxy") {
			t.Fatalf("self-attestation header %s %v", k, vs)
		}
	}
}

func TestEnforceLabyrinthNoSleepStable(t *testing.T) {
	var originHits int
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits++
		_, _ = w.Write([]byte("origin-ok"))
	}))
	defer origin.Close()
	ctrl := mode.NewController(mode.PassThrough, mode.PolicyEnforce, mode.Labyrinth, false, nil)
	p, _ := testProxy(t, origin.URL, ctrl)
	ck := tripClient(t, p, "198.51.100.22")
	originHits = 0
	start := time.Now()
	res, body, _ := hitProxy(p, "/", "198.51.100.22", "Mozilla/5.0 Chrome/120.0.0.0", ck)
	elapsed := time.Since(start)
	if originHits != 0 {
		t.Fatal("labyrinth forwarded to origin")
	}
	if res.StatusCode != 200 {
		t.Fatalf("status %d", res.StatusCode)
	}
	n := strings.Count(string(body), "<a href=")
	if n < 2 || n > 4 {
		t.Fatalf("labyrinth links %d body %s", n, body)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("labyrinth slept %s", elapsed)
	}
	_, body2, _ := hitProxy(p, "/", "198.51.100.22", "curl/8.0.0", ck)
	if string(body) != string(body2) {
		t.Fatalf("chrome vs curl not stable\n%s\n%s", body, body2)
	}
	if ContainsHoneydetect(string(body)) || ContainsAttestation(string(body)) {
		t.Fatal("labyrinth body tripped deny-list")
	}
}

func TestEnforceHoneypotNeverOrigin(t *testing.T) {
	var originHits int
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits++
		_, _ = w.Write([]byte("origin-ok"))
	}))
	defer origin.Close()
	ctrl := mode.NewController(mode.PassThrough, mode.PolicyEnforce, mode.Honeypot, false, nil)
	p, _ := testProxy(t, origin.URL, ctrl)
	ck := tripClient(t, p, "198.51.100.23")
	originHits = 0
	_, body, _ := hitProxy(p, "/", "198.51.100.23", "", ck)
	if originHits != 0 {
		t.Fatal("honeypot forwarded to origin")
	}
	if strings.Contains(string(body), "origin-ok") {
		t.Fatalf("origin leaked %s", body)
	}
}

func TestAttackPacksSkippedUnlessIsolate(t *testing.T) {
	var originHits int
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits++
		_, _ = w.Write([]byte("origin-ok"))
	}))
	defer origin.Close()

	observe := mode.NewController(mode.PassThrough, mode.PolicyObserve, mode.Labyrinth, false, nil)
	p, _ := testProxy(t, origin.URL, observe)
	_, body, ck := hitProxy(p, "/isolate/status", "198.51.100.24", "", nil)
	if originHits == 0 {
		t.Fatal("attack pack claimed without isolate")
	}
	if strings.TrimSpace(string(body)) == "ok" && !strings.Contains(string(body), "origin-ok") {
		t.Fatal("attack pack served without isolate")
	}

	isolateOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("isolate-ok"))
	}))
	defer isolateOrigin.Close()
	u, err := url.Parse(isolateOrigin.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctrl := mode.NewController(mode.PassThrough, mode.PolicyEnforce, mode.Attack, true, u)
	p2, _ := testProxy(t, origin.URL, ctrl)
	ck = tripClient(t, p2, "198.51.100.25")
	originHits = 0
	res, body, _ := hitProxy(p2, "/isolate/status", "198.51.100.25", "", ck)
	if originHits != 0 {
		t.Fatal("isolate pack forwarded to real origin")
	}
	if res.StatusCode != 200 || strings.TrimSpace(string(body)) != "ok" {
		t.Fatalf("isolate pack %d %s", res.StatusCode, body)
	}

	var isolateHits int
	isolateOrigin2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		isolateHits++
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>isolate-ok</body></html>"))
	}))
	defer isolateOrigin2.Close()
	u2, _ := url.Parse(isolateOrigin2.URL)
	ctrl3 := mode.NewController(mode.PassThrough, mode.PolicyEnforce, mode.Attack, true, u2)
	p3, _ := testProxy(t, origin.URL, ctrl3)
	ck = tripClient(t, p3, "198.51.100.26")
	res, body, _ = hitProxy(p3, "/", "198.51.100.26", "Mozilla/5.0 Chrome/120.0.0.0", ck)
	if isolateHits == 0 {
		t.Fatal("isolate origin not used")
	}
	if !strings.Contains(string(body), "isolate-ok") {
		t.Fatalf("isolate body %s", body)
	}
	_, body2, _ := hitProxy(p3, "/", "198.51.100.26", "curl/8.0.0", ck)
	if string(body) != string(body2) {
		t.Fatalf("isolate not byte-stable\n%s\n%s", body, body2)
	}
	_ = res
}

func TestByteStableDecoyChromeAndCurl(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("origin-ok"))
	}))
	defer origin.Close()
	p, _ := testProxy(t, origin.URL, nil)
	_, _, ck := hitProxy(p, "/", "198.51.100.27", "Mozilla/5.0 Chrome/120.0.0.0", nil)
	_, a, _ := hitProxy(p, "/.env", "198.51.100.27", "Mozilla/5.0 Chrome/120.0.0.0", ck)
	_, b, _ := hitProxy(p, "/.env", "198.51.100.27", "curl/8.4.0", ck)
	if string(a) != string(b) {
		t.Fatalf("ua special-case\n%s\n%s", a, b)
	}
	_, c, _ := hitProxy(p, "/.env", "198.51.100.27", "curl/8.4.0", ck)
	if string(a) != string(c) {
		t.Fatal("repeat not stable")
	}
}

func TestSignatureDenyListOnDecoyBodies(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("origin-ok"))
	}))
	defer origin.Close()
	denyPath := filepath.Join(filepath.Dir(sinklet.DiscoverDir()), "signatures", "deny.yaml")
	list, err := signatures.Load(denyPath)
	if err != nil {
		t.Fatal(err)
	}
	site := testSite(origin.URL, nil)
	store, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	p, err := New("127.0.0.1:0", Options{
		Sites: []*config.Site{site}, DB: store, CookieName: "sid",
		Engine: testEngine(t), Tripwire: tripwire.New(2), Signatures: list,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _, ck := hitProxy(p, "/", "198.51.100.28", "", nil)
	paths := []string{"/.git/HEAD", "/.env", "/backup/", "/debug/pprof/", "/actuator/health", "/openapi.json", "/phpinfo.php", "/wp-includes/wlwmanifest.xml"}
	for _, path := range paths {
		_, body, _ := hitProxy(p, path, "198.51.100.28", "", ck)
		if list.Blocked(string(body)) {
			t.Fatalf("%s matched deny-list: %s", path, body)
		}
		if ContainsHoneydetect(string(body)) || ContainsAttestation(string(body)) {
			t.Fatalf("%s banner/attestation %s", path, body)
		}
	}
}

func TestAttackWithoutAckStaysPassThrough(t *testing.T) {
	var originHits int
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits++
		_, _ = w.Write([]byte("origin-ok"))
	}))
	defer origin.Close()
	ctrl := mode.NewController(mode.PassThrough, mode.PolicyEnforce, mode.Attack, false, nil)
	p, _ := testProxy(t, origin.URL, ctrl)
	ck := tripClient(t, p, "198.51.100.29")
	originHits = 0
	_, body, _ := hitProxy(p, "/", "198.51.100.29", "", ck)
	if originHits == 0 || !strings.Contains(string(body), "origin-ok") {
		t.Fatalf("unacked attack must fail-open, hits=%d body=%s", originHits, body)
	}
}

func TestPerSitePolicyAndLiveCatalogUpdate(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("origin-ok"))
	}))
	defer origin.Close()
	site, err := config.SiteSpec{
		Hostname:      "app.example.local",
		Origin:        origin.URL,
		PreserveHost:  true,
		Policy:        mode.PolicyObserve,
		DefaultMode:   mode.PassThrough,
		AfterTrip:     mode.Block,
		TripThreshold: 2,
	}.Build()
	if err != nil {
		t.Fatal(err)
	}
	cat := config.NewCatalog([]*config.Site{site})
	store, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	p, err := New("127.0.0.1:0", Options{
		Catalog:    cat,
		DB:         store,
		CookieName: "sid",
		Engine:     testEngine(t),
		Tripwire:   tripwire.New(2),
		Mode:       mode.NewController(mode.PassThrough, mode.PolicyEnforce, mode.Block, false, nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	ck := tripClient(t, p, "198.51.100.40")
	cl, err := store.GetClientByCookie(ck.Value)
	if err != nil {
		t.Fatal(err)
	}
	g, err := store.GetGroupByToken(cl.HMACToken)
	if err != nil {
		t.Fatal(err)
	}
	if g.Mode != mode.PassThrough {
		t.Fatalf("site observe should win over global enforce, got %s", g.Mode)
	}

	next, err := config.SiteSpec{
		Hostname:      "app.example.local",
		Origin:        origin.URL,
		PreserveHost:  true,
		Policy:        mode.PolicyEnforce,
		DefaultMode:   mode.PassThrough,
		AfterTrip:     mode.Block,
		TripThreshold: 2,
	}.Build()
	if err != nil {
		t.Fatal(err)
	}
	cat.Upsert(next)
	ck = tripClient(t, p, "198.51.100.41")
	res, _, _ := hitProxy(p, "/", "198.51.100.41", "", ck)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("live enforce update should block after trip, status=%d", res.StatusCode)
	}
}
