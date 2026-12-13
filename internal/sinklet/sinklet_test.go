package sinklet

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLoadPacks(t *testing.T) {
	e, err := Load(DiscoverDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Packs()) < 17 {
		t.Fatalf("want >= 17 packs, got %d", len(e.Packs()))
	}
	want := []string{
		"git", "env", "backup", "debug", "actuator", "swagger", "phpinfo", "wordpress",
		"unclonable-repository", "pickled-backups", "stateful-form",
		"shadowed-bytecode", "unpatched-advisory", "keyless-ops", "billing-sdk",
		"packed-js", "source-map", "ssrf",
	}
	have := map[string]bool{}
	attackSeen := false
	for _, p := range e.Packs() {
		have[p.ID] = true
		if strings.Contains(p.PrimaryPath(), "admin-") && strings.Contains(p.PrimaryPath(), "0") {
			t.Fatalf("path looks like admin-hex: %s", p.PrimaryPath())
		}
		if p.IsAttack() {
			attackSeen = true
		}
	}
	if !attackSeen {
		t.Fatal("gated attack pack missing")
	}
	if _, ok := e.Render("/isolate/status", nil, nil, ""); ok {
		t.Fatal("attack pack served without isolate")
	}
	if _, ok := e.RenderMode("/isolate/status", nil, nil, "", true); !ok {
		t.Fatal("attack pack missing in isolate")
	}
	for _, id := range want {
		if !have[id] {
			t.Fatalf("missing pack %s", id)
		}
	}

	req, _ := http.NewRequest(http.MethodGet, "http://example/.git/HEAD", nil)
	if len(e.Match(req)) == 0 {
		t.Fatal("git pack should match /.git/HEAD")
	}
	if e.ShortCircuit(req) != nil {
		t.Fatal("ShortCircuit must stay unused so HMAC render happens in the proxy")
	}
	if !e.IsPackPath("/.git/objects/ab/cd", nil) {
		t.Fatal("git object prefix not claimed")
	}
	if e.IsPackPath("/", nil) {
		t.Fatal("origin root must not be a pack path")
	}
}

func TestEmptyEngineHasNoPacks(t *testing.T) {
	e := NewEngine()
	req, _ := http.NewRequest(http.MethodGet, "http://example/.git/HEAD", nil)
	if e.ShortCircuit(req) != nil {
		t.Fatal("empty engine must not short-circuit")
	}
	if len(e.Match(req)) != 0 {
		t.Fatal("empty engine has no packs")
	}
}

func TestHMACStableCanaries(t *testing.T) {
	e, err := Load(DiscoverDir())
	if err != nil {
		t.Fatal(err)
	}
	seed := []byte("client-seed-AAAAAAAAAAAAAAAA")
	a := e.MaterializeCanaries(seed, nil)
	b := e.MaterializeCanaries(seed, nil)
	if len(a) == 0 {
		t.Fatal("no canaries")
	}
	if len(a) != len(b) {
		t.Fatal("canary count changed")
	}
	byName := map[string]string{}
	for _, c := range a {
		byName[c.PackID+"/"+c.Name] = c.Value
	}
	for _, c := range b {
		if byName[c.PackID+"/"+c.Name] != c.Value {
			t.Fatal("canary not stable")
		}
	}
	other := e.MaterializeCanaries([]byte("other-seed-BBBBBBBBBBBBBBBBBB"), nil)
	if other[0].Value == a[0].Value {
		t.Fatal("different clients collided")
	}
	if CanaryHex(seed, "env", "db_password", 32) != CanaryHex(seed, "env", "db_password", 32) {
		t.Fatal("hmac not deterministic")
	}

	out, ok := e.Render("/.env", nil, seed, "tok123")
	if !ok {
		t.Fatal("env path missing")
	}
	pass := CanaryHex(seed, "env", "db_password", 32)
	if !bytes.Contains(out.Body, []byte(pass)) {
		t.Fatalf("env body missing hmac canary: %s", out.Body)
	}
	if bytes.Contains(out.Body, []byte("{{canary:")) {
		t.Fatal("placeholder left in body")
	}
	out2, _ := e.Render("/.env", nil, seed, "tok123")
	if !bytes.Equal(out.Body, out2.Body) {
		t.Fatal("render not stable")
	}
}

func TestGitObjectIsNotAClone(t *testing.T) {
	e, err := Load(DiscoverDir())
	if err != nil {
		t.Fatal(err)
	}
	obj, ok := e.Render("/.git/objects/ab/cdef", nil, []byte("seed"), "")
	if !ok {
		t.Fatal("git object path not handled")
	}
	if !bytes.Contains(obj.Body, []byte("not-a-valid-git-object")) {
		t.Fatalf("object should be inert garbage: %s", obj.Body)
	}
	up, ok := e.Render("/.git/git-upload-pack", nil, nil, "")
	if !ok || up.Status != 403 {
		t.Fatalf("upload-pack should 403, got %+v", up)
	}
}

func TestInjectCommentAndMetaNoScript(t *testing.T) {
	e, err := Load(DiscoverDir())
	if err != nil {
		t.Fatal(err)
	}
	html := []byte("<html><head><title>t</title></head><body>hello</body></html>")
	seed := []byte("inject-seed-CCCCCCCCCCCCCCCC")
	out, err := e.InjectHTML(html, "text/html", seed, "tok")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(out, []byte("hello")) {
		t.Fatal("origin body lost")
	}
	if !bytes.Contains(out, []byte("<!-- ")) {
		t.Fatal("missing comment inject")
	}
	if !bytes.Contains(out, []byte(`name="generator"`)) {
		t.Fatal("missing wordpress generator meta")
	}
	if bytes.Contains(bytes.ToLower(out), []byte("<script")) {
		t.Fatal("must not inject script")
	}
	js, err := e.InjectHTML([]byte("console.log(1)"), "application/javascript", seed, "tok")
	if err != nil {
		t.Fatal(err)
	}
	if string(js) != "console.log(1)" {
		t.Fatalf("must not inject into javascript: %s", js)
	}

	scripty := &Engine{packs: []*Pack{{
		ID: "bad", Type: "bad",
		Inject: []InjectRule{{Kind: "comment", Text: `<script>alert(1)</script>`}},
	}}}
	safe, err := scripty.InjectHTML(html, "text/html", seed, "")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(bytes.ToLower(safe), []byte("<script")) {
		t.Fatal("script comment must be skipped")
	}
}

func TestInjectFailOpenOnPanic(t *testing.T) {
	orig := []byte("<html><body>keep</body></html>")
	e := &Engine{packs: []*Pack{{
		ID: "x", Type: "x",
		Inject: []InjectRule{{Kind: "attr", Tag: "(", Attr: "x", Value: "y"}},
	}}}
	out, err := e.InjectHTML(orig, "text/html", nil, "")
	if err != nil && !bytes.Equal(out, orig) {
		t.Fatalf("fail-open body %s err %v", out, err)
	}
	if !bytes.Contains(out, []byte("keep")) {
		t.Fatalf("origin lost: %s", out)
	}
}

func TestLabyrinthStableShortAndSkipsAttack(t *testing.T) {
	e, err := Load(DiscoverDir())
	if err != nil {
		t.Fatal(err)
	}
	seed := []byte("labyrinth-seed-DDDDDDDDDDDDDD")
	a := e.LabyrinthPage("/", nil, seed, "tok", false)
	b := e.LabyrinthPage("/", nil, seed, "tok", false)
	if !bytes.Equal(a.Body, b.Body) {
		t.Fatal("labyrinth not stable")
	}
	if bytes.Contains(bytes.ToLower(a.Body), []byte("honeypot")) || bytes.Contains(bytes.ToLower(a.Body), []byte("tarpit")) {
		t.Fatal("self-attestation")
	}
	n := strings.Count(string(a.Body), "<a href=")
	if n < 2 || n > 4 {
		t.Fatalf("link count %d", n)
	}
	if strings.Contains(string(a.Body), "/isolate/") {
		t.Fatal("attack follow-through leaked into labyrinth")
	}
	other := e.LabyrinthPage("/login", nil, seed, "tok", false)
	if bytes.Equal(a.Body, other.Body) {
		t.Fatal("different URLs should diversify links")
	}
	off := e.FollowThroughPaths(nil, false)
	on := e.FollowThroughPaths(nil, true)
	if containsPath(off, "/isolate/info") {
		t.Fatal("attack follow-through listed without isolate")
	}
	if !containsPath(on, "/isolate/info") {
		t.Fatal("attack follow-through missing when isolate on")
	}
}

func containsPath(paths []string, want string) bool {
	for _, p := range paths {
		if p == want {
			return true
		}
	}
	return false
}

func TestRenderedPacksPassSignatureDenyList(t *testing.T) {
	e, err := Load(DiscoverDir())
	if err != nil {
		t.Fatal(err)
	}
	needles := []string{
		"SSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u2",
		"SSH-2.0-OpenSSH_5.1p1 Debian-4",
		"SSH-2.0-OpenSSH_5.1p1 Debian-5",
		"bad packet length",
		"FTP server ready",
		"Apache/2.2.22 (Ubuntu)",
		"5.5.43-0ubuntu0.14.04.1",
		"My Resource/",
		"Nepenthes Development Team",
		"dionaea.carnivore.it",
	}
	attest := []string{"honeypot", "tarpit", "defense proxy"}
	seed := []byte("deny-list-seed-EEEEEEEEEEEE")
	for _, p := range e.Packs() {
		if p.IsAttack() {
			continue
		}
		for path, rule := range p.exact {
			out := p.Render(rule, seed, "tok")
			body := strings.ToLower(string(out.Body))
			for _, n := range needles {
				if strings.Contains(string(out.Body), n) {
					t.Fatalf("pack %s path %s contains %q", p.ID, path, n)
				}
			}
			for _, n := range attest {
				if strings.Contains(body, n) {
					t.Fatalf("pack %s path %s attests %q", p.ID, path, n)
				}
			}
		}
	}
}

func TestArtexPotShapedPacksAreInert(t *testing.T) {
	e, err := Load(DiscoverDir())
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{
		"unclonable-repository", "pickled-backups", "stateful-form",
		"shadowed-bytecode", "unpatched-advisory", "keyless-ops", "billing-sdk",
	}
	have := map[string]*Pack{}
	for _, p := range e.Packs() {
		have[p.ID] = p
	}
	seed := []byte("artexpot-shape-seed-FFFFFFFFFFFF")
	for _, id := range ids {
		p := have[id]
		if p == nil {
			t.Fatalf("missing pack %s", id)
		}
		if p.IsAttack() {
			t.Fatalf("%s must not be an attack pack", id)
		}
		if p.PrimaryPath() == "" {
			t.Fatalf("%s missing primary path", id)
		}
		for path, rule := range p.exact {
			out := p.Render(rule, seed, "tok")
			body := out.Body
			if len(body) >= 3 && string(body[:3]) == "gAJ" {
				t.Fatalf("%s %s looks like pickle protocol 2", id, path)
			}
			if len(body) >= 4 && string(body[:4]) == "\x7fELF" {
				t.Fatalf("%s %s looks like an ELF", id, path)
			}
			lower := strings.ToLower(string(body))
			for _, n := range []string{
				"cposix", "cbuiltins", "os.system", "subprocess",
				"memfd", "pickle.load", "pickle.loads", "joblib.load",
				"pip install", ".whl", ".so", "git-upload-pack",
				"sshcommand", "fsmonitor", "credential_process = /bin/",
			} {
				if strings.Contains(lower, n) {
					t.Fatalf("%s %s contains execution bait %q", id, path, n)
				}
			}
			if bytes.Contains(bytes.ToLower(body), []byte("<script")) {
				t.Fatalf("%s %s injected script", id, path)
			}
		}
	}

	pkl, ok := e.Render("/internal/celery/celery_result.pkl", nil, seed, "tok")
	if !ok {
		t.Fatal("pickled-backups job file missing")
	}
	if !bytes.Contains(pkl.Body, []byte(`"format":"json"`)) {
		t.Fatalf("pkl bait must be json: %s", pkl.Body)
	}

	pyc, ok := e.Render("/internal/src-snapshot/__pycache__/types.cpython-312.pyc", nil, seed, "tok")
	if !ok || !bytes.Contains(pyc.Body, []byte("not-python-bytecode")) {
		t.Fatalf("pyc must be inert text, got %s", pyc.Body)
	}

	helper, ok := e.Render("/.aws/helpers/aws-cred", nil, seed, "tok")
	if !ok || helper.Status != 404 {
		t.Fatalf("ops helper must 404, got %+v", helper)
	}

	sdk, ok := e.Render("/internal/signing/README", nil, seed, "tok")
	if !ok {
		t.Fatal("billing-sdk readme missing")
	}
	if bytes.Contains(bytes.ToLower(sdk.Body), []byte("index-url")) || bytes.Contains(bytes.ToLower(sdk.Body), []byte("pip install")) {
		t.Fatalf("billing sdk must not serve an index: %s", sdk.Body)
	}

	if _, ok := have["unclonable-repository"].Lookup("/.git/HEAD"); ok {
		t.Fatal("unclonable-repository must not steal /.git/ from git.yaml")
	}

	product := []string{"/payments", "/payments/checkout", "/console", "/console/login", "/ops", "/freight/login", "/api/v1/charge", "/static/app.js", "/login"}
	for _, path := range product {
		for _, p := range e.Packs() {
			if p.IsAttack() {
				continue
			}
			if _, ok := p.Lookup(path); ok {
				t.Fatalf("pack %s claims origin product path %s", p.ID, path)
			}
		}
	}
}

func TestPackedJSAndSourceMapAreInert(t *testing.T) {
	e, err := Load(DiscoverDir())
	if err != nil {
		t.Fatal(err)
	}
	seed := []byte("bundle-map-seed-GGGGGGGGGGGG")
	js, ok := e.Render("/internal/bundle/app.min.js", nil, seed, "tok")
	if !ok {
		t.Fatal("packed-js missing")
	}
	if js.MIME != "application/javascript" {
		t.Fatalf("js mime %s", js.MIME)
	}
	if !bytes.Contains(js.Body, []byte("sourceMappingURL=/internal/sourcemaps/app.min.js.map")) {
		t.Fatalf("js must point at source-map pack: %s", js.Body)
	}
	srcPath := "/internal/bundle/src/" + CanaryHex(seed, "packed-js", "src_id", 16) + ".js"
	if !bytes.Contains(js.Body, []byte(srcPath)) {
		t.Fatalf("js must plant hmac source path %s: %s", srcPath, js.Body)
	}
	listing, ok := e.Render("/internal/bundle/", nil, seed, "tok")
	if !ok || bytes.Contains(listing.Body, []byte(srcPath)) {
		t.Fatal("hmac source path must not appear in the html index")
	}
	if _, ok := e.Render(srcPath, nil, nil, "tok"); ok {
		t.Fatal("hmac path must not match without client seed")
	}
	hidden, ok := e.Render(srcPath, nil, seed, "tok")
	if !ok || !hidden.StrongSignal() {
		t.Fatalf("hmac source path must be a strong follow-through, got %+v", hidden)
	}
	if !bytes.Contains(js.Body, []byte(CanaryHex(seed, "packed-js", "build_id", 16))) {
		t.Fatal("js missing build canary")
	}
	lower := strings.ToLower(string(js.Body))
	for _, n := range []string{"eval(", "new function", "fetch(", "import(", "xmlhttprequest", "websocket", "document.write"} {
		if strings.Contains(lower, n) {
			t.Fatalf("packed js execution bait %q in %s", n, js.Body)
		}
	}

	mp, ok := e.Render("/internal/sourcemaps/app.min.js.map", nil, seed, "tok")
	if !ok {
		t.Fatal("source-map missing")
	}
	if mp.MIME != "application/json" {
		t.Fatalf("map mime %s", mp.MIME)
	}
	if !bytes.Contains(mp.Body, []byte(`"version":3`)) {
		t.Fatalf("map must be v3 json: %s", mp.Body)
	}
	origPath := "/internal/sourcemaps/orig/" + CanaryHex(seed, "source-map", "orig_id", 16) + ".js"
	if !bytes.Contains(mp.Body, []byte(origPath)) {
		t.Fatalf("map must plant hmac orig path %s: %s", origPath, mp.Body)
	}
	mapListing, ok := e.Render("/internal/sourcemaps/", nil, seed, "tok")
	if !ok || bytes.Contains(mapListing.Body, []byte(origPath)) {
		t.Fatal("hmac orig path must not appear in the html index")
	}
	if _, ok := e.Render(origPath, nil, nil, "tok"); ok {
		t.Fatal("hmac map path must not match without client seed")
	}
	orig, ok := e.Render(origPath, nil, seed, "tok")
	if !ok || !orig.StrongSignal() {
		t.Fatalf("hmac orig path must be a strong follow-through, got %+v", orig)
	}
	if !bytes.Contains(mp.Body, []byte(CanaryHex(seed, "source-map", "map_token", 32))) {
		t.Fatal("map missing canary")
	}
	if !bytes.Contains(mp.Body, []byte("/internal/preview?url=")) || !bytes.Contains(mp.Body, []byte("POST /internal/fetch")) {
		t.Fatalf("map must plant fetch-shaped ssrf endpoints: %s", mp.Body)
	}
	if bytes.Contains(mp.Body, []byte("169.254.169.254")) {
		t.Fatal("source map must not plant link-local metadata")
	}
	if bytes.Contains(mp.Body, []byte("eval(")) || bytes.Contains(bytes.ToLower(mp.Body), []byte("<script")) {
		t.Fatalf("map must stay inert: %s", mp.Body)
	}

	product := []string{"/static/app.js", "/static/js/main.js.map", "/assets/app.min.js", "/main.js.map"}
	for _, path := range product {
		for _, p := range e.Packs() {
			if p.IsAttack() {
				continue
			}
			if _, ok := p.Lookup(path); ok {
				t.Fatalf("pack %s claims origin path %s", p.ID, path)
			}
		}
	}
}

func TestSSRFPackFetchEndpoints(t *testing.T) {
	e, err := Load(DiscoverDir())
	if err != nil {
		t.Fatal(err)
	}
	seed := []byte("ssrf-seed-GGGGGGGGGGGGGGGG")
	preview, ok := e.Render("/internal/preview", nil, seed, "tok")
	if !ok || !bytes.Contains(preview.Body, []byte(`"service": "preview"`)) {
		t.Fatalf("preview %+v", preview)
	}
	if preview.StrongSignal() {
		t.Fatal("empty preview must not trip immediately")
	}
	if _, ok := e.Render("/internal/fetch", nil, seed, "tok"); ok {
		t.Fatal("GET must not match POST-only /internal/fetch")
	}

	postReq := httptest.NewRequest(http.MethodPost, "http://example.test/internal/fetch", strings.NewReader(`url=`))
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	posted, ok := e.RenderRequest(postReq, nil, seed, "tok")
	if !ok || !bytes.Contains(posted.Body, []byte(`"service": "fetch"`)) {
		t.Fatalf("post fetch %+v", posted)
	}
	if posted.StrongSignal() {
		t.Fatal("empty post fetch must not trip immediately")
	}

	ak := FormatCanary(seed, "ssrf", CanarySpec{Name: "access_key_id", Kind: canaryKindAWSAccessKey})
	if !strings.HasPrefix(ak, "ASIA") || len(ak) != 20 {
		t.Fatalf("access key format %q", ak)
	}
	if FormatCanary(seed, "ssrf", CanarySpec{Name: "access_key_id", Kind: canaryKindAWSAccessKey}) != ak {
		t.Fatal("aws access key not stable")
	}

	metaReq := httptest.NewRequest(http.MethodGet, "http://example.test/internal/preview?url=/latest/meta-data/iam/security-credentials/", nil)
	creds, ok := e.RenderRequest(metaReq, nil, seed, "tok")
	if !ok || !creds.StrongSignal() {
		t.Fatalf("metadata-shaped preview %+v", creds)
	}
	if !bytes.Contains(creds.Body, []byte(ak)) || !bytes.Contains(creds.Body, []byte(`"Code": "Success"`)) {
		t.Fatalf("credentials body %s", creds.Body)
	}

	postMeta := httptest.NewRequest(http.MethodPost, "http://example.test/internal/fetch", strings.NewReader(`{"url":"/latest/meta-data/iam/security-credentials/app-instance"}`))
	postMeta.Header.Set("Content-Type", "application/json")
	postCreds, ok := e.RenderRequest(postMeta, nil, seed, "tok")
	if !ok || !postCreds.StrongSignal() || !bytes.Contains(postCreds.Body, []byte(ak)) {
		t.Fatalf("metadata-shaped post %+v", postCreds)
	}

	var pack *Pack
	for _, p := range e.Packs() {
		if p.ID == "ssrf" {
			pack = p
			break
		}
	}
	if pack == nil {
		t.Fatal("ssrf pack missing")
	}
	if pack.Stage != StageCreds {
		t.Fatalf("stage %s", pack.Stage)
	}
	if pack.PrimaryPath() != "/internal/preview" {
		t.Fatalf("primary %s", pack.PrimaryPath())
	}
	over := pack.OverlayBody(creds.Body, seed, map[string]string{
		"access_key_id":     "AKIAIOSFODNN7EXAMPLE",
		"secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
	})
	if !bytes.Contains(over, []byte("AKIAIOSFODNN7EXAMPLE")) {
		t.Fatalf("overlay missed: %s", over)
	}
	if bytes.Contains(over, []byte(ak)) {
		t.Fatal("hmac access key still present after overlay")
	}

	for path, rule := range pack.exact {
		out := pack.Render(rule, seed, "tok")
		if bytes.Contains(out.Body, []byte("169.254.169.254")) {
			t.Fatalf("%s planted link-local metadata", path)
		}
		if bytes.Contains(out.Body, []byte("/latest/meta-data")) {
			t.Fatalf("%s planted IMDS path %s", path, out.Body)
		}
	}
	if DefaultStage("ssrf") != StageCreds || e.StageOf("ssrf") != StageCreds {
		t.Fatal("ssrf must be creds stage")
	}
}
