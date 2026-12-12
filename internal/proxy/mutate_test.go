package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMutateRequestHeadersCookiesQueryPath(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://origin.example/old?a=1&b=2", nil)
	req.Header.Set("X-Keep", "yes")
	req.Header.Set("X-Drop", "gone")
	req.AddCookie(&http.Cookie{Name: "keep", Value: "1"})
	req.AddCookie(&http.Cookie{Name: "drop", Value: "2"})

	method := http.MethodPost
	path := "/new"
	got, sc, err := MutateRequest(req, RequestMutation{
		Method:    &method,
		Path:      &path,
		QuerySet:  map[string]string{"b": "3", "c": "4"},
		QueryDel:  []string{"a"},
		HeaderSet: map[string]string{"X-New": "n"},
		HeaderDel: []string{"X-Drop"},
		CookieSet: []http.Cookie{{Name: "sid", Value: "abc"}},
		CookieDel: []string{"drop"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if sc != nil {
		t.Fatal("unexpected short-circuit")
	}
	if got.Method != http.MethodPost {
		t.Fatalf("method %s", got.Method)
	}
	if got.URL.Path != "/new" {
		t.Fatalf("path %s", got.URL.Path)
	}
	qs := got.URL.Query()
	if qs.Get("a") != "" || qs.Get("b") != "3" || qs.Get("c") != "4" {
		t.Fatalf("query %s", got.URL.RawQuery)
	}
	if got.Header.Get("X-Drop") != "" || got.Header.Get("X-New") != "n" || got.Header.Get("X-Keep") != "yes" {
		t.Fatalf("headers %+v", got.Header)
	}
	if _, err := got.Cookie("drop"); err == nil {
		t.Fatal("drop cookie still present")
	}
	c, err := got.Cookie("sid")
	if err != nil || c.Value != "abc" {
		t.Fatalf("sid cookie: %v %+v", err, c)
	}
}

func TestMutateRequestJSONBody(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "http://origin.example/api", strings.NewReader(`{"keep":1}`))
	req.Header.Set("Content-Type", "application/json")
	_, _, err := MutateRequest(req, RequestMutation{
		Body: &BodyMutation{JSON: map[string]interface{}{"user": "alice"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(req.Body)
	if !strings.Contains(string(b), `"user":"alice"`) || !strings.Contains(string(b), `"keep":1`) {
		t.Fatalf("body %s", b)
	}
}

func TestMutateRequestFormBody(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "http://origin.example/login", strings.NewReader("user=a&pass=b"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	_, _, err := MutateRequest(req, RequestMutation{
		Body: &BodyMutation{Form: map[string]string{"pass": "c", "extra": "1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(req.Body)
	s := string(b)
	if !strings.Contains(s, "pass=c") || !strings.Contains(s, "extra=1") || !strings.Contains(s, "user=a") {
		t.Fatalf("body %s", s)
	}
}

func TestMutateRequestRawAndShortCircuit(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://origin.example/secret", nil)
	_, resp, err := MutateRequest(req, RequestMutation{
		Body:         &BodyMutation{Raw: []byte("ignored"), RawSet: true},
		ShortCircuit: &ShortCircuit{Status: 404, MIME: "text/plain", Body: []byte("Not Found\n")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil || resp.StatusCode != 404 {
		t.Fatalf("short-circuit %+v", resp)
	}
	b, _ := io.ReadAll(resp.Body)
	if string(b) != "Not Found\n" {
		t.Fatalf("body %s", b)
	}
	if ContainsHoneydetect(string(b)) {
		t.Fatal("honeydetect signature in short-circuit")
	}
}

func TestMutateRequestJSONFailOpen(t *testing.T) {
	orig := "not-json"
	req := httptest.NewRequest(http.MethodPost, "http://origin.example/api", strings.NewReader(orig))
	req.Header.Set("Content-Type", "application/json")
	_, _, err := MutateRequest(req, RequestMutation{
		Body: &BodyMutation{JSON: map[string]interface{}{"x": 1}},
	})
	if err == nil {
		t.Fatal("expected json error")
	}
	b, _ := io.ReadAll(req.Body)
	if string(b) != orig {
		t.Fatalf("fail-open body %s", b)
	}
}

func TestMutateResponse(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
	}
	resp.Header.Set("Content-Type", "application/json")
	resp.Header.Set("X-Drop", "1")
	resp.Header.Add("Set-Cookie", "a=1; Path=/")
	st := 201
	got, err := MutateResponse(resp, ResponseMutation{
		Status:    &st,
		HeaderDel: []string{"X-Drop"},
		HeaderSet: map[string]string{"X-New": "2"},
		CookieSet: []http.Cookie{{Name: "sid", Value: "z", Path: "/"}},
		Body:      &BodyMutation{JSON: map[string]interface{}{"ok": false}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.StatusCode != 201 {
		t.Fatalf("status %d", got.StatusCode)
	}
	if got.Header.Get("X-Drop") != "" || got.Header.Get("X-New") != "2" {
		t.Fatalf("headers %+v", got.Header)
	}
	found := false
	for _, c := range got.Cookies() {
		if c.Name == "sid" && c.Value == "z" {
			found = true
		}
	}
	if !found {
		t.Fatalf("cookies %v", got.Cookies())
	}
	b, _ := io.ReadAll(got.Body)
	if !strings.Contains(string(b), `"ok":false`) {
		t.Fatalf("body %s", b)
	}
}

func TestInjectInertCommentStableAndSafe(t *testing.T) {
	html := []byte("<html><body>hi</body></html>")
	a := InjectInertComment(html, "text/html", "build 7c4e1a2")
	b := InjectInertComment(html, "text/html", "build 7c4e1a2")
	if string(a) != string(b) {
		t.Fatal("inject not stable")
	}
	if !strings.Contains(string(a), "<!-- build 7c4e1a2 -->") {
		t.Fatalf("missing comment %s", a)
	}
	if strings.Contains(string(a), "<script") {
		t.Fatal("must not inject script")
	}
	js := InjectInertComment([]byte("console.log(1)"), "application/javascript", "build 7c4e1a2")
	if string(js) != "console.log(1)" {
		t.Fatalf("must not inject into javascript: %s", js)
	}
	jsonBody := InjectInertComment([]byte(`{"a":1}`), "application/json", "build 7c4e1a2")
	if string(jsonBody) != `{"a":1}` {
		t.Fatalf("json mutated %s", jsonBody)
	}
	poison := InjectInertComment(html, "text/html", "My Resource/")
	if strings.Contains(string(poison), "My Resource/") {
		t.Fatal("honeydetect planted")
	}
}

func TestSetJSONVariable(t *testing.T) {
	out, err := SetJSONVariable([]byte(`{"a":1}`), "b", "x")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"b":"x"`) {
		t.Fatalf("%s", out)
	}
}

func TestAutoFilterNeverEnabled(t *testing.T) {
	p := &Proxy{}
	if p.AutoFilterEnabled() {
		t.Fatal("auto_filter must never be enabled")
	}
}
