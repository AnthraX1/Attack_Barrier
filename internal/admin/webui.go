package admin

import (
	"io/fs"
	"net/http"
	"path"
	"strings"
)

func serveSPA(fsys fs.FS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if p == "" {
			p = "index.html"
		}
		for _, cand := range []string{p, p + "/index.html", p + ".html"} {
			if serveFileIfExists(w, r, fsys, cand) {
				return
			}
		}
		if serveFileIfExists(w, r, fsys, "index.html") {
			return
		}
		http.NotFound(w, r)
	})
}

func serveFileIfExists(w http.ResponseWriter, r *http.Request, fsys fs.FS, name string) bool {
	f, err := fsys.Open(name)
	if err != nil {
		return false
	}
	st, statErr := f.Stat()
	_ = f.Close()
	if statErr != nil || st.IsDir() {
		return false
	}
	http.ServeFileFS(w, r, fsys, name)
	return true
}

func stubUI() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html>
<title>Attack Barrier</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<body style="font-family:ui-sans-serif,system-ui;margin:3rem;line-height:1.5">
<h1>Attack Barrier</h1>
<p>Operator console UI is not embedded in this binary.</p>
<p>During development run <code>cd web &amp;&amp; npm run dev</code> (proxies <code>/api</code> to this listener).</p>
<p>For a single binary: <code>cd web &amp;&amp; npm ci &amp;&amp; npm run build:static</code>, copy <code>web/out</code> to <code>internal/admin/webui/dist</code>, then <code>go build -tags embedui</code>.</p>
<p>Legacy HTML console: <a href="/legacy">/legacy</a> (HTTP Basic Auth).</p>
</body>
`))
	})
}
