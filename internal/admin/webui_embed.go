//go:build embedui

package admin

import (
	"embed"
	"io/fs"
	"net/http"
)

//go:embed all:webui/dist
var webuiDist embed.FS

func webuiHandler() http.Handler {
	root, err := fs.Sub(webuiDist, "webui/dist")
	if err != nil {
		return stubUI()
	}
	if _, err := fs.Stat(root, "index.html"); err != nil {
		return stubUI()
	}
	return serveSPA(root)
}
