//go:build !embedui

package admin

import "net/http"

func webuiHandler() http.Handler {
	return stubUI()
}
