package proxy

import (
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/AnthraX1/Attack_Barrier/internal/db"
)

const httpLogBodyLimit = canaryScanLimit

type httpCapture struct {
	Hostname      string
	Method        string
	URL           string
	Path          string
	Log           string
	BodyTruncated bool
}

func captureHTTP(req *http.Request, origHost string) httpCapture {
	if req == nil {
		return httpCapture{}
	}
	host := origHost
	if host == "" {
		host = req.Host
	}
	uri := "/"
	path := "/"
	if req.URL != nil {
		uri = req.URL.RequestURI()
		if req.URL.Path != "" {
			path = req.URL.Path
		}
	}
	proto := req.Proto
	if proto == "" {
		proto = "HTTP/1.1"
	}
	body, truncated := peekBodyLimited(req, httpLogBodyLimit)

	var b strings.Builder
	fmt.Fprintf(&b, "%s %s %s\r\n", req.Method, uri, proto)
	fmt.Fprintf(&b, "Host: %s\r\n", host)
	keys := make([]string, 0, len(req.Header))
	for k := range req.Header {
		if http.CanonicalHeaderKey(k) == "Host" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range req.Header.Values(k) {
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
		}
	}
	b.WriteString("\r\n")
	b.Write(body)

	scheme := "http"
	if req.TLS != nil || (req.URL != nil && req.URL.Scheme == "https") {
		scheme = "https"
	}
	abs := uri
	if host != "" {
		abs = scheme + "://" + host + uri
	}
	return httpCapture{
		Hostname:      host,
		Method:        req.Method,
		URL:           abs,
		Path:          path,
		Log:           b.String(),
		BodyTruncated: truncated,
	}
}

func tripWithHTTP(base db.Trip, req *http.Request, origHost string) db.Trip {
	cap := captureHTTP(req, origHost)
	base.Hostname = cap.Hostname
	base.Method = cap.Method
	base.URL = cap.URL
	base.HTTPLog = cap.Log
	base.BodyTruncated = cap.BodyTruncated
	if base.Path == "" {
		base.Path = cap.Path
	}
	return base
}

func origHostOf(ps *requestCtx, req *http.Request) string {
	if ps != nil && ps.OrigHost != "" {
		return ps.OrigHost
	}
	if req != nil {
		return req.Host
	}
	return ""
}
