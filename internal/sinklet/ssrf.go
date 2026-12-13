package sinklet

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
)

const (
	generatorSSRFFetch = "ssrf-fetch"
	ssrfBodyLimit      = 8192
)

func renderSSRFFetch(p *Pack, seed []byte, req *http.Request) (string, bool) {
	target := extractSSRFTarget(req)
	if looksLikeMetadataProbe(target) {
		return renderIMDSCredentials(p, seed), true
	}
	service := "preview"
	if req != nil && strings.EqualFold(req.Method, http.MethodPost) {
		service = "fetch"
	}
	payload := map[string]any{
		"ok":           true,
		"service":      service,
		"status":       200,
		"content_type": "text/html",
		"body":         "<!doctype html><title>preview</title><p>snapshot</p>",
	}
	if echo := truncateSSRFTarget(target); echo != "" {
		payload["url"] = echo
	}
	b, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return "{}\n", false
	}
	return string(b) + "\n", false
}

func extractSSRFTarget(req *http.Request) string {
	if req == nil {
		return ""
	}
	keys := []string{"url", "uri", "dest", "destination", "target", "path", "href", "src", "fetch", "resource"}
	if req.URL != nil {
		q := req.URL.Query()
		for _, k := range keys {
			if v := strings.TrimSpace(q.Get(k)); v != "" {
				return v
			}
		}
	}
	raw := peekReqBody(req, ssrfBodyLimit)
	if len(raw) == 0 {
		return ""
	}
	var obj map[string]any
	if json.Unmarshal(raw, &obj) == nil {
		for _, k := range keys {
			if v, ok := obj[k].(string); ok {
				if v = strings.TrimSpace(v); v != "" {
					return v
				}
			}
		}
	}
	form, err := url.ParseQuery(string(raw))
	if err == nil {
		for _, k := range keys {
			if v := strings.TrimSpace(form.Get(k)); v != "" {
				return v
			}
		}
	}
	s := strings.TrimSpace(string(raw))
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "/") {
		return s
	}
	return ""
}

func looksLikeMetadataProbe(s string) bool {
	s = strings.ToLower(s)
	if s == "" {
		return false
	}
	for _, n := range []string{
		"169.254.169.254",
		"/latest/meta-data",
		"/latest/api/token",
		"metadata.google.internal",
		"/computeMetadata/",
		"/metadata/instance",
		"/metadata/identity",
	} {
		if strings.Contains(s, strings.ToLower(n)) {
			return true
		}
	}
	return false
}

func truncateSSRFTarget(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 256 {
		return s[:256]
	}
	return s
}

func peekReqBody(req *http.Request, limit int64) []byte {
	if req == nil || req.Body == nil {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(req.Body, limit+1))
	_ = req.Body.Close()
	if int64(len(raw)) > limit {
		raw = raw[:limit]
	}
	req.Body = io.NopCloser(bytes.NewReader(raw))
	req.ContentLength = int64(len(raw))
	if err != nil {
		return raw
	}
	return raw
}
