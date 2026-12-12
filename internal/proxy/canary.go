package proxy

import (
	"bytes"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

const canaryScanLimit = 64 << 10

var reCanaryToken = regexp.MustCompile(`[A-Za-z0-9_+/.-]{16,80}`)

func peekRequestHaystack(req *http.Request) string {
	if req == nil {
		return ""
	}
	var b strings.Builder
	if req.URL != nil {
		b.WriteString(req.URL.RawQuery)
		b.WriteByte('\n')
		for _, vs := range req.URL.Query() {
			for _, v := range vs {
				b.WriteString(v)
				b.WriteByte('\n')
			}
		}
	}
	if req.Header != nil {
		b.WriteString(req.Header.Get("Authorization"))
		b.WriteByte('\n')
		b.WriteString(req.Header.Get("Cookie"))
		b.WriteByte('\n')
	}
	body := peekBody(req, canaryScanLimit)
	b.Write(body)
	b.WriteByte('\n')
	if err := req.ParseForm(); err == nil {
		for _, vs := range req.Form {
			for _, v := range vs {
				b.WriteString(v)
				b.WriteByte('\n')
			}
		}
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = int64(len(body))
	if req.Header != nil {
		req.Header.Set("Content-Length", strconv.FormatInt(int64(len(body)), 10))
	}
	return b.String()
}

func peekBody(req *http.Request, limit int64) []byte {
	body, _ := peekBodyLimited(req, limit)
	return body
}

func peekBodyLimited(req *http.Request, limit int64) ([]byte, bool) {
	if req == nil || req.Body == nil {
		return nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(req.Body, limit+1))
	_ = req.Body.Close()
	req.Body = io.NopCloser(bytes.NewReader(raw))
	req.ContentLength = int64(len(raw))
	truncated := int64(len(raw)) > limit
	if truncated {
		raw = raw[:limit]
	}
	if err != nil {
		return raw, truncated
	}
	return raw, truncated
}

func canaryCandidates(haystack string) []string {
	if haystack == "" {
		return nil
	}
	found := reCanaryToken.FindAllString(haystack, 64)
	seen := map[string]struct{}{}
	var out []string
	for _, v := range found {
		v = strings.Trim(v, ".,;\"'")
		if len(v) < 16 {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}
