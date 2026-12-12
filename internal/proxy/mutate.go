/*
Copyright (c) 2018-2023 Kuba Gretzky. All rights reserved.

This source file is derived from evilginx2 (https://github.com/kgretzky/evilginx2)
core/http_proxy.go mutation primitives (request/response headers, cookies, query,
path, force_post JSON/form body, interceptRequest short-circuit). Originally a
modified version of bettercap (https://github.com/bettercap/bettercap). Credits
go to Simone Margaritelli (@evilsocket) for providing awesome piece of code!

Phishlets, credential capture, gophish, phishing DNS, and auto_filter URL
rewrite (CONVERT_TO_*_URLS / patchUrls) are not included.
*/

package proxy

import (
	"bytes"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var jsonContentType = regexp.MustCompile(`application\/\w*\+?json`)
var formContentType = regexp.MustCompile(`application\/x-www-form-urlencoded`)

// RequestMutation describes field-level changes applied to an inbound request
// before it is forwarded to origin, or a short-circuit that never reaches origin.
type RequestMutation struct {
	Method       *string
	Path         *string
	QuerySet     map[string]string
	QueryDel     []string
	HeaderSet    map[string]string
	HeaderDel    []string
	CookieSet    []http.Cookie
	CookieDel    []string
	Body         *BodyMutation
	ShortCircuit *ShortCircuit
}

// ResponseMutation describes field-level changes applied to an origin response.
type ResponseMutation struct {
	Status    *int
	HeaderSet map[string]string
	HeaderDel []string
	CookieSet []http.Cookie
	CookieDel []string
	Body      *BodyMutation
}

// BodyMutation rewrites form fields, JSON keys, or the raw body.
type BodyMutation struct {
	Form   map[string]string
	JSON   map[string]interface{}
	Raw    []byte
	RawSet bool
}

// ShortCircuit answers at the proxy and is never forwarded to origin.
type ShortCircuit struct {
	Status  int
	MIME    string
	Body    []byte
	Headers http.Header
}

// MutateRequest applies m to req. A non-nil response means the caller must
// short-circuit and not contact origin (interceptRequest).
func MutateRequest(req *http.Request, m RequestMutation) (*http.Request, *http.Response, error) {
	if req == nil {
		return nil, nil, nil
	}
	if m.Method != nil {
		req.Method = *m.Method
	}
	if m.Path != nil {
		req.URL.Path = *m.Path
		req.URL.RawPath = ""
	}
	if len(m.QuerySet) > 0 || len(m.QueryDel) > 0 {
		qs := req.URL.Query()
		for k, v := range m.QuerySet {
			qs.Set(k, v)
		}
		for _, k := range m.QueryDel {
			qs.Del(k)
		}
		req.URL.RawQuery = qs.Encode()
	}
	applyHeaderMutation(req.Header, m.HeaderSet, m.HeaderDel)
	applyRequestCookies(req, m.CookieSet, m.CookieDel)
	if m.Body != nil {
		if err := applyRequestBody(req, m.Body); err != nil {
			return req, nil, err
		}
	}
	if m.ShortCircuit != nil {
		return req, interceptRequest(req, m.ShortCircuit), nil
	}
	return req, nil, nil
}

// MutateResponse applies m to an origin (or short-circuit) response.
func MutateResponse(resp *http.Response, m ResponseMutation) (*http.Response, error) {
	if resp == nil {
		return nil, nil
	}
	if m.Status != nil {
		resp.StatusCode = *m.Status
		resp.Status = http.StatusText(*m.Status)
	}
	if resp.Header == nil {
		resp.Header = make(http.Header)
	}
	applyHeaderMutation(resp.Header, m.HeaderSet, m.HeaderDel)
	applyResponseCookies(resp, m.CookieSet, m.CookieDel)
	if m.Body != nil {
		if err := applyResponseBody(resp, m.Body); err != nil {
			return resp, err
		}
	}
	return resp, nil
}

func applyHeaderMutation(h http.Header, set map[string]string, del []string) {
	if h == nil {
		return
	}
	for _, k := range del {
		h.Del(k)
	}
	for k, v := range set {
		h.Set(k, v)
	}
}

func applyRequestCookies(req *http.Request, set []http.Cookie, del []string) {
	if len(set) == 0 && len(del) == 0 {
		return
	}
	drop := map[string]struct{}{}
	for _, n := range del {
		drop[n] = struct{}{}
	}
	replace := map[string]http.Cookie{}
	for _, c := range set {
		replace[c.Name] = c
		delete(drop, c.Name)
	}
	existing := req.Cookies()
	req.Header.Del("Cookie")
	for _, c := range existing {
		if _, skip := drop[c.Name]; skip {
			continue
		}
		if nc, ok := replace[c.Name]; ok {
			req.AddCookie(&nc)
			delete(replace, c.Name)
			continue
		}
		req.AddCookie(c)
	}
	for _, c := range set {
		if _, ok := replace[c.Name]; ok {
			cc := c
			req.AddCookie(&cc)
		}
	}
}

func applyResponseCookies(resp *http.Response, set []http.Cookie, del []string) {
	if len(set) == 0 && len(del) == 0 {
		return
	}
	drop := map[string]struct{}{}
	for _, n := range del {
		drop[n] = struct{}{}
	}
	replace := map[string]http.Cookie{}
	for _, c := range set {
		replace[c.Name] = c
	}
	cookies := resp.Cookies()
	resp.Header.Del("Set-Cookie")
	for _, ck := range cookies {
		if _, skip := drop[ck.Name]; skip {
			continue
		}
		if nc, ok := replace[ck.Name]; ok {
			resp.Header.Add("Set-Cookie", nc.String())
			delete(replace, ck.Name)
			continue
		}
		resp.Header.Add("Set-Cookie", ck.String())
	}
	for _, c := range set {
		if _, ok := replace[c.Name]; ok {
			cc := c
			resp.Header.Add("Set-Cookie", cc.String())
		}
	}
}

func applyRequestBody(req *http.Request, m *BodyMutation) error {
	body, err := readReplaceBody(req.Body)
	if err != nil {
		return err
	}
	ct := req.Header.Get("Content-Type")
	newBody, err := mutateBytes(body, ct, m)
	if err != nil {
		req.Body = io.NopCloser(bytes.NewReader(body))
		return err
	}
	writeRequestBody(req, newBody)
	return nil
}

func applyResponseBody(resp *http.Response, m *BodyMutation) error {
	body, err := readReplaceBody(resp.Body)
	if err != nil {
		return err
	}
	ct := resp.Header.Get("Content-Type")
	newBody, err := mutateBytes(body, ct, m)
	if err != nil {
		resp.Body = io.NopCloser(bytes.NewReader(body))
		return err
	}
	writeResponseBody(resp, newBody)
	return nil
}

func mutateBytes(body []byte, contentType string, m *BodyMutation) ([]byte, error) {
	if m.RawSet {
		return m.Raw, nil
	}
	if jsonContentType.MatchString(contentType) || (len(m.JSON) > 0 && !formContentType.MatchString(contentType)) {
		out := body
		var err error
		for k, v := range m.JSON {
			out, err = SetJSONVariable(out, k, v)
			if err != nil {
				return body, err
			}
		}
		if len(m.Form) == 0 {
			return out, nil
		}
		body = out
	}
	if formContentType.MatchString(contentType) || len(m.Form) > 0 {
		values, err := url.ParseQuery(string(body))
		if err != nil {
			return body, err
		}
		for k, v := range m.Form {
			values.Set(k, v)
		}
		return []byte(values.Encode()), nil
	}
	return body, nil
}

func readReplaceBody(r io.ReadCloser) ([]byte, error) {
	if r == nil {
		return nil, nil
	}
	defer r.Close()
	return io.ReadAll(r)
}

func writeRequestBody(req *http.Request, body []byte) {
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = int64(len(body))
	req.Header.Set("Content-Length", strconv.FormatInt(req.ContentLength, 10))
	req.Header.Del("Transfer-Encoding")
}

func writeResponseBody(resp *http.Response, body []byte) {
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
	resp.Header.Del("Transfer-Encoding")
}

// interceptRequest is the evilginx2 short-circuit helper, without phishing CORS defaults.
func interceptRequest(req *http.Request, sc *ShortCircuit) *http.Response {
	mime := sc.MIME
	if mime == "" {
		mime = "text/plain"
	}
	status := sc.Status
	if status == 0 {
		status = http.StatusOK
	}
	resp := &http.Response{
		StatusCode:    status,
		Status:        http.StatusText(status),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        make(http.Header),
		Body:          io.NopCloser(bytes.NewReader(sc.Body)),
		ContentLength: int64(len(sc.Body)),
		Request:       req,
		Close:         true,
	}
	resp.Header.Set("Content-Type", mime)
	for k, vs := range sc.Headers {
		for _, v := range vs {
			resp.Header.Add(k, v)
		}
	}
	resp.Header.Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
	return resp
}

func contentMIME(h http.Header) string {
	ct := h.Get("Content-Type")
	return strings.TrimSpace(strings.Split(ct, ";")[0])
}
