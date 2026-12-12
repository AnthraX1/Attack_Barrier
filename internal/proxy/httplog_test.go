package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCaptureHTTPIncludesHeadersAndBody(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "http://app.example.local/login?next=/admin", strings.NewReader("password=secret&user=root"))
	req.Host = "app.example.local"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "scanner/1.0")
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	cap := captureHTTP(req, "app.example.local")
	if cap.Hostname != "app.example.local" {
		t.Fatalf("hostname %q", cap.Hostname)
	}
	if cap.Method != http.MethodPost {
		t.Fatalf("method %q", cap.Method)
	}
	if cap.Path != "/login" {
		t.Fatalf("path %q", cap.Path)
	}
	if cap.URL != "http://app.example.local/login?next=/admin" {
		t.Fatalf("url %q", cap.URL)
	}
	if cap.BodyTruncated {
		t.Fatal("small body truncated")
	}
	for _, want := range []string{
		"POST /login?next=/admin HTTP/1.1",
		"Host: app.example.local",
		"Content-Type: application/x-www-form-urlencoded",
		"User-Agent: scanner/1.0",
		"X-Forwarded-For: 203.0.113.9",
		"password=secret&user=root",
	} {
		if !strings.Contains(cap.Log, want) {
			t.Fatalf("missing %q in\n%s", want, cap.Log)
		}
	}
	again := peekBody(req, httpLogBodyLimit)
	if string(again) != "password=secret&user=root" {
		t.Fatalf("body not restored: %q", again)
	}
}

func TestCaptureHTTPTruncatesLargeBody(t *testing.T) {
	payload := strings.Repeat("A", int(httpLogBodyLimit)+32)
	req := httptest.NewRequest(http.MethodPost, "http://app.example.local/upload", strings.NewReader(payload))
	req.Host = "app.example.local"
	cap := captureHTTP(req, "app.example.local")
	if !cap.BodyTruncated {
		t.Fatal("expected truncated")
	}
	if !strings.Contains(cap.Log, strings.Repeat("A", 64)) {
		t.Fatal("truncated dump missing body prefix")
	}
	if strings.Contains(cap.Log, payload) {
		t.Fatal("dump should not include full oversized body")
	}
}
