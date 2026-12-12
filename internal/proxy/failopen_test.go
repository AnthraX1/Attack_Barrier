package proxy

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestFailOpenRestoresOnPanic(t *testing.T) {
	orig := []byte("origin-bytes")
	resp := &http.Response{Header: make(http.Header), Body: io.NopCloser(strings.NewReader("changed"))}
	withFailOpen(resp, orig, time.Second, func() error {
		panic("boom")
	})
	b, _ := io.ReadAll(resp.Body)
	if string(b) != "origin-bytes" {
		t.Fatalf("fail-open body %s", b)
	}
}

func TestFailOpenRestoresOnError(t *testing.T) {
	orig := []byte("origin-bytes")
	resp := &http.Response{Header: make(http.Header), Body: io.NopCloser(strings.NewReader("changed"))}
	withFailOpen(resp, orig, time.Second, func() error {
		restoreBody(resp, []byte("mutated"))
		return io.ErrUnexpectedEOF
	})
	b, _ := io.ReadAll(resp.Body)
	if string(b) != "origin-bytes" {
		t.Fatalf("fail-open body %s", b)
	}
}
