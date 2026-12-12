package llm

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestDisabled(t *testing.T) {
	c := New(Config{Enabled: false})
	if c.Enabled() {
		t.Fatal("disabled")
	}
	if _, err := c.Complete(context.Background(), "hi"); err != ErrDisabled {
		t.Fatalf("err %v", err)
	}
}

func TestCompleteRefusedUntilTrip(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("path %s", r.URL.Path)
		}
		b, _ := io.ReadAll(r.Body)
		var req chatRequest
		_ = json.Unmarshal(b, &req)
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"ok"}}]}`))
	}))
	defer srv.Close()

	c := New(Config{Enabled: true, BaseURL: srv.URL, Model: "test"})
	if _, err := c.Complete(context.Background(), "hi"); err != ErrNotTripped {
		t.Fatalf("err %v", err)
	}
	if hits.Load() != 0 || c.RoundTrips() != 0 {
		t.Fatal("must not call LLM before trip")
	}

	c.MarkTripped()
	got, err := c.Complete(context.Background(), "brief")
	if err != nil {
		t.Fatal(err)
	}
	if got != "ok" {
		t.Fatalf("got %q", got)
	}
	if hits.Load() != 1 {
		t.Fatalf("hits %d", hits.Load())
	}
}
