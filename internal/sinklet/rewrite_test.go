package sinklet

import "testing"

func TestRewriteSetMovesPrefixAndAbandonsOld(t *testing.T) {
	rw := RewriteSet{{PackID: "pickled-backups", From: "/internal/celery", To: "/internal/celery-aa11"}}
	if got := rw.ToLive("pickled-backups", "/internal/celery/celery_result.pkl"); got != "/internal/celery-aa11/celery_result.pkl" {
		t.Fatalf("live %s", got)
	}
	if got := rw.ToYAML("pickled-backups", "/internal/celery-aa11/celery_result.pkl"); got != "/internal/celery/celery_result.pkl" {
		t.Fatalf("yaml %s", got)
	}
	if got := rw.ToYAML("pickled-backups", "/internal/celery/celery_result.pkl"); got != "" {
		t.Fatalf("abandoned path still mapped %q", got)
	}
	body := rw.ApplyBody("pickled-backups", `see /internal/celery/celery_result.pkl`)
	if body != `see /internal/celery-aa11/celery_result.pkl` {
		t.Fatalf("body %s", body)
	}
}

func TestOwnedPrefixUsesSharedDirectory(t *testing.T) {
	e, err := Load(DiscoverDir())
	if err != nil {
		t.Fatal(err)
	}
	var pack *Pack
	for _, p := range e.Packs() {
		if p.ID == "pickled-backups" {
			pack = p
			break
		}
	}
	if pack == nil {
		t.Fatal("missing pack")
	}
	got := pack.OwnedPrefix("/internal/celery/celery_result.pkl")
	if got != "/internal/celery" {
		t.Fatalf("owned %s", got)
	}
}
