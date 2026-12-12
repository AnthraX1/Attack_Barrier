package signatures

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBuiltinBlocksKnownBanners(t *testing.T) {
	l := Builtin()
	for _, s := range []string{
		"SSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u2",
		"My Resource/",
		"dionaea.carnivore.it",
		"Nepenthes Development Team",
	} {
		if !l.Contains(s) {
			t.Fatalf("missing deny %q", s)
		}
	}
	if !l.Attests("this page is a Honeypot") {
		t.Fatal("attestation")
	}
	if l.Blocked("ref cache /.git/HEAD") {
		t.Fatal("false positive")
	}
}

func TestLoadYAMLMerges(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "deny.yaml")
	body := "deny:\n  - extra-banner\nattestation:\n  - waffle iron\n"
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	l, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !l.Contains("extra-banner") || !l.Contains("My Resource/") {
		t.Fatal("merge deny")
	}
	if !l.Attests("waffle iron") || !l.Attests("tarpit") {
		t.Fatal("merge attestation")
	}
}
