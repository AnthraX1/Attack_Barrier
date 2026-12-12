package db

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOpenSchemaAndFileMode(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	st, err := os.Stat(s.Path())
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0600 {
		t.Fatalf("db mode %o", st.Mode().Perm())
	}
	keyPath := filepath.Join(dir, "hmac.key")
	kst, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if kst.Mode().Perm() != 0600 {
		t.Fatalf("hmac mode %o", kst.Mode().Perm())
	}
}

func TestIdentifyCookieTokenAndIPUA(t *testing.T) {
	s := mustOpen(t)
	c1, created, err := s.Identify("", "", "1.1.1.1", "ua-a")
	if err != nil || !created {
		t.Fatalf("create: %v created=%v", err, created)
	}

	sameIP, created, err := s.Identify("", "", "1.1.1.1", "ua-a")
	if err != nil || created {
		t.Fatalf("ip+ua fallback: %v created=%v", err, created)
	}
	if sameIP.ID != c1.ID {
		t.Fatal("ip+ua did not reuse client")
	}

	c2, created, err := s.Identify(c1.Cookie, "", "2.2.2.2", "ua-b")
	if err != nil || created {
		t.Fatalf("cookie reidentify: %v created=%v", err, created)
	}
	if c1.ID != c2.ID || string(c1.Seed) != string(c2.Seed) {
		t.Fatal("cookie identity not stable")
	}
	if c2.HMACToken != c1.HMACToken {
		t.Fatal("hmac token changed")
	}

	otherUA, created, err := s.Identify("", "", "3.3.3.3", "ua-other")
	if err != nil || !created {
		t.Fatalf("different ua should be new: %v created=%v", err, created)
	}
	if otherUA.ID == c1.ID {
		t.Fatal("different ua collided")
	}

	viaToken, created, err := s.Identify("", c1.HMACToken, "9.9.9.9", "ua-rotating")
	if err != nil || created {
		t.Fatalf("token identify: %v created=%v", err, created)
	}
	if viaToken.ID != c1.ID {
		t.Fatal("hmac token did not group rotating IP")
	}
	if s.ClientToken(c1.ID) != c1.HMACToken {
		t.Fatal("token hmac mismatch")
	}
}

func TestDecoyAssignmentStableHMAC(t *testing.T) {
	s := mustOpen(t)
	c, _, err := s.Identify("", "", "1.1.1.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	defs := []DecoyDef{
		{Type: "git", Path: "/.git/HEAD"},
		{Type: "env", Path: "/.env"},
	}
	a, err := s.EnsureDecoys(c, defs, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != 2 {
		t.Fatalf("assigned %d", len(a))
	}
	b, err := s.EnsureDecoys(c, defs, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != len(b) {
		t.Fatal("assignment count changed")
	}
	byType := map[string]DecoyAssignment{}
	for _, x := range a {
		byType[x.DecoyType] = x
	}
	for _, x := range b {
		if byType[x.DecoyType].DecoyID != x.DecoyID || byType[x.DecoyType].Path != x.Path {
			t.Fatal("assignment not stable")
		}
	}
	git := byType["git"]
	if git.Path != "/.git/HEAD" {
		t.Fatalf("git path %s", git.Path)
	}
	if git.DecoyID != AssignmentID(c.Seed, "git") {
		t.Fatal("decoy id is not HMAC(client key, type)")
	}
	if AssignmentID(c.Seed, "git") == AssignmentID(c.Seed, "env") {
		t.Fatal("different types collided")
	}
	if AssignmentID(c.Seed, "git") != AssignmentID(c.Seed, "git") {
		t.Fatal("hmac not deterministic")
	}
	p1 := GenerateDecoyPath(c.Seed, "forgotten")
	p2 := GenerateDecoyPath(c.Seed, "forgotten")
	if p1 != p2 {
		t.Fatal("generated path not deterministic")
	}
}

func TestHMACTokenGroupsAcrossIPs(t *testing.T) {
	s := mustOpen(t)
	c, _, err := s.Identify("", "", "10.0.0.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	g1, err := s.JoinGroupByToken(c.HMACToken, "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	g2, err := s.JoinGroupByToken(c.HMACToken, "10.0.0.2")
	if err != nil {
		t.Fatal(err)
	}
	if g1.ID != g2.ID {
		t.Fatal("group split across IPs")
	}
	ips, err := s.ListGroupIPs(g1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 2 {
		t.Fatalf("ips %v", ips)
	}
	if err := s.SetGroupMode(g1.ID, "labyrinth", "decoy-threshold"); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetGroup(g1.ID)
	if err != nil || got.Mode != "labyrinth" || got.TripReason != "decoy-threshold" {
		t.Fatalf("group mode %+v %v", got, err)
	}
	if err := s.RecordStageEvent(g1.ID, "enumeration", "token reuse"); err != nil {
		t.Fatal(err)
	}
	ev, err := s.ListStageEvents(g1.ID)
	if err != nil || len(ev) != 1 {
		t.Fatalf("events %v %v", ev, err)
	}
	if err := s.RecordTrip(Trip{ClientID: c.ID, GroupID: g1.ID, DecoyType: "git", IP: "10.0.0.2", Path: "/.git/HEAD"}); err != nil {
		t.Fatal(err)
	}
	n, err := s.DistinctDecoyTypes(c.ID)
	if err != nil || n != 1 {
		t.Fatalf("types %d %v", n, err)
	}
	gn, err := s.DistinctDecoyTypesByGroup(g1.ID)
	if err != nil || gn != 1 {
		t.Fatalf("group types %d %v", gn, err)
	}
	seq, err := s.GroupTripTypesInOrder(g1.ID)
	if err != nil || len(seq) != 1 || seq[0] != "git" {
		t.Fatalf("seq %v %v", seq, err)
	}
}

func TestCanaryLookupStable(t *testing.T) {
	s := mustOpen(t)
	c, _, err := s.Identify("", "", "1.1.1.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	val := AssignmentID(c.Seed, "env:db_password")
	if err := s.EnsureCanaries(c.ID, []CanaryDef{{Value: val, DecoyType: "env", Name: "db_password"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.EnsureCanaries(c.ID, []CanaryDef{{Value: val, DecoyType: "env", Name: "db_password"}}); err != nil {
		t.Fatal(err)
	}
	got, err := s.LookupCanary(val)
	if err != nil {
		t.Fatal(err)
	}
	if got.ClientID != c.ID || got.Name != "db_password" {
		t.Fatalf("%+v", got)
	}
	miss, err := s.LookupCanaryOptional("nope")
	if err != nil || miss != nil {
		t.Fatalf("miss %v %v", miss, err)
	}
}

func TestDeniedOriginRouteSkipped(t *testing.T) {
	s := mustOpen(t)
	c, _, err := s.Identify("", "", "1.1.1.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	deny := func(p string) bool { return p == "/.git/HEAD" }
	out, err := s.EnsureDecoys(c, []DecoyDef{{Type: "git", Path: "/.git/HEAD"}}, deny)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 0 {
		t.Fatalf("expected skip, got %+v", out)
	}
}

func mustOpen(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}
