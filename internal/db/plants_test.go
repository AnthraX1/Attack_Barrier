package db

import (
	"errors"
	"testing"
)

func TestAssignmentUpdateDeleteAndSuppress(t *testing.T) {
	s := mustOpen(t)
	c, _, err := s.Identify("", "", "1.1.1.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	defs := []DecoyDef{{Type: "git", Path: "/.git/HEAD"}, {Type: "env", Path: "/.env"}}
	got, err := s.EnsureDecoys(c, defs, nil)
	if err != nil || len(got) != 2 {
		t.Fatalf("ensure %d %v", len(got), err)
	}
	git := got[0]
	for _, a := range got {
		if a.DecoyType == "git" {
			git = a
		}
	}
	upd, err := s.UpdateAssignment(git.ID, "git", "/.git/config")
	if err != nil || upd.Path != "/.git/config" {
		t.Fatalf("update %+v %v", upd, err)
	}
	again, err := s.EnsureDecoys(c, defs, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range again {
		if a.DecoyType == "git" && a.Path != "/.git/config" {
			t.Fatalf("ensure overwrote edited path %+v", a)
		}
	}
	if err := s.DeleteAssignment(git.ID); err != nil {
		t.Fatal(err)
	}
	after, err := s.EnsureDecoys(c, defs, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range after {
		if a.DecoyType == "git" {
			t.Fatalf("deleted git was replanted %+v", a)
		}
	}
	if _, err := s.CreateAssignment(c, "git", "/.git/HEAD"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateAssignment(c, "git", "/other"); !errors.Is(err, ErrDuplicateAssignment) {
		t.Fatalf("duplicate %v", err)
	}
	replant, err := s.EnsureDecoys(c, defs, nil)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range replant {
		if a.DecoyType == "git" && a.Path == "/.git/HEAD" {
			found = true
		}
	}
	if !found {
		t.Fatalf("create after delete should unsuppress %+v", replant)
	}
}

func TestCanaryPutDeleteAndEnsureSkip(t *testing.T) {
	s := mustOpen(t)
	c, _, err := s.Identify("", "", "1.1.1.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	hmac := "hmac-db-password-value-aaaaaaaa"
	if err := s.EnsureCanaries(c.ID, []CanaryDef{{Value: hmac, DecoyType: "env", Name: "db_password"}}); err != nil {
		t.Fatal(err)
	}
	saved, err := s.PutCanary(Canary{Value: "custom-secret", ClientID: c.ID, DecoyType: "env", Name: "db_password"}, hmac)
	if err != nil || saved.Value != "custom-secret" {
		t.Fatalf("put %+v %v", saved, err)
	}
	if err := s.EnsureCanaries(c.ID, []CanaryDef{{Value: hmac, DecoyType: "env", Name: "db_password"}}); err != nil {
		t.Fatal(err)
	}
	if row, err := s.LookupCanaryOptional(hmac); err != nil || row != nil {
		t.Fatalf("hmac replanted %+v %v", row, err)
	}
	ov, err := s.CanaryOverlay(c.ID, "env")
	if err != nil || ov["db_password"] != "custom-secret" {
		t.Fatalf("overlay %v %v", ov, err)
	}
	if err := s.DeleteCanary("custom-secret"); err != nil {
		t.Fatal(err)
	}
	if err := s.EnsureCanaries(c.ID, []CanaryDef{{Value: hmac, DecoyType: "env", Name: "db_password"}}); err != nil {
		t.Fatal(err)
	}
	if row, err := s.LookupCanaryOptional(hmac); err != nil || row != nil {
		t.Fatalf("deleted name was replanted %+v %v", row, err)
	}
	if _, err := s.PutCanary(Canary{Value: hmac, ClientID: c.ID, DecoyType: "env", Name: "db_password"}, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.EnsureCanaries(c.ID, []CanaryDef{{Value: hmac, DecoyType: "env", Name: "db_password"}}); err != nil {
		t.Fatal(err)
	}
	got, err := s.LookupCanary(hmac)
	if err != nil || got.Name != "db_password" {
		t.Fatalf("unsuppress %+v %v", got, err)
	}
}

func TestCanaryRenameSuppressesOldName(t *testing.T) {
	s := mustOpen(t)
	c, _, err := s.Identify("", "", "2.2.2.2", "ua")
	if err != nil {
		t.Fatal(err)
	}
	hmac := "hmac-old-name-value-bbbbbbbb"
	if err := s.EnsureCanaries(c.ID, []CanaryDef{{Value: hmac, DecoyType: "env", Name: "db_password"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutCanary(Canary{Value: hmac, ClientID: c.ID, DecoyType: "env", Name: "renamed"}, hmac); err != nil {
		t.Fatal(err)
	}
	if err := s.EnsureCanaries(c.ID, []CanaryDef{{Value: hmac, DecoyType: "env", Name: "db_password"}}); err != nil {
		t.Fatal(err)
	}
	rows, err := s.ListCanaries(10)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]int{}
	for _, r := range rows {
		if r.ClientID == c.ID {
			names[r.Name]++
		}
	}
	if names["renamed"] != 1 || names["db_password"] != 0 {
		t.Fatalf("names %v", names)
	}
}

func TestCanaryDuplicateValueRejected(t *testing.T) {
	s := mustOpen(t)
	a, _, err := s.Identify("", "", "1.1.1.1", "ua-a")
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := s.Identify("", "", "1.1.1.2", "ua-b")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutCanary(Canary{Value: "shared", ClientID: a.ID, DecoyType: "env", Name: "x"}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutCanary(Canary{Value: "shared", ClientID: b.ID, DecoyType: "env", Name: "y"}, ""); !errors.Is(err, ErrDuplicateCanary) {
		t.Fatalf("duplicate %v", err)
	}
}
