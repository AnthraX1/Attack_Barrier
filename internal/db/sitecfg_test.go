package db

import "testing"

func TestSiteConfigRoundTripAndSeed(t *testing.T) {
	s := mustOpen(t)
	row := SiteConfig{
		Hostname:       "App.Example.Local",
		Origin:         "http://127.0.0.1:9000",
		PreserveHost:   true,
		InjectComments: true,
		SinkletIDs:     []string{"git", "env"},
		Deny:           []string{"/healthz"},
		Decoys:         []SiteDecoy{{Type: "git", Path: "/.git/HEAD"}},
		Policy:         "enforce",
		DefaultMode:    "pass-through",
		AfterTrip:      "labyrinth",
		TripThreshold:  3,
		IsolateOrigin:  "",
		AttackAck:      false,
	}
	if err := s.UpsertSiteConfig(row); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetSiteConfig("app.example.local")
	if err != nil {
		t.Fatal(err)
	}
	if got.Hostname != "app.example.local" || got.Policy != "enforce" || got.TripThreshold != 3 {
		t.Fatalf("%+v", got)
	}
	if len(got.SinkletIDs) != 2 || got.Decoys[0].Path != "/.git/HEAD" {
		t.Fatalf("lists %+v", got)
	}

	if err := s.SeedSites([]SiteConfig{{
		Hostname: "app.example.local",
		Origin:   "http://127.0.0.1:1",
		Policy:   "observe",
	}}); err != nil {
		t.Fatal(err)
	}
	again, err := s.GetSiteConfig("app.example.local")
	if err != nil {
		t.Fatal(err)
	}
	if again.Origin != "http://127.0.0.1:9000" || again.Policy != "enforce" {
		t.Fatal("seed overwrote existing site")
	}

	if err := s.SeedSites([]SiteConfig{{
		Hostname:      "other.local",
		Origin:        "http://127.0.0.1:2",
		Policy:        "observe",
		DefaultMode:   "pass-through",
		AfterTrip:     "block",
		TripThreshold: 2,
	}}); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListSiteConfigs()
	if err != nil || len(list) != 2 {
		t.Fatalf("list %d %v", len(list), err)
	}
}

func TestSettingsSeedOnce(t *testing.T) {
	s := mustOpen(t)
	first := Settings{Policy: "enforce", DefaultMode: "pass-through", AfterTrip: "block", TripThreshold: 4, SinkletIDs: []string{"git"}}
	if err := s.SeedSettings(first); err != nil {
		t.Fatal(err)
	}
	if err := s.SeedSettings(Settings{Policy: "observe", TripThreshold: 1}); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetSettings()
	if err != nil {
		t.Fatal(err)
	}
	if got.Policy != "enforce" || got.TripThreshold != 4 || got.AfterTrip != "block" {
		t.Fatalf("%+v", got)
	}
	got.Policy = "observe"
	if err := s.PutSettings(got); err != nil {
		t.Fatal(err)
	}
	again, _ := s.GetSettings()
	if again.Policy != "observe" {
		t.Fatal("put did not update")
	}
}
