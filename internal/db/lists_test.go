package db

import "testing"

func TestListAndCounts(t *testing.T) {
	s := mustOpen(t)
	c, _, err := s.Identify("", "", "10.0.0.2", "ua-list")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnsureDecoys(c, []DecoyDef{{Type: "git", Path: "/.git/HEAD"}}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.EnsureCanaries(c.ID, []CanaryDef{{Value: "canary-1", DecoyType: "git", Name: "token"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordTrip(Trip{
		ClientID:      c.ID,
		DecoyType:     "git",
		IP:            "10.0.0.2",
		Path:          "/.git/HEAD",
		Hostname:      "app.example.local",
		Method:        "POST",
		URL:           "http://app.example.local/.git/HEAD",
		HTTPLog:       "POST /.git/HEAD HTTP/1.1\r\nHost: app.example.local\r\n\r\nprobe=1",
		BodyTruncated: true,
	}); err != nil {
		t.Fatal(err)
	}

	counts, err := s.Counts()
	if err != nil {
		t.Fatal(err)
	}
	if counts.Clients < 1 || counts.Trips < 1 || counts.Decoys < 1 || counts.Canaries < 1 {
		t.Fatalf("counts %+v", counts)
	}

	clients, err := s.ListClients(10)
	if err != nil || len(clients) != 1 || clients[0].ID != c.ID {
		t.Fatalf("clients %v %v", clients, err)
	}
	trips, err := s.ListTrips(10)
	if err != nil || len(trips) < 1 {
		t.Fatalf("trips %v %v", trips, err)
	}
	var got *Trip
	for i := range trips {
		if trips[i].DecoyType == "git" {
			got = &trips[i]
			break
		}
	}
	if got == nil || got.Hostname != "app.example.local" || got.Method != "POST" || got.HTTPLog == "" || !got.BodyTruncated {
		t.Fatalf("http log fields %+v", got)
	}
	one, err := s.GetTrip(got.ID)
	if err != nil || one.HTTPLog != got.HTTPLog {
		t.Fatalf("get trip %+v %v", one, err)
	}
	decoys, err := s.ListAllAssignments(10)
	if err != nil || len(decoys) != 1 {
		t.Fatalf("decoys %v %v", decoys, err)
	}
	canaries, err := s.ListCanaries(10)
	if err != nil || len(canaries) != 1 || canaries[0].Value != "canary-1" {
		t.Fatalf("canaries %v %v", canaries, err)
	}
}
