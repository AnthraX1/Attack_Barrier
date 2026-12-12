package db

import (
	"testing"
	"time"
)

func TestTripMetricsAndLogFilter(t *testing.T) {
	s := mustOpen(t)
	now := time.Now().Unix()
	if err := s.RecordTrip(Trip{
		DecoyType: "git", Hostname: "a.example.local", IP: "1.1.1.1", Path: "/.git/HEAD",
		Method: "GET", HTTPLog: "GET /.git/HEAD HTTP/1.1\r\nHost: a.example.local\r\n\r\n", CreatedAt: now - 60,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordTrip(Trip{
		DecoyType: "canary", Hostname: "b.example.local", IP: "2.2.2.2", Path: "/login",
		Method: "POST", HTTPLog: "POST /login HTTP/1.1\r\nHost: b.example.local\r\n\r\npassword=x", CreatedAt: now - 90,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordTrip(Trip{DecoyType: "group-join", IP: "1.1.1.1", CreatedAt: now - 30}); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordTrip(Trip{
		DecoyType: "env", Hostname: "a.example.local", IP: "1.1.1.1", Path: "/.env", CreatedAt: now - 8*86400,
	}); err != nil {
		t.Fatal(err)
	}

	m, err := s.TripMetrics(now)
	if err != nil {
		t.Fatal(err)
	}
	if m.Last24h != 2 {
		t.Fatalf("last24h %d", m.Last24h)
	}
	if m.Last7d != 2 {
		t.Fatalf("last7d %d", m.Last7d)
	}
	if m.HTTPLogs != 2 {
		t.Fatalf("http logs %d", m.HTTPLogs)
	}
	if m.CanaryTrips != 1 || m.DecoyTrips != 2 {
		t.Fatalf("canary=%d decoy=%d", m.CanaryTrips, m.DecoyTrips)
	}
	if m.UniqueHosts != 2 || m.UniqueIPs != 2 {
		t.Fatalf("hosts=%d ips=%d", m.UniqueHosts, m.UniqueIPs)
	}
	if m.Counts.Trips < 4 {
		t.Fatalf("counts %+v", m.Counts)
	}
	if len(m.Hourly) != 24 || len(m.Daily) != 7 {
		t.Fatalf("series hourly=%d daily=%d", len(m.Hourly), len(m.Daily))
	}
	var git, canary int
	for _, n := range m.ByType {
		switch n.Name {
		case "git":
			git = n.Count
		case "canary":
			canary = n.Count
		}
	}
	if git != 1 || canary != 1 {
		t.Fatalf("by type %+v", m.ByType)
	}

	logs, err := s.ListTripsQuery(TripQuery{HasHTTPLog: true, Limit: 10})
	if err != nil || len(logs) != 2 {
		t.Fatalf("has_log %d %v", len(logs), err)
	}
	login, err := s.ListTripsQuery(TripQuery{Q: "password=x", HasHTTPLog: true, Limit: 10})
	if err != nil || len(login) != 1 || login[0].DecoyType != "canary" {
		t.Fatalf("search %+v %v", login, err)
	}
	host, err := s.ListTripsQuery(TripQuery{Hostname: "a.example.local", DecoyType: "git", Limit: 10})
	if err != nil || len(host) != 1 {
		t.Fatalf("host filter %+v %v", host, err)
	}
}
