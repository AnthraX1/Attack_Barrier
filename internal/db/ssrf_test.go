package db

import "testing"

func TestSSRFCanaryRoundTripAndSurvivesSettings(t *testing.T) {
	s := mustOpen(t)
	got, err := s.GetSSRFCanary()
	if err != nil || !got.Empty() {
		t.Fatalf("empty %+v %v", got, err)
	}
	in := SSRFCanary{
		Role:            "prod-worker",
		AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
		SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		SessionToken:    "FwoGZXIvYXdzEFwaDexampletokenvalue12",
	}
	if err := s.PutSSRFCanary(in); err != nil {
		t.Fatal(err)
	}
	got, err = s.GetSSRFCanary()
	if err != nil {
		t.Fatal(err)
	}
	if got.Role != in.Role || got.AccessKeyID != in.AccessKeyID || got.SecretAccessKey != in.SecretAccessKey || got.SessionToken != in.SessionToken {
		t.Fatalf("got %+v", got)
	}
	row, err := s.LookupCanary(in.AccessKeyID)
	if err != nil || row.ClientID != OperatorClientID || row.DecoyType != "ssrf" || row.Name != "access_key_id" {
		t.Fatalf("canaries table %+v %v", row, err)
	}
	ov := got.Overlay()
	if ov["access_key_id"] != in.AccessKeyID || ov["iam_role"] != in.Role {
		t.Fatalf("overlay %v", ov)
	}
	if len(got.WatchValues()) != 3 {
		t.Fatalf("watch %v", got.WatchValues())
	}
	assertNoLegacySSRFSettings(t, s)

	if err := s.PutSettings(Settings{
		Policy: "observe", DefaultMode: "pass-through", AfterTrip: "labyrinth", TripThreshold: 2,
	}); err != nil {
		t.Fatal(err)
	}
	got, err = s.GetSSRFCanary()
	if err != nil || got.AccessKeyID != in.AccessKeyID {
		t.Fatalf("settings put wiped ssrf canary %+v %v", got, err)
	}

	if err := s.PutSSRFCanary(SSRFCanary{}); err != nil {
		t.Fatal(err)
	}
	got, err = s.GetSSRFCanary()
	if err != nil || !got.Empty() {
		t.Fatalf("cleared %+v %v", got, err)
	}
}

func TestAWSCanaryMigratesOffSettings(t *testing.T) {
	s := mustOpen(t)
	if err := s.putSettingsPairs([][2]string{
		{legacySettingSSRFRole, "legacy-role"},
		{legacySettingSSRFAccessKey, "AKIAIOSFODNN7EXAMPLE"},
		{legacySettingSSRFSecret, "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"},
		{legacySettingSSRFToken, "FwoGZXIvYXdzEFwaDexampletokenvalue12"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.migrateAWSCanaryFromSettings(); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetSSRFCanary()
	if err != nil || got.Role != "legacy-role" || got.AccessKeyID != "AKIAIOSFODNN7EXAMPLE" {
		t.Fatalf("migrated %+v %v", got, err)
	}
	row, err := s.LookupCanary("AKIAIOSFODNN7EXAMPLE")
	if err != nil || row.ClientID != OperatorClientID {
		t.Fatalf("legacy not in canaries %+v %v", row, err)
	}
	assertNoLegacySSRFSettings(t, s)
}

func assertNoLegacySSRFSettings(t *testing.T, s *Store) {
	t.Helper()
	var n int
	if err := s.QueryRow(`SELECT COUNT(*) FROM settings WHERE key IN (?,?,?,?)`,
		legacySettingSSRFRole, legacySettingSSRFAccessKey, legacySettingSSRFSecret, legacySettingSSRFToken).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("aws canary still in settings (%d rows)", n)
	}
}
