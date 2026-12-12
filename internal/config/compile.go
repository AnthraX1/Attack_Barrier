package config

import "github.com/AnthraX1/Attack_Barrier/internal/mode"

// SiteSpec is the editable site record (SQLite / admin API).
type SiteSpec struct {
	Hostname       string
	Origin         string
	PreserveHost   bool
	InjectComments bool
	SinkletIDs     []string
	Deny           []string
	Decoys         []Decoy
	Policy         string
	DefaultMode    string
	AfterTrip      string
	TripThreshold  int
	IsolateOrigin  string
	AttackAck      bool
}

func (spec SiteSpec) Build() (*Site, error) {
	preserve := spec.PreserveHost
	inject := spec.InjectComments
	s := &Site{
		Hostname:            spec.Hostname,
		Origin:              spec.Origin,
		PreserveHost:        &preserve,
		InjectComments:      &inject,
		SinkletIDs:          append([]string(nil), spec.SinkletIDs...),
		OriginRouteDenylist: append([]string(nil), spec.Deny...),
		Decoys:              append([]Decoy(nil), spec.Decoys...),
		Policy:              spec.Policy,
		DefaultMode:         spec.DefaultMode,
		AfterTrip:           spec.AfterTrip,
		TripThreshold:       spec.TripThreshold,
		IsolateOrigin:       spec.IsolateOrigin,
		AttackAck:           spec.AttackAck,
	}
	if err := s.Prepare(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Site) Spec() SiteSpec {
	if s == nil {
		return SiteSpec{}
	}
	return SiteSpec{
		Hostname:       s.Hostname,
		Origin:         s.Origin,
		PreserveHost:   s.ShouldPreserveHost(),
		InjectComments: s.ShouldInjectComments(),
		SinkletIDs:     append([]string(nil), s.SinkletIDs...),
		Deny:           append([]string(nil), s.OriginRouteDenylist...),
		Decoys:         append([]Decoy(nil), s.DecoyList()...),
		Policy:         mode.ParsePolicy(s.Policy),
		DefaultMode:    mode.Parse(s.DefaultMode),
		AfterTrip:      mode.Parse(s.AfterTrip),
		TripThreshold:  s.TripThreshold,
		IsolateOrigin:  s.IsolateOrigin,
		AttackAck:      s.AttackAck,
	}
}
