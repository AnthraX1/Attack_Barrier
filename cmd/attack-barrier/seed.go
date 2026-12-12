package main

import (
	"github.com/AnthraX1/Attack_Barrier/internal/config"
	"github.com/AnthraX1/Attack_Barrier/internal/db"
	"github.com/AnthraX1/Attack_Barrier/internal/sinklet"
)

func packIDs(engine *sinklet.Engine) []string {
	if engine == nil {
		return nil
	}
	var ids []string
	for _, p := range engine.Packs() {
		if p == nil || p.IsAttack() {
			continue
		}
		ids = append(ids, p.ID)
	}
	return ids
}

func seedLive(store *db.Store, yamlSites []*config.Site, cfg *config.Config, engine *sinklet.Engine) (*config.Catalog, error) {
	defaults := db.Settings{
		Policy:        cfg.Mode.Policy,
		DefaultMode:   cfg.Mode.Default,
		AfterTrip:     cfg.Mode.AfterTrip,
		TripThreshold: cfg.Trip.Threshold,
		IsolateOrigin: cfg.Mode.IsolateOrigin,
		AttackAck:     cfg.AttackModeAcknowledged,
		SinkletIDs:    packIDs(engine),
	}
	if err := store.SeedSettings(defaults); err != nil {
		return nil, err
	}
	st, err := store.GetSettings()
	if err != nil {
		return nil, err
	}
	seed := make([]db.SiteConfig, 0, len(yamlSites))
	for _, s := range yamlSites {
		if s == nil {
			continue
		}
		ids := append([]string(nil), s.SinkletIDs...)
		if len(ids) == 0 {
			ids = append([]string(nil), st.SinkletIDs...)
		}
		decoys := make([]db.SiteDecoy, 0, len(s.DecoyList()))
		for _, d := range s.DecoyList() {
			decoys = append(decoys, db.SiteDecoy{Type: d.Type, Path: d.Path})
		}
		policy, defMode, after := s.Policy, s.DefaultMode, s.AfterTrip
		if policy == "" {
			policy = st.Policy
		}
		if defMode == "" {
			defMode = st.DefaultMode
		}
		if after == "" {
			after = st.AfterTrip
		}
		thresh := s.TripThreshold
		if thresh <= 0 {
			thresh = st.TripThreshold
		}
		isolate := s.IsolateOrigin
		if isolate == "" {
			isolate = st.IsolateOrigin
		}
		seed = append(seed, db.SiteConfig{
			Hostname:       s.Hostname,
			Origin:         s.Origin,
			PreserveHost:   s.ShouldPreserveHost(),
			InjectComments: s.ShouldInjectComments(),
			SinkletIDs:     ids,
			Deny:           append([]string(nil), s.OriginRouteDenylist...),
			Decoys:         decoys,
			Policy:         policy,
			DefaultMode:    defMode,
			AfterTrip:      after,
			TripThreshold:  thresh,
			IsolateOrigin:  isolate,
			AttackAck:      s.AttackAck || st.AttackAck,
		})
	}
	if err := store.SeedSites(seed); err != nil {
		return nil, err
	}
	rows, err := store.ListSiteConfigs()
	if err != nil {
		return nil, err
	}
	live := make([]*config.Site, 0, len(rows))
	for _, row := range rows {
		site, err := compileRow(row)
		if err != nil {
			return nil, err
		}
		live = append(live, site)
	}
	return config.NewCatalog(live), nil
}

func compileRow(c db.SiteConfig) (*config.Site, error) {
	decoys := make([]config.Decoy, 0, len(c.Decoys))
	for _, d := range c.Decoys {
		decoys = append(decoys, config.Decoy{Type: d.Type, Path: d.Path})
	}
	return config.SiteSpec{
		Hostname:       c.Hostname,
		Origin:         c.Origin,
		PreserveHost:   c.PreserveHost,
		InjectComments: c.InjectComments,
		SinkletIDs:     c.SinkletIDs,
		Deny:           c.Deny,
		Decoys:         decoys,
		Policy:         c.Policy,
		DefaultMode:    c.DefaultMode,
		AfterTrip:      c.AfterTrip,
		TripThreshold:  c.TripThreshold,
		IsolateOrigin:  c.IsolateOrigin,
		AttackAck:      c.AttackAck,
	}.Build()
}
