package admin

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/AnthraX1/Attack_Barrier/internal/config"
	"github.com/AnthraX1/Attack_Barrier/internal/db"
	"github.com/AnthraX1/Attack_Barrier/internal/mode"
	"github.com/AnthraX1/Attack_Barrier/internal/sinklet"
)

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func handleLogin(w http.ResponseWriter, r *http.Request, opt Options) {
	var req loginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if !credOK(opt.Cred, req.Username, req.Password) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	writeJSON(w, map[string]any{
		"ok":       true,
		"token":    issueToken(opt.sessionKey, opt.Cred.Username),
		"username": opt.Cred.Username,
	})
}

func handleMe(w http.ResponseWriter, r *http.Request, opt Options) {
	user, _ := identityFromRequest(r, opt)
	if user == "" && opt.Cred != nil {
		user = opt.Cred.Username
	}
	writeJSON(w, map[string]any{
		"ok":       true,
		"username": user,
		"role":     "operator",
	})
}

func handleStatus(w http.ResponseWriter, _ *http.Request, opt Options) {
	writeJSON(w, statusPayload(opt))
}

func handleGroups(w http.ResponseWriter, _ *http.Request, opt Options) {
	st := statusPayload(opt)
	writeJSON(w, map[string]any{"ok": true, "groups": st.Groups})
}

func handleClients(w http.ResponseWriter, r *http.Request, opt Options) {
	if opt.DB == nil {
		writeJSON(w, map[string]any{"ok": true, "clients": []any{}})
		return
	}
	clients, err := opt.DB.ListClients(queryLimit(r))
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	type clientView struct {
		ID         string `json:"id"`
		IP         string `json:"ip"`
		UserAgent  string `json:"user_agent"`
		CreatedAt  int64  `json:"created_at"`
		LastSeenAt int64  `json:"last_seen_at"`
	}
	out := make([]clientView, 0, len(clients))
	for _, c := range clients {
		out = append(out, clientView{
			ID:         c.ID,
			IP:         c.IP,
			UserAgent:  c.UserAgent,
			CreatedAt:  c.CreatedAt,
			LastSeenAt: c.LastSeenAt,
		})
	}
	writeJSON(w, map[string]any{"ok": true, "clients": out})
}

func handleMetrics(w http.ResponseWriter, _ *http.Request, opt Options) {
	if opt.DB == nil {
		writeJSON(w, map[string]any{"ok": true, "metrics": db.Metrics{
			ByType: []db.NamedCount{},
			ByHost: []db.NamedCount{},
			ByIP:   []db.NamedCount{},
			Hourly: []db.MetricPoint{},
			Daily:  []db.MetricPoint{},
		}})
		return
	}
	m, err := opt.DB.TripMetrics(0)
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "metrics": m})
}

func handleTrips(w http.ResponseWriter, r *http.Request, opt Options) {
	if opt.DB == nil {
		writeJSON(w, map[string]any{"ok": true, "trips": []any{}})
		return
	}
	q := tripQueryFromRequest(r)
	trips, err := opt.DB.ListTripsQuery(q)
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	if trips == nil {
		trips = []db.Trip{}
	}
	writeJSON(w, map[string]any{"ok": true, "trips": trips})
}

func tripQueryFromRequest(r *http.Request) db.TripQuery {
	qs := r.URL.Query()
	q := db.TripQuery{
		Q:          qs.Get("q"),
		Hostname:   qs.Get("hostname"),
		DecoyType:  qs.Get("type"),
		HasHTTPLog: qs.Get("has_log") == "1" || qs.Get("has_log") == "true",
		Limit:      queryLimit(r),
	}
	if since := qs.Get("since"); since != "" {
		q.Since, _ = strconv.ParseInt(since, 10, 64)
	}
	return q
}

func handleTrip(w http.ResponseWriter, r *http.Request, opt Options) {
	if opt.DB == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	trip, err := opt.DB.GetTrip(r.PathValue("id"))
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "trip": trip})
}

func handleDecoys(w http.ResponseWriter, r *http.Request, opt Options) {
	if opt.DB == nil {
		writeJSON(w, map[string]any{"ok": true, "decoys": []any{}})
		return
	}
	items, err := opt.DB.ListAllAssignments(queryLimit(r))
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	if items == nil {
		items = []db.DecoyAssignment{}
	}
	writeJSON(w, map[string]any{"ok": true, "decoys": items})
}

type decoyWrite struct {
	ClientID  string `json:"client_id"`
	DecoyType string `json:"decoy_type"`
	Path      string `json:"path"`
}

func handleCreateDecoy(w http.ResponseWriter, r *http.Request, opt Options) {
	if opt.DB == nil {
		http.Error(w, "db unavailable", http.StatusServiceUnavailable)
		return
	}
	var body decoyWrite
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if body.ClientID == "" || body.DecoyType == "" {
		http.Error(w, "client_id and decoy_type are required", http.StatusBadRequest)
		return
	}
	cl, err := opt.DB.GetClientByID(body.ClientID)
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "client not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	a, err := opt.DB.CreateAssignment(cl, body.DecoyType, body.Path)
	if errors.Is(err, db.ErrDuplicateAssignment) {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "decoy": a})
}

func handlePutDecoy(w http.ResponseWriter, r *http.Request, opt Options) {
	if opt.DB == nil {
		http.Error(w, "db unavailable", http.StatusServiceUnavailable)
		return
	}
	var body decoyWrite
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	a, err := opt.DB.UpdateAssignment(r.PathValue("id"), body.DecoyType, body.Path)
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if errors.Is(err, db.ErrDuplicateAssignment) {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "decoy": a})
}

func handleDeleteDecoy(w http.ResponseWriter, r *http.Request, opt Options) {
	if opt.DB == nil {
		http.Error(w, "db unavailable", http.StatusServiceUnavailable)
		return
	}
	err := opt.DB.DeleteAssignment(r.PathValue("id"))
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func handleCanaries(w http.ResponseWriter, r *http.Request, opt Options) {
	if opt.DB == nil {
		writeJSON(w, map[string]any{"ok": true, "canaries": []any{}})
		return
	}
	items, err := opt.DB.ListCanaries(queryLimit(r))
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	if items == nil {
		items = []db.Canary{}
	}
	writeJSON(w, map[string]any{"ok": true, "canaries": items})
}

type canaryWrite struct {
	Value         string `json:"value"`
	PreviousValue string `json:"previous_value"`
	ClientID      string `json:"client_id"`
	DecoyType     string `json:"decoy_type"`
	Name          string `json:"name"`
}

func handlePutCanary(w http.ResponseWriter, r *http.Request, opt Options) {
	if opt.DB == nil {
		http.Error(w, "db unavailable", http.StatusServiceUnavailable)
		return
	}
	var body canaryWrite
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(body.ClientID) != "" && body.ClientID != db.OperatorClientID {
		_, err := opt.DB.GetClientByID(body.ClientID)
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "client not found", http.StatusNotFound)
			return
		}
		if err != nil {
			http.Error(w, "db error", http.StatusInternalServerError)
			return
		}
	}
	saved, err := opt.DB.PutCanary(db.Canary{
		Value:     body.Value,
		ClientID:  body.ClientID,
		DecoyType: body.DecoyType,
		Name:      body.Name,
	}, body.PreviousValue)
	if errors.Is(err, db.ErrDuplicateCanary) {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if err != nil && strings.Contains(err.Error(), "required") {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "canary": saved})
}

func handleDeleteCanary(w http.ResponseWriter, r *http.Request, opt Options) {
	if opt.DB == nil {
		http.Error(w, "db unavailable", http.StatusServiceUnavailable)
		return
	}
	var body canaryWrite
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&body)
	}
	value := strings.TrimSpace(body.Value)
	if value == "" {
		value = strings.TrimSpace(r.URL.Query().Get("value"))
	}
	if value == "" {
		http.Error(w, "value is required", http.StatusBadRequest)
		return
	}
	err := opt.DB.DeleteCanary(value)
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func handleGetSSRFCanary(w http.ResponseWriter, _ *http.Request, opt Options) {
	out := db.SSRFCanary{}
	if opt.DB != nil {
		got, err := opt.DB.GetSSRFCanary()
		if err != nil {
			http.Error(w, "db error", http.StatusInternalServerError)
			return
		}
		out = got
	}
	writeJSON(w, map[string]any{"ok": true, "ssrf_canary": out})
}

func handlePutSSRFCanary(w http.ResponseWriter, r *http.Request, opt Options) {
	if opt.DB == nil {
		http.Error(w, "db unavailable", http.StatusServiceUnavailable)
		return
	}
	var body db.SSRFCanary
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if err := opt.DB.PutSSRFCanary(body); err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	saved, err := opt.DB.GetSSRFCanary()
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "ssrf_canary": saved})
}

func handleSinklets(w http.ResponseWriter, _ *http.Request, opt Options) {
	type packView struct {
		ID      string   `json:"id"`
		Type    string   `json:"type"`
		Stage   string   `json:"stage"`
		Groups  []string `json:"groups"`
		Paths   int      `json:"paths"`
		Attack  bool     `json:"attack"`
		Primary string   `json:"primary_path,omitempty"`
	}
	out := []packView{}
	if opt.Engine != nil {
		for _, p := range opt.Engine.Packs() {
			if p == nil {
				continue
			}
			out = append(out, packView{
				ID:      p.ID,
				Type:    p.Type,
				Stage:   p.Stage,
				Groups:  p.Groups,
				Paths:   len(p.Paths) + len(p.FollowThrough),
				Attack:  p.IsAttack(),
				Primary: p.PrimaryPath(),
			})
		}
	}
	writeJSON(w, map[string]any{"ok": true, "sinklets": out})
}

func handleGetSettings(w http.ResponseWriter, _ *http.Request, opt Options) {
	st := db.DefaultSettings()
	if opt.DB != nil {
		if got, err := opt.DB.GetSettings(); err == nil {
			st = got
		}
	} else if opt.Mode != nil {
		st.Policy = opt.Mode.Policy
		st.DefaultMode = opt.Mode.Default
		st.AfterTrip = opt.Mode.AfterTripMode()
		st.AttackAck = opt.Mode.AttackAck
		if opt.Mode.IsolateOrigin != nil {
			st.IsolateOrigin = opt.Mode.IsolateOrigin.String()
		}
	}
	if st.TripThreshold <= 0 {
		st.TripThreshold = opt.TripThresh
	}
	writeJSON(w, map[string]any{"ok": true, "settings": st})
}

func handlePutSettings(w http.ResponseWriter, r *http.Request, opt Options) {
	if opt.DB == nil {
		http.Error(w, "db unavailable", http.StatusServiceUnavailable)
		return
	}
	var body db.Settings
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	body = normalizeSettings(body)
	if err := opt.DB.PutSettings(body); err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "settings": body})
}

func handleSites(w http.ResponseWriter, _ *http.Request, opt Options) {
	out := []siteAPIView{}
	if opt.DB != nil {
		rows, err := opt.DB.ListSiteConfigs()
		if err != nil {
			http.Error(w, "db error", http.StatusInternalServerError)
			return
		}
		for _, row := range rows {
			out = append(out, siteViewFromRow(opt, row))
		}
	} else {
		list := opt.Sites
		if opt.Catalog != nil {
			list = opt.Catalog.List()
		}
		for _, s := range list {
			out = append(out, siteViewFromLive(opt, s))
		}
	}
	writeJSON(w, map[string]any{"ok": true, "sites": out})
}

func handleCreateSite(w http.ResponseWriter, r *http.Request, opt Options) {
	handleWriteSite(w, r, opt, "")
}

func handlePutSite(w http.ResponseWriter, r *http.Request, opt Options) {
	handleWriteSite(w, r, opt, r.PathValue("hostname"))
}

func handleDeleteSite(w http.ResponseWriter, r *http.Request, opt Options) {
	if opt.DB == nil {
		http.Error(w, "db unavailable", http.StatusServiceUnavailable)
		return
	}
	host := r.PathValue("hostname")
	if err := opt.DB.DeleteSiteConfig(host); err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	if opt.Catalog != nil {
		opt.Catalog.Delete(host)
	}
	writeJSON(w, map[string]any{"ok": true})
}

func handleWriteSite(w http.ResponseWriter, r *http.Request, opt Options, hostname string) {
	if opt.DB == nil {
		http.Error(w, "db unavailable", http.StatusServiceUnavailable)
		return
	}
	var req struct {
		db.SiteConfig
		SinkletPaths map[string]string `json:"sinklet_paths"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	body := req.SiteConfig
	if hostname != "" {
		body.Hostname = hostname
	}
	body = applySiteDefaults(opt, body)
	live, err := compileSite(body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	body.Hostname = live.Hostname
	prev, _ := opt.DB.GetSiteConfig(body.Hostname)
	if err := opt.DB.UpsertSiteConfig(body); err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	if err := applySiteDecoyPaths(opt, prev, body, req.SinkletPaths); err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	saved, err := opt.DB.GetSiteConfig(live.Hostname)
	if err == nil {
		body = saved
	}
	if opt.Catalog != nil {
		opt.Catalog.Upsert(live)
	}
	writeJSON(w, map[string]any{"ok": true, "site": siteViewFromRow(opt, body)})
}

func queryLimit(r *http.Request) int {
	n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	return n
}

type siteAPIView struct {
	Hostname       string            `json:"hostname"`
	Origin         string            `json:"origin"`
	PreserveHost   bool              `json:"preserve_host"`
	InjectComments bool              `json:"inject_comments"`
	SinkletIDs     []string          `json:"sinklet_ids"`
	SinkletGroups  []string          `json:"sinklet_groups,omitempty"`
	Deny           []string          `json:"origin_route_denylist"`
	Decoys         []db.SiteDecoy    `json:"decoys"`
	SinkletPaths   map[string]string `json:"sinklet_paths,omitempty"`
	Policy         string            `json:"policy"`
	DefaultMode    string            `json:"default_mode"`
	AfterTrip      string            `json:"after_trip"`
	TripThreshold  int               `json:"trip_threshold"`
	IsolateOrigin  string            `json:"isolate_origin"`
	AttackAck      bool              `json:"attack_mode_acknowledged"`
	CreatedAt      int64             `json:"created_at,omitempty"`
	UpdatedAt      int64             `json:"updated_at,omitempty"`
}

func siteViewFromRow(opt Options, c db.SiteConfig) siteAPIView {
	return siteAPIView{
		Hostname:       c.Hostname,
		Origin:         c.Origin,
		PreserveHost:   c.PreserveHost,
		InjectComments: c.InjectComments,
		SinkletIDs:     c.SinkletIDs,
		Deny:           c.Deny,
		Decoys:         c.Decoys,
		SinkletPaths:   liveSinkletPaths(opt, c.Hostname, c.SinkletIDs),
		Policy:         c.Policy,
		DefaultMode:    c.DefaultMode,
		AfterTrip:      c.AfterTrip,
		TripThreshold:  c.TripThreshold,
		IsolateOrigin:  c.IsolateOrigin,
		AttackAck:      c.AttackAck,
		CreatedAt:      c.CreatedAt,
		UpdatedAt:      c.UpdatedAt,
	}
}

func siteViewFromLive(opt Options, s *config.Site) siteAPIView {
	if s == nil {
		return siteAPIView{}
	}
	spec := s.Spec()
	decoys := make([]db.SiteDecoy, 0, len(spec.Decoys))
	for _, d := range spec.Decoys {
		decoys = append(decoys, db.SiteDecoy{Type: d.Type, Path: d.Path})
	}
	return siteAPIView{
		Hostname:       spec.Hostname,
		Origin:         spec.Origin,
		PreserveHost:   spec.PreserveHost,
		InjectComments: spec.InjectComments,
		SinkletIDs:     spec.SinkletIDs,
		SinkletGroups:  s.SinkletGroups,
		Deny:           spec.Deny,
		Decoys:         decoys,
		SinkletPaths:   liveSinkletPaths(opt, spec.Hostname, spec.SinkletIDs),
		Policy:         spec.Policy,
		DefaultMode:    spec.DefaultMode,
		AfterTrip:      spec.AfterTrip,
		TripThreshold:  spec.TripThreshold,
		IsolateOrigin:  spec.IsolateOrigin,
		AttackAck:      spec.AttackAck,
	}
}

func compileSite(c db.SiteConfig) (*config.Site, error) {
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

func applySiteDefaults(opt Options, c db.SiteConfig) db.SiteConfig {
	st := db.DefaultSettings()
	if opt.DB != nil {
		if got, err := opt.DB.GetSettings(); err == nil {
			st = got
		}
	}
	if c.Policy == "" {
		c.Policy = st.Policy
	}
	if c.DefaultMode == "" {
		c.DefaultMode = st.DefaultMode
	}
	if c.AfterTrip == "" {
		c.AfterTrip = st.AfterTrip
	}
	if c.TripThreshold <= 0 {
		c.TripThreshold = st.TripThreshold
	}
	if c.IsolateOrigin == "" {
		c.IsolateOrigin = st.IsolateOrigin
	}
	if len(c.SinkletIDs) == 0 {
		c.SinkletIDs = append([]string(nil), st.SinkletIDs...)
	}
	c.Policy = mode.ParsePolicy(c.Policy)
	c.DefaultMode = mode.Parse(c.DefaultMode)
	c.AfterTrip = mode.Parse(c.AfterTrip)
	return c
}

func normalizeSettings(st db.Settings) db.Settings {
	st.Policy = mode.ParsePolicy(st.Policy)
	st.DefaultMode = mode.Parse(st.DefaultMode)
	st.AfterTrip = mode.Parse(st.AfterTrip)
	if st.TripThreshold <= 0 {
		st.TripThreshold = 2
	}
	if st.SinkletIDs == nil {
		st.SinkletIDs = []string{}
	}
	return st
}

func liveSinkletPaths(opt Options, hostname string, ids []string) map[string]string {
	out := map[string]string{}
	if opt.Engine == nil {
		return out
	}
	var rw sinklet.RewriteSet
	if opt.DB != nil && hostname != "" {
		if rows, err := opt.DB.ListPathRewrites(hostname); err == nil {
			rw = db.RewriteSetFrom(rows)
		}
	}
	want := map[string]struct{}{}
	for _, id := range ids {
		if id != "" {
			want[id] = struct{}{}
		}
	}
	if len(want) == 0 {
		return out
	}
	for _, p := range opt.Engine.Packs() {
		if p == nil || p.PrimaryPath() == "" {
			continue
		}
		if _, ok := want[p.ID]; !ok {
			continue
		}
		out[p.ID] = rw.ToLive(p.ID, p.PrimaryPath())
	}
	return out
}

func applySiteDecoyPaths(opt Options, prev, next db.SiteConfig, sinkletPaths map[string]string) error {
	if opt.DB == nil {
		return nil
	}
	oldByType := map[string]string{}
	for _, d := range prev.Decoys {
		if d.Type != "" && d.Path != "" {
			oldByType[d.Type] = d.Path
		}
	}
	for _, d := range next.Decoys {
		if d.Type == "" || d.Path == "" {
			continue
		}
		if old := oldByType[d.Type]; old != "" && old != d.Path {
			if err := opt.DB.RewriteAssignmentPaths(d.Type, old, d.Path); err != nil {
				return err
			}
		}
	}
	if opt.Engine == nil {
		return nil
	}
	if sinkletPaths == nil {
		sinkletPaths = map[string]string{}
		for _, d := range next.Decoys {
			if d.Type == "" || d.Path == "" {
				continue
			}
			if id := packIDForType(opt.Engine, next.SinkletIDs, d.Type); id != "" {
				sinkletPaths[id] = d.Path
			}
		}
	}
	existing, err := opt.DB.ListPathRewrites(next.Hostname)
	if err != nil {
		return err
	}
	rw := db.RewriteSetFrom(existing)
	for id, live := range sinkletPaths {
		pack := packByID(opt.Engine, id)
		if pack == nil {
			continue
		}
		yamlP := pack.PrimaryPath()
		if yamlP == "" {
			continue
		}
		oldLive := rw.ToLive(id, yamlP)
		from, to, drop := sinklet.PrimaryRewrite(pack, live)
		if drop {
			if err := opt.DB.DeletePackRewrite(next.Hostname, id, from, yamlP, pack.OwnedPrefix(yamlP)); err != nil {
				return err
			}
		} else {
			if err := opt.DB.DeletePackRewrite(next.Hostname, id, from, yamlP); err != nil {
				return err
			}
			if err := opt.DB.UpsertPathRewrite(db.PathRewrite{
				Hostname: next.Hostname, PackID: id, FromPrefix: from, ToPrefix: to,
			}); err != nil {
				return err
			}
		}
		newLive := yamlP
		if !drop {
			newLive = sinklet.RewriteSet{{PackID: id, From: from, To: to}}.ToLive(id, yamlP)
		}
		if oldLive != newLive {
			if err := opt.DB.RewriteAssignmentPaths(pack.Type, oldLive, newLive); err != nil {
				return err
			}
		}
	}
	return nil
}

func packByID(e *sinklet.Engine, id string) *sinklet.Pack {
	if e == nil || id == "" {
		return nil
	}
	for _, p := range e.Packs() {
		if p != nil && p.ID == id {
			return p
		}
	}
	return nil
}

func packIDForType(e *sinklet.Engine, ids []string, decoyType string) string {
	if e == nil || decoyType == "" {
		return ""
	}
	want := map[string]struct{}{}
	for _, id := range ids {
		want[id] = struct{}{}
	}
	var fallback string
	for _, p := range e.Packs() {
		if p == nil || p.Type != decoyType {
			continue
		}
		if _, ok := want[p.ID]; ok {
			return p.ID
		}
		if fallback == "" {
			fallback = p.ID
		}
	}
	return fallback
}
