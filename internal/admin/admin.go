package admin

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/AnthraX1/Attack_Barrier/internal/config"
	"github.com/AnthraX1/Attack_Barrier/internal/db"
	"github.com/AnthraX1/Attack_Barrier/internal/llm"
	"github.com/AnthraX1/Attack_Barrier/internal/mode"
	"github.com/AnthraX1/Attack_Barrier/internal/signatures"
	"github.com/AnthraX1/Attack_Barrier/internal/sinklet"
	"github.com/AnthraX1/Attack_Barrier/internal/util"
	"golang.org/x/crypto/bcrypt"
)

const credFileName = "admin-cred"

type Cred struct {
	Username     string
	PasswordHash string
	PasswordOnce string // plaintext only on first start, never persisted
}

type Options struct {
	Cred         *Cred
	DB           *db.Store
	Mode         *mode.Controller
	Sites        []*config.Site
	Catalog      *config.Catalog
	Engine       *sinklet.Engine
	Signatures   *signatures.List
	LLM          llm.Config
	PublicListen string
	AdminListen  string
	TripThresh   int
	CookieName   string
	sessionKey   []byte
}

func EnsureCred(dataDir string) (*Cred, error) {
	if err := util.EnsureDir(dataDir); err != nil {
		return nil, err
	}
	path := filepath.Join(dataDir, credFileName)
	if _, err := os.Stat(path); err == nil {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		_ = util.EnsureFileMode(path)
		c, err := parseCred(string(b))
		if err != nil {
			return nil, err
		}
		return c, nil
	}
	password := util.GenRandomAlphanumString(24)
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return nil, err
	}
	c := &Cred{
		Username:     "admin",
		PasswordHash: string(hash),
		PasswordOnce: password,
	}
	body := fmt.Sprintf("username=%s\npassword_hash=%s\n", c.Username, c.PasswordHash)
	if err := util.WriteFile0600(path, []byte(body)); err != nil {
		return nil, err
	}
	return c, nil
}

func parseCred(s string) (*Cred, error) {
	c := &Cred{Username: "admin"}
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "username":
			c.Username = strings.TrimSpace(v)
		case "password_hash":
			c.PasswordHash = strings.TrimSpace(v)
		}
	}
	if c.PasswordHash == "" {
		return nil, fmt.Errorf("admin-cred: missing password_hash")
	}
	return c, nil
}

func NewServer(addr string, cred *Cred) (*http.Server, error) {
	return New(addr, Options{Cred: cred})
}

func New(addr string, opt Options) (*http.Server, error) {
	bind, err := config.EnforceLoopback(addr)
	if err != nil {
		return nil, err
	}
	if opt.DB != nil && len(opt.DB.HMACKey()) >= 32 {
		opt.sessionKey = append([]byte(nil), opt.DB.HMACKey()...)
	} else {
		opt.sessionKey = newSessionKey()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("POST /api/login", func(w http.ResponseWriter, r *http.Request) {
		handleLogin(w, r, opt)
	})
	mux.HandleFunc("GET /api/me", withAuth(opt, handleMe))
	mux.HandleFunc("GET /api/status", withAuth(opt, handleStatus))
	mux.HandleFunc("GET /api/metrics", withAuth(opt, handleMetrics))
	mux.HandleFunc("GET /api/groups", withAuth(opt, handleGroups))
	mux.HandleFunc("GET /api/clients", withAuth(opt, handleClients))
	mux.HandleFunc("GET /api/trips", withAuth(opt, handleTrips))
	mux.HandleFunc("GET /api/trips/{id}", withAuth(opt, handleTrip))
	mux.HandleFunc("GET /api/decoys", withAuth(opt, handleDecoys))
	mux.HandleFunc("POST /api/decoys", withAuth(opt, handleCreateDecoy))
	mux.HandleFunc("PUT /api/decoys/{id}", withAuth(opt, handlePutDecoy))
	mux.HandleFunc("DELETE /api/decoys/{id}", withAuth(opt, handleDeleteDecoy))
	mux.HandleFunc("GET /api/canaries", withAuth(opt, handleCanaries))
	mux.HandleFunc("POST /api/canaries", withAuth(opt, handlePutCanary))
	mux.HandleFunc("PUT /api/canaries", withAuth(opt, handlePutCanary))
	mux.HandleFunc("DELETE /api/canaries", withAuth(opt, handleDeleteCanary))
	mux.HandleFunc("GET /api/ssrf-canary", withAuth(opt, handleGetSSRFCanary))
	mux.HandleFunc("PUT /api/ssrf-canary", withAuth(opt, handlePutSSRFCanary))
	mux.HandleFunc("GET /api/sinklets", withAuth(opt, handleSinklets))
	mux.HandleFunc("GET /api/settings", withAuth(opt, handleGetSettings))
	mux.HandleFunc("PUT /api/settings", withAuth(opt, handlePutSettings))
	mux.HandleFunc("GET /api/sites", withAuth(opt, handleSites))
	mux.HandleFunc("POST /api/sites", withAuth(opt, handleCreateSite))
	mux.HandleFunc("PUT /api/sites/{hostname}", withAuth(opt, handlePutSite))
	mux.HandleFunc("DELETE /api/sites/{hostname}", withAuth(opt, handleDeleteSite))
	mux.HandleFunc("GET /legacy", withAuth(opt, func(w http.ResponseWriter, _ *http.Request, opt Options) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(statusHTML(opt)))
	}))
	mux.Handle("/", webuiHandler())
	return &http.Server{
		Addr:    bind,
		Handler: mux,
	}, nil
}

type groupView struct {
	ID         string   `json:"id"`
	Token      string   `json:"token,omitempty"`
	Stage      string   `json:"stage"`
	Mode       string   `json:"mode"`
	TripReason string   `json:"trip_reason"`
	IPs        []string `json:"ips,omitempty"`
	CreatedAt  int64    `json:"created_at,omitempty"`
	UpdatedAt  int64    `json:"updated_at,omitempty"`
}

type countsView struct {
	Clients  int `json:"clients"`
	Groups   int `json:"groups"`
	Trips    int `json:"trips"`
	Decoys   int `json:"decoys"`
	Canaries int `json:"canaries"`
	Sinklets int `json:"sinklets"`
	Sites    int `json:"sites"`
}

type statusView struct {
	OK            bool        `json:"ok"`
	Phase         int         `json:"phase"`
	Policy        string      `json:"policy"`
	Default       string      `json:"default_mode"`
	AfterTrip     string      `json:"after_trip"`
	IsolateOrigin string      `json:"isolate_origin,omitempty"`
	AttackAck     bool        `json:"attack_mode_acknowledged"`
	LLMEnabled    bool        `json:"llm_enabled"`
	TripThreshold int         `json:"trip_threshold"`
	PublicListen  string      `json:"public_listen,omitempty"`
	AdminListen   string      `json:"admin_listen,omitempty"`
	CookieName    string      `json:"cookie_name,omitempty"`
	Counts        countsView  `json:"counts"`
	Groups        []groupView `json:"groups"`
}

func statusPayload(opt Options) statusView {
	out := statusView{
		OK:            true,
		Phase:         3,
		Policy:        mode.PolicyObserve,
		Default:       mode.PassThrough,
		AfterTrip:     mode.PassThrough,
		LLMEnabled:    opt.LLM.Enabled,
		TripThreshold: opt.TripThresh,
		PublicListen:  opt.PublicListen,
		AdminListen:   opt.AdminListen,
		CookieName:    opt.CookieName,
		Groups:        []groupView{},
	}
	if opt.Mode != nil {
		out.Policy = opt.Mode.Policy
		out.Default = opt.Mode.Default
		out.AfterTrip = opt.Mode.AfterTripMode()
		out.AttackAck = opt.Mode.AttackAck
		if opt.Mode.IsolateOrigin != nil {
			out.IsolateOrigin = opt.Mode.IsolateOrigin.String()
		}
	}
	if opt.Engine != nil {
		out.Counts.Sinklets = len(opt.Engine.Packs())
	}
	if opt.Catalog != nil {
		out.Counts.Sites = opt.Catalog.Len()
	} else {
		out.Counts.Sites = len(opt.Sites)
	}
	if opt.DB != nil {
		if n, err := opt.DB.SettingsCount(); err == nil && n > 0 {
			if st, err := opt.DB.GetSettings(); err == nil {
				out.Policy = st.Policy
				out.Default = st.DefaultMode
				out.AfterTrip = st.AfterTrip
				out.TripThreshold = st.TripThreshold
				out.IsolateOrigin = st.IsolateOrigin
				out.AttackAck = st.AttackAck
			}
		}
	}
	if opt.DB == nil {
		return out
	}
	if c, err := opt.DB.Counts(); err == nil {
		out.Counts.Clients = c.Clients
		out.Counts.Groups = c.Groups
		out.Counts.Trips = c.Trips
		out.Counts.Decoys = c.Decoys
		out.Counts.Canaries = c.Canaries
	}
	groups, err := opt.DB.ListGroups()
	if err != nil {
		return out
	}
	for _, g := range groups {
		out.Groups = append(out.Groups, toGroupView(opt, g))
	}
	return out
}

func toGroupView(opt Options, g db.Group) groupView {
	gv := groupView{
		ID:         g.ID,
		Token:      g.Token,
		Stage:      g.Stage,
		Mode:       g.Mode,
		TripReason: g.TripReason,
		CreatedAt:  g.CreatedAt,
		UpdatedAt:  g.UpdatedAt,
	}
	if gv.Mode == "" {
		gv.Mode = mode.PassThrough
	}
	if opt.DB != nil {
		ips, _ := opt.DB.ListGroupIPs(g.ID)
		gv.IPs = ips
	}
	return gv
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func statusHTML(opt Options) string {
	st := statusPayload(opt)
	var b strings.Builder
	b.WriteString(`<!doctype html>
<title>Attack Barrier</title>
<h1>Attack Barrier</h1>
<p>Operator console. Public reverse proxy is a separate listener.</p>
<p>Policy: `)
	b.WriteString(html.EscapeString(st.Policy))
	b.WriteString(` · default: `)
	b.WriteString(html.EscapeString(st.Default))
	b.WriteString(` · after trip: `)
	b.WriteString(html.EscapeString(st.AfterTrip))
	b.WriteString(`</p>
<table border="1" cellpadding="6" cellspacing="0">
<tr><th>Group</th><th>Stage</th><th>Mode</th><th>Trip reason</th></tr>
`)
	if len(st.Groups) == 0 {
		b.WriteString(`<tr><td colspan="4">No groups yet</td></tr>`)
	}
	for _, g := range st.Groups {
		b.WriteString("<tr><td>")
		b.WriteString(html.EscapeString(g.ID))
		b.WriteString("</td><td>")
		b.WriteString(html.EscapeString(g.Stage))
		b.WriteString("</td><td>")
		b.WriteString(html.EscapeString(g.Mode))
		b.WriteString("</td><td>")
		b.WriteString(html.EscapeString(g.TripReason))
		b.WriteString("</td></tr>\n")
	}
	b.WriteString("</table>\n")
	return b.String()
}

func withAuth(opt Options, fn func(http.ResponseWriter, *http.Request, Options)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r, opt) {
			return
		}
		fn(w, r, opt)
	}
}

func requireAuth(w http.ResponseWriter, r *http.Request, opt Options) bool {
	if user, ok := identityFromRequest(r, opt); ok && user != "" {
		return true
	}
	w.Header().Set("WWW-Authenticate", `Basic realm="attack-barrier"`)
	http.Error(w, "unauthorized", http.StatusUnauthorized)
	return false
}

func identityFromRequest(r *http.Request, opt Options) (string, bool) {
	if opt.Cred == nil {
		return "", false
	}
	if authz := r.Header.Get("Authorization"); strings.HasPrefix(strings.ToLower(authz), "bearer ") {
		token := strings.TrimSpace(authz[7:])
		if user, ok := parseToken(opt.sessionKey, token); ok && subtle.ConstantTimeCompare([]byte(user), []byte(opt.Cred.Username)) == 1 {
			return user, true
		}
	}
	user, pass, ok := r.BasicAuth()
	if ok && credOK(opt.Cred, user, pass) {
		return user, true
	}
	return "", false
}

func credOK(c *Cred, user, pass string) bool {
	if c == nil {
		return false
	}
	uOK := subtle.ConstantTimeCompare([]byte(user), []byte(c.Username)) == 1
	if !uOK {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(c.PasswordHash), []byte(pass)) == nil
}
