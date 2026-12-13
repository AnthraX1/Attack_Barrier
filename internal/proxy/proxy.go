/*
Copyright (c) 2018-2023 Kuba Gretzky. All rights reserved.

This source file is derived from evilginx2 (https://github.com/kgretzky/evilginx2)
core/http_proxy.go reverse-proxy wiring (goproxy NonproxyHandler, OnRequest,
OnResponse). Originally a modified version of bettercap
(https://github.com/bettercap/bettercap). Credits go to Simone Margaritelli
(@evilsocket) for providing awesome piece of code!

Attack Barrier is a reverse proxy in front of a real origin. Phishlets,
credential capture, gophish, phishing DNS, Host/URL conversion, CSP stripping,
and auto_filter (CONVERT_TO_*_URLS) are not included and must never be enabled.
*/

package proxy

import (
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/AnthraX1/Attack_Barrier/internal/config"
	"github.com/AnthraX1/Attack_Barrier/internal/db"
	"github.com/AnthraX1/Attack_Barrier/internal/llm"
	"github.com/AnthraX1/Attack_Barrier/internal/mode"
	"github.com/AnthraX1/Attack_Barrier/internal/signatures"
	"github.com/AnthraX1/Attack_Barrier/internal/sinklet"
	"github.com/AnthraX1/Attack_Barrier/internal/tripwire"
	"github.com/elazarl/goproxy"
)

const (
	httpReadTimeout    = 45 * time.Second
	httpWriteTimeout   = 45 * time.Second
	rewriteBudget      = 10 * time.Millisecond
	identityTokenParam = "k"
)

type requestCtx struct {
	Client           *db.Client
	Site             *config.Site
	Group            *db.Group
	Mode             string
	Created          bool
	OrigHost         string
	ObservePack      *sinklet.Pack
	ObserveYAML      string
	ObserveRendered  sinklet.Rendered
	ObserveCandidate bool
}

type Options struct {
	Sites      []*config.Site
	Catalog    *config.Catalog
	DB         *db.Store
	CookieName string
	CookieTTL  time.Duration
	Engine     *sinklet.Engine
	Tripwire   *tripwire.Detector
	LLM        *llm.Client
	Mode       *mode.Controller
	Signatures *signatures.List
}

type Proxy struct {
	Server     *http.Server
	Proxy      *goproxy.ProxyHttpServer
	catalog    *config.Catalog
	db         *db.Store
	cookieName string
	cookieTTL  time.Duration
	engine     *sinklet.Engine
	tripwire   *tripwire.Detector
	llm        *llm.Client
	mode       *mode.Controller
	signatures *signatures.List
	budget     time.Duration
}

func New(addr string, opts Options) (*Proxy, error) {
	if opts.CookieName == "" {
		opts.CookieName = "sid"
	}
	if opts.CookieTTL == 0 {
		opts.CookieTTL = 87600 * time.Hour
	}
	sigs := opts.Signatures
	if sigs == nil {
		sigs = signatures.Builtin()
	}
	cat := opts.Catalog
	if cat == nil {
		cat = config.NewCatalog(opts.Sites)
	}
	p := &Proxy{
		Proxy:      goproxy.NewProxyHttpServer(),
		catalog:    cat,
		db:         opts.DB,
		cookieName: opts.CookieName,
		cookieTTL:  opts.CookieTTL,
		engine:     opts.Engine,
		tripwire:   opts.Tripwire,
		llm:        opts.LLM,
		mode:       opts.Mode,
		signatures: sigs,
		budget:     rewriteBudget,
	}
	p.Proxy.Verbose = false
	p.Proxy.NonproxyHandler = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		req.URL.Scheme = "http"
		if req.TLS != nil {
			req.URL.Scheme = "https"
		}
		req.URL.Host = req.Host
		p.Proxy.ServeHTTP(w, req)
	})

	p.Proxy.OnRequest().DoFunc(p.onRequest)
	p.Proxy.OnResponse().DoFunc(p.onResponse)

	p.Server = &http.Server{
		Addr:         addr,
		Handler:      p.Proxy,
		ReadTimeout:  httpReadTimeout,
		WriteTimeout: httpWriteTimeout,
	}
	return p, nil
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.Proxy.ServeHTTP(w, r)
}

func (p *Proxy) ListenAndServe() error {
	slog.Info("proxy listening", "addr", p.Server.Addr)
	return p.Server.ListenAndServe()
}

func (p *Proxy) onRequest(req *http.Request, ctx *goproxy.ProxyCtx) (outReq *http.Request, outResp *http.Response) {
	outReq = req
	defer func() {
		if rec := recover(); rec != nil {
			slog.Error("request mutation panic, fail-open to origin", "panic", rec)
			outReq = req
			outResp = nil
		}
	}()

	ps := &requestCtx{OrigHost: req.Host}
	ctx.UserData = ps

	site := p.lookupSite(req.Host)
	if site == nil {
		return req, interceptRequest(req, &ShortCircuit{
			Status: http.StatusNotFound,
			MIME:   "text/plain",
			Body:   []byte("Not Found\n"),
		})
	}
	ps.Site = site

	clientIP := remoteIP(req)
	cookie := ""
	if c, err := req.Cookie(p.cookieName); err == nil {
		cookie = c.Value
	}
	token := req.URL.Query().Get(identityTokenParam)

	if p.db != nil {
		cl, created, err := p.db.Identify(cookie, token, clientIP, req.UserAgent())
		if err != nil {
			slog.Warn("identify failed, fail-open without identity", "err", err)
		} else {
			ps.Client = cl
			ps.Created = created
			if g, gerr := p.db.GetGroupByToken(cl.HMACToken); gerr == nil {
				ps.Group = g
			}
			allowAttack := p.allowAttack(ps)
			defs := p.decoyDefs(site, allowAttack)
			if _, err := p.db.EnsureDecoys(cl, defs, site.IsDeniedOriginRoute); err != nil {
				slog.Warn("decoy assignment failed, fail-open", "err", err)
			}
			p.ensureCanaries(cl, site, allowAttack)
		}
	}
	ps.Mode = p.effectiveMode(ps)

	if ps.Mode == mode.Block {
		return req, interceptRequest(req, blockResponse())
	}

	if !site.IsDeniedOriginRoute(req.URL.Path) {
		if rendered, pack, yamlPath, ok := p.renderPack(req, ps); ok {
			if config.AlwaysIntercept(req.URL.Path) || (pack != nil && pack.IsAttack()) {
				imm, reason := packTrip(rendered)
				p.recordDecoyTrip(ps, req, clientIP, rendered.Type, imm, reason)
				return req, interceptRequest(req, packCircuit(rendered))
			}
			ps.ObservePack = pack
			ps.ObserveYAML = yamlPath
			ps.ObserveRendered = rendered
			ps.ObserveCandidate = true
		} else if site.IsDecoyPath(req.URL.Path) {
			if config.AlwaysIntercept(req.URL.Path) {
				p.recordDecoyTrip(ps, req, clientIP, site.DecoyType(req.URL.Path), false, "")
				return req, interceptRequest(req, decoyResponse())
			}
			ps.ObserveCandidate = true
		} else if ps.Client != nil && p.db != nil {
			inst, err := p.db.LookupDecoyPath(ps.Client.ID, req.URL.Path)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				slog.Warn("decoy lookup failed, fail-open", "err", err)
			} else if inst != nil {
				if config.AlwaysIntercept(inst.Path) {
					p.recordDecoyTrip(ps, req, clientIP, inst.DecoyType, false, "")
					return req, interceptRequest(req, decoyResponse())
				}
				ps.ObserveCandidate = true
			}
		}
	}

	if !ps.ObserveCandidate && (ps.Mode == mode.Labyrinth || ps.Mode == mode.Honeypot) {
		if rendered, ok := p.renderLabyrinth(req, ps); ok {
			return req, interceptRequest(req, packCircuit(rendered))
		}
		if ps.Mode == mode.Honeypot {
			return req, interceptRequest(req, decoyResponse())
		}
	}

	p.scanCanaryAgainstOrigin(ps, req, clientIP)

	origin := site.OriginURL
	if ps.Mode == mode.Attack {
		if u := p.isolateURLFor(ps); u != nil {
			origin = u
		}
	}
	req.URL.Scheme = origin.Scheme
	req.URL.Host = origin.Host
	if !site.ShouldPreserveHost() {
		req.Host = origin.Host
	} else {
		req.Host = ps.OrigHost
	}
	if token != "" {
		qs := req.URL.Query()
		qs.Del(identityTokenParam)
		req.URL.RawQuery = qs.Encode()
	}
	if prior := req.Header.Get("X-Forwarded-For"); prior == "" {
		req.Header.Set("X-Forwarded-For", clientIP)
	} else {
		req.Header.Set("X-Forwarded-For", prior+", "+clientIP)
	}
	req.Header.Set("X-Forwarded-Host", ps.OrigHost)
	req.Header.Set("X-Forwarded-Proto", req.URL.Scheme)
	return req, nil
}

func (p *Proxy) onResponse(resp *http.Response, ctx *goproxy.ProxyCtx) *http.Response {
	if resp == nil {
		return nil
	}
	ps, _ := ctx.UserData.(*requestCtx)
	if ps == nil {
		return resp
	}

	if ps.ObserveCandidate {
		resp = p.observeOriginPath(resp, ctx, ps)
	}

	if ps.Client != nil && (ps.Created || missingCookie(resp, p.cookieName)) {
		ck := &http.Cookie{
			Name:     p.cookieName,
			Value:    ps.Client.Cookie,
			Path:     "/",
			Expires:  time.Now().Add(p.cookieTTL),
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
		}
		if _, err := MutateResponse(resp, ResponseMutation{CookieSet: []http.Cookie{*ck}}); err != nil {
			slog.Warn("identity cookie mutation failed, fail-open", "err", err)
		}
	}

	if ps.Site == nil || !ps.Site.ShouldInjectComments() || ps.Client == nil {
		return resp
	}
	mime := contentMIME(resp.Header)
	if !injectableMIME(mime) {
		return resp
	}

	orig, err := snapshotBody(resp)
	if err != nil {
		slog.Warn("body snapshot failed, fail-open", "err", err)
		return resp
	}
	comment := p.inertComment(ps.Client)
	seed, token := []byte(nil), ""
	if ps.Client != nil {
		seed, token = ps.Client.Seed, ps.Client.HMACToken
	}
	withFailOpen(resp, orig, p.budget, func() error {
		injected := orig
		if p.engine != nil {
			var ierr error
			injected, ierr = p.engine.InjectHTMLRewritten(orig, mime, seed, token, p.rewrites(ps.Site))
			if ierr != nil {
				return ierr
			}
			injected = p.overlayStoredCanaries(injected, seed, ps.Client)
		}
		injected = InjectInertComment(injected, mime, comment)
		if p.blockedBytes(injected) {
			return errors.New("deny-list signature in planted bytes")
		}
		if addedExecutableScript(orig, injected) {
			return errors.New("refusing executable javascript inject")
		}
		restoreBody(resp, injected)
		return nil
	})
	return resp
}

func (p *Proxy) recordDecoyTrip(ps *requestCtx, req *http.Request, ip, decoyType string, immediate bool, reason string) {
	if p.db == nil || ps == nil || ps.Client == nil {
		return
	}
	groupID := ""
	if g, err := p.db.JoinGroupByToken(ps.Client.HMACToken, ip); err == nil && g != nil {
		groupID = g.ID
	}
	_ = p.db.RecordTrip(tripWithHTTP(db.Trip{
		ClientID:  ps.Client.ID,
		GroupID:   groupID,
		DecoyType: decoyType,
		IP:        ip,
		Path:      req.URL.Path,
	}, req, origHostOf(ps, req)))
	p.afterTrip(ps.Client, groupID, immediate, reason, siteOf(ps))
}

func packTrip(r sinklet.Rendered) (bool, string) {
	if r.StrongSignal() {
		return true, "content-follow"
	}
	return false, ""
}

func (p *Proxy) afterTrip(client *db.Client, groupID string, immediate bool, reason string, site *config.Site) {
	if p.db == nil || client == nil {
		return
	}
	n, _ := p.db.DistinctDecoyTypes(client.ID)
	if groupID != "" {
		if gn, err := p.db.DistinctDecoyTypesByGroup(groupID); err == nil && gn > n {
			n = gn
		}
		seq, _ := p.db.GroupTripTypesInOrder(groupID)
		stageOf := func(t string) string { return "" }
		if p.engine != nil {
			stageOf = p.engine.StageOf
		}
		stage := tripwire.InferStage(seq, stageOf)
		if g, err := p.db.GetGroupByToken(client.HMACToken); err == nil && g != nil && g.Stage != stage {
			_ = p.db.RecordStageEvent(groupID, stage, "decoy-sequence")
		}
	}
	tripped := immediate || n >= p.tripThreshold(site)
	if !tripped {
		return
	}
	if p.llm != nil {
		p.llm.MarkTripped()
	}
	if reason == "" {
		if immediate {
			reason = "canary-reuse"
		} else {
			reason = "decoy-threshold"
		}
	}
	if groupID == "" {
		return
	}
	ctrl := p.controllerFor(site)
	if ctrl == nil || ctrl.Observing() {
		_ = p.db.SetTripReason(groupID, reason)
		return
	}
	_ = p.db.SetGroupMode(groupID, ctrl.AfterTripMode(), reason)
}

func (p *Proxy) renderPack(req *http.Request, ps *requestCtx) (sinklet.Rendered, *sinklet.Pack, string, bool) {
	if p.engine == nil || req == nil || req.URL == nil {
		return sinklet.Rendered{}, nil, "", false
	}
	groups, ids := packSelect(siteOf(ps))
	rw := p.rewrites(siteOf(ps))
	seed, token := []byte(nil), ""
	if ps != nil && ps.Client != nil {
		seed, token = ps.Client.Seed, ps.Client.HMACToken
	}
	pack, _, ok := p.engine.LookupRewrittenMethod(req.URL.Path, req.Method, groups, ids, p.allowAttack(ps), rw, seed)
	if !ok {
		return sinklet.Rendered{}, nil, "", false
	}
	yamlPath := rw.ToYAML(pack.ID, req.URL.Path)
	out, ok := p.engine.RenderRewrittenReq(req.URL.Path, req.Method, groups, ids, seed, token, p.allowAttack(ps), rw, req)
	if !ok {
		return sinklet.Rendered{}, nil, "", false
	}
	var client *db.Client
	if ps != nil {
		client = ps.Client
	}
	out.Body = p.applyCanaryOverlay(pack, seed, out.Body, client)
	out.Body = p.sanitize(out.Body)
	return out, pack, yamlPath, true
}

func (p *Proxy) renderLabyrinth(req *http.Request, ps *requestCtx) (sinklet.Rendered, bool) {
	if p.engine == nil || req == nil || req.URL == nil {
		return sinklet.Rendered{}, false
	}
	groups, ids := packSelect(siteOf(ps))
	seed, token := []byte(nil), ""
	if ps != nil && ps.Client != nil {
		seed, token = ps.Client.Seed, ps.Client.HMACToken
	}
	out := p.engine.LabyrinthRewritten(req.URL.Path, groups, ids, seed, token, p.allowAttack(ps), p.rewrites(siteOf(ps)))
	out.Body = p.sanitize(out.Body)
	return out, true
}

func (p *Proxy) rewrites(site *config.Site) sinklet.RewriteSet {
	if p == nil || p.db == nil || site == nil {
		return nil
	}
	rows, err := p.db.ListPathRewrites(site.Hostname)
	if err != nil {
		slog.Warn("list path rewrites failed, fail-open", "err", err)
		return nil
	}
	return db.RewriteSetFrom(rows)
}

func (p *Proxy) observeOriginPath(resp *http.Response, ctx *goproxy.ProxyCtx, ps *requestCtx) *http.Response {
	if resp == nil || ps == nil {
		return resp
	}
	code := resp.StatusCode
	req := resp.Request
	if req == nil && ctx != nil {
		req = ctx.Req
	}
	if originOwnsStatus(code) {
		if ps.ObservePack != nil && req != nil {
			p.renameConflictingPack(ps, req.URL.Path)
		}
		return resp
	}
	if !originVacantStatus(code) {
		return resp
	}
	if ps.ObservePack != nil && ps.ObserveRendered.Type != "" {
		applyRendered(resp, ps.ObserveRendered)
		ip := ""
		if req != nil {
			ip = remoteIP(req)
			imm, reason := packTrip(ps.ObserveRendered)
			p.recordDecoyTrip(ps, req, ip, ps.ObserveRendered.Type, imm, reason)
		}
		return resp
	}
	return resp
}

func (p *Proxy) renameConflictingPack(ps *requestCtx, livePath string) {
	if p.db == nil || ps == nil || ps.ObservePack == nil || ps.Site == nil {
		return
	}
	yamlPath := ps.ObserveYAML
	if yamlPath == "" {
		yamlPath = livePath
	}
	from := ps.ObservePack.OwnedPrefix(yamlPath)
	if from == "" || config.AlwaysIntercept(from) {
		return
	}
	host := ps.Site.Hostname
	to := ""
	for n := 0; n < 8; n++ {
		cand := db.NextRewritePrefix(from, host, ps.ObservePack.ID, n)
		if config.AlwaysIntercept(cand) || ps.Site.IsDeniedOriginRoute(cand) {
			continue
		}
		to = cand
		break
	}
	if to == "" || to == from {
		return
	}
	if err := p.db.UpsertPathRewrite(db.PathRewrite{
		Hostname: host, PackID: ps.ObservePack.ID, FromPrefix: from, ToPrefix: to,
	}); err != nil {
		slog.Warn("path rewrite persist failed", "err", err)
		return
	}
	if err := p.db.RewriteAssignmentPaths(ps.ObservePack.Type, from, to); err != nil {
		slog.Warn("assignment path rewrite failed", "err", err)
	}
}

func originOwnsStatus(code int) bool {
	if code >= 200 && code < 400 {
		return true
	}
	switch code {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusMethodNotAllowed:
		return true
	default:
		return false
	}
}

func originVacantStatus(code int) bool {
	return code == http.StatusNotFound || code == http.StatusGone
}

func applyRendered(resp *http.Response, r sinklet.Rendered) {
	if resp == nil {
		return
	}
	status := r.Status
	if status == 0 {
		status = http.StatusOK
	}
	resp.StatusCode = status
	resp.Status = http.StatusText(status)
	if r.MIME != "" {
		resp.Header.Set("Content-Type", r.MIME)
	}
	restoreBody(resp, r.Body)
}

func (p *Proxy) ensureCanaries(cl *db.Client, site *config.Site, allowAttack bool) {
	if p.engine == nil || p.db == nil || cl == nil {
		return
	}
	groups, ids := packSelect(site)
	mats := p.engine.MaterializeCanariesSelected(cl.Seed, groups, ids, allowAttack)
	defs := make([]db.CanaryDef, 0, len(mats))
	for _, m := range mats {
		defs = append(defs, db.CanaryDef{Value: m.Value, DecoyType: m.Type, Name: m.Name})
	}
	if err := p.db.EnsureCanaries(cl.ID, defs); err != nil {
		slog.Warn("canary store failed, fail-open", "err", err)
	}
}

func (p *Proxy) scanCanaryAgainstOrigin(ps *requestCtx, req *http.Request, ip string) {
	if p.db == nil || req == nil {
		return
	}
	haystack := peekRequestHaystack(req)
	if p.scanSSRFCanary(ps, req, ip, haystack) {
		return
	}
	for _, cand := range canaryCandidates(haystack) {
		rec, err := p.db.LookupCanaryOptional(cand)
		if err != nil {
			slog.Warn("canary lookup failed, fail-open", "err", err)
			return
		}
		if rec == nil {
			continue
		}
		owner, err := p.db.GetClientByID(rec.ClientID)
		if err != nil {
			continue
		}
		if rec.ClientID == db.OperatorClientID && ps != nil && ps.Client != nil {
			owner = ps.Client
		}
		p.recordCanaryReuse(ps, req, ip, owner)
		return
	}
}

func (p *Proxy) scanSSRFCanary(ps *requestCtx, req *http.Request, ip, haystack string) bool {
	if haystack == "" {
		return false
	}
	creds, err := p.db.GetSSRFCanary()
	if err != nil {
		slog.Warn("ssrf canary lookup failed, fail-open", "err", err)
		return false
	}
	for _, tok := range creds.WatchValues() {
		if strings.Contains(haystack, tok) {
			var owner *db.Client
			if ps != nil {
				owner = ps.Client
			}
			p.recordCanaryReuse(ps, req, ip, owner)
			return true
		}
	}
	return false
}

func (p *Proxy) ssrfOverlay() map[string]string {
	if p == nil || p.db == nil {
		return nil
	}
	creds, err := p.db.GetSSRFCanary()
	if err != nil {
		slog.Warn("ssrf canary load failed, using hmac bait", "err", err)
		return nil
	}
	return creds.Overlay()
}

func (p *Proxy) overlayStoredCanaries(body []byte, seed []byte, client *db.Client) []byte {
	if p == nil || p.engine == nil || len(body) == 0 {
		return body
	}
	for _, pack := range p.engine.Packs() {
		body = p.applyCanaryOverlay(pack, seed, body, client)
	}
	return body
}

func (p *Proxy) applyCanaryOverlay(pack *sinklet.Pack, seed, body []byte, client *db.Client) []byte {
	if pack == nil {
		return body
	}
	overlay := map[string]string{}
	if client != nil && p.db != nil {
		got, err := p.db.CanaryOverlay(client.ID, pack.Type)
		if err != nil {
			slog.Warn("canary overlay load failed, using hmac bait", "err", err)
		} else {
			for k, v := range got {
				overlay[k] = v
			}
		}
	}
	if pack.Type == "ssrf" {
		for k, v := range p.ssrfOverlay() {
			overlay[k] = v
		}
	}
	return pack.OverlayBody(body, seed, overlay)
}

func (p *Proxy) recordCanaryReuse(ps *requestCtx, req *http.Request, ip string, owner *db.Client) {
	if owner == nil && ps != nil {
		owner = ps.Client
	}
	if owner == nil {
		return
	}
	g, _ := p.db.JoinGroupByToken(owner.HMACToken, ip)
	groupID := ""
	if g != nil {
		groupID = g.ID
	}
	clientID := owner.ID
	if ps != nil && ps.Client != nil {
		clientID = ps.Client.ID
		if ps.Client.HMACToken != owner.HMACToken {
			_, _ = p.db.JoinGroupByToken(owner.HMACToken, ip)
		}
	}
	_ = p.db.RecordTrip(tripWithHTTP(db.Trip{
		ClientID:  clientID,
		GroupID:   groupID,
		DecoyType: "canary",
		IP:        ip,
		Path:      req.URL.Path,
	}, req, origHostOf(ps, req)))
	p.afterTrip(owner, groupID, true, "canary-reuse", siteOf(ps))
}

func decoyResponse() *ShortCircuit {
	return &ShortCircuit{
		Status: http.StatusNotFound,
		MIME:   "text/plain",
		Body:   SanitizePlanted([]byte("Not Found\n")),
	}
}

func blockResponse() *ShortCircuit {
	return &ShortCircuit{
		Status: http.StatusNotFound,
		MIME:   "text/plain",
		Body:   []byte("Not Found\n"),
	}
}

func packCircuit(r sinklet.Rendered) *ShortCircuit {
	return &ShortCircuit{
		Status: r.Status,
		MIME:   r.MIME,
		Body:   r.Body,
	}
}

func (p *Proxy) decoyDefs(site *config.Site, allowAttack bool) []db.DecoyDef {
	var out []db.DecoyDef
	seen := map[string]struct{}{}
	if site != nil {
		for _, d := range site.DecoyList() {
			if d.Type == "" {
				continue
			}
			if _, ok := seen[d.Type]; ok {
				continue
			}
			seen[d.Type] = struct{}{}
			out = append(out, db.DecoyDef{Type: d.Type, Path: d.Path})
		}
	}
	if p != nil && p.engine != nil {
		groups, ids := packSelect(site)
		for _, d := range p.engine.DecoyDefsRewritten(groups, ids, allowAttack, p.rewrites(site)) {
			if d.Type == "" {
				continue
			}
			if _, ok := seen[d.Type]; ok {
				continue
			}
			seen[d.Type] = struct{}{}
			out = append(out, db.DecoyDef{Type: d.Type, Path: d.Path})
		}
	}
	return out
}

func addedExecutableScript(orig, next []byte) bool {
	o := strings.ToLower(string(orig))
	n := strings.ToLower(string(next))
	if strings.Contains(n, "<script") && !strings.Contains(o, "<script") {
		return true
	}
	if strings.Contains(n, "javascript:") && !strings.Contains(o, "javascript:") {
		return true
	}
	return false
}

func (p *Proxy) inertComment(c *db.Client) string {
	mac := hmac.New(sha256.New, c.Seed)
	_, _ = mac.Write([]byte("inert-comment"))
	h := hex.EncodeToString(mac.Sum(nil)[:4])
	return "build " + h
}

func missingCookie(resp *http.Response, name string) bool {
	for _, c := range resp.Cookies() {
		if c.Name == name {
			return false
		}
	}
	return true
}

func remoteIP(req *http.Request) string {
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		if req.RemoteAddr != "" {
			return req.RemoteAddr
		}
		return ""
	}
	return host
}

func (p *Proxy) lookupSite(host string) *config.Site {
	if p != nil && p.catalog != nil {
		return p.catalog.Lookup(host)
	}
	return nil
}

func (p *Proxy) effectiveMode(ps *requestCtx) string {
	ctrl := p.controllerFor(siteOf(ps))
	if ctrl == nil {
		return mode.PassThrough
	}
	gm := ""
	if ps != nil && ps.Group != nil {
		gm = ps.Group.Mode
	}
	return ctrl.Effective(gm)
}

func (p *Proxy) allowAttack(ps *requestCtx) bool {
	ctrl := p.controllerFor(siteOf(ps))
	if ctrl == nil {
		return false
	}
	return ctrl.AllowAttack(p.effectiveMode(ps))
}

func (p *Proxy) isolateURLFor(ps *requestCtx) *url.URL {
	ctrl := p.controllerFor(siteOf(ps))
	if ctrl == nil {
		return nil
	}
	return ctrl.IsolateURL()
}

func (p *Proxy) controllerFor(site *config.Site) *mode.Controller {
	if site != nil {
		if c := site.Controller(); c != nil {
			return c
		}
	}
	if p != nil {
		return p.mode
	}
	return nil
}

func (p *Proxy) tripThreshold(site *config.Site) int {
	if site != nil && site.TripThreshold > 0 {
		return site.TripThreshold
	}
	if p != nil && p.tripwire != nil && p.tripwire.Threshold > 0 {
		return p.tripwire.Threshold
	}
	return 2
}

func siteOf(ps *requestCtx) *config.Site {
	if ps == nil {
		return nil
	}
	return ps.Site
}

func packSelect(site *config.Site) (groups, ids []string) {
	if site == nil {
		return nil, nil
	}
	return site.SinkletGroups, site.SinkletIDs
}

func (p *Proxy) sanitize(body []byte) []byte {
	if p == nil {
		return SanitizePlanted(body)
	}
	return sanitizeWith(p.signatures, body)
}

func (p *Proxy) blockedBytes(body []byte) bool {
	if p == nil || p.signatures == nil {
		return defaultDeny.Blocked(string(body))
	}
	return p.signatures.Blocked(string(body))
}

func (p *Proxy) AutoFilterEnabled() bool {
	return false
}
