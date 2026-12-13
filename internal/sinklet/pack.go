package sinklet

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	StageRecon = "recon"
	StageDump  = "dump"
	StageCreds = "creds"
)

// Pack is a YAML decoy plugin loaded at startup.
type Pack struct {
	ID            string       `yaml:"id"`
	Type          string       `yaml:"type"`
	Stage         string       `yaml:"stage"`
	Groups        []string     `yaml:"groups"`
	Inject        []InjectRule `yaml:"inject"`
	Paths         []PathRule   `yaml:"paths"`
	FollowThrough []PathRule   `yaml:"follow_through"`
	Canaries      []CanarySpec `yaml:"canaries"`

	exact     map[string]PathRule
	prefix    []PathRule
	templates []PathRule
}

func (p *Pack) IsAttack() bool {
	if p == nil {
		return false
	}
	return strings.HasPrefix(p.ID, "attack-") || strings.EqualFold(p.Type, "attack")
}

type InjectRule struct {
	Kind        string `yaml:"kind"` // comment, meta, attr
	Text        string `yaml:"text"`
	Name        string `yaml:"name"`
	Content     string `yaml:"content"`
	Tag         string `yaml:"tag"`
	Attr        string `yaml:"attr"`
	Value       string `yaml:"value"`
	OnlyIfEmpty bool   `yaml:"only_if_empty"`
}

type PathRule struct {
	Path   string `yaml:"path"`
	Prefix string `yaml:"prefix"`
	// Method, if set, matches only that HTTP method (POST, GET, …).
	// Empty matches any method.
	Method string `yaml:"method"`
	Status int    `yaml:"status"`
	MIME   string `yaml:"mime"`
	Body   string `yaml:"body"`
	// Generator selects a Go-rendered body (e.g. ssrf-fetch).
	Generator string `yaml:"generator"`
	// Signal "strong" trips immediately when this path is requested.
	// Use for HMAC-unique URLs planted only inside JS or source maps.
	Signal string `yaml:"signal"`
}

type CanarySpec struct {
	Name   string `yaml:"name"`
	Length int    `yaml:"length"`
	Kind   string `yaml:"kind"`
}

type Rendered struct {
	Status int
	MIME   string
	Body   []byte
	Type   string
	PackID string
	Signal string
}

func (r Rendered) StrongSignal() bool {
	return strongSignal(r.Signal)
}

func strongSignal(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "strong", "content-follow", "source-follow":
		return true
	default:
		return false
	}
}

func (p *Pack) Name() string { return p.ID }

func (p *Pack) Match(req *http.Request) bool {
	if p == nil || req == nil || req.URL == nil {
		return false
	}
	_, ok := p.LookupSeedMethod(req.URL.Path, req.Method, nil)
	return ok
}

func (p *Pack) MutateRequest(req *http.Request) (*http.Request, *http.Response, error) {
	if req == nil {
		return req, nil, nil
	}
	rule, ok := p.LookupSeedMethod(req.URL.Path, req.Method, nil)
	if !ok {
		return req, nil, nil
	}
	out := p.RenderReq(rule, nil, "", req)
	return req, renderHTTP(req, out), nil
}

func (p *Pack) MutateResponse(resp *http.Response) (*http.Response, error) {
	return resp, nil
}

func (p *Pack) Lookup(path string) (PathRule, bool) {
	return p.LookupSeed(path, nil)
}

func (p *Pack) LookupSeed(path string, seed []byte) (PathRule, bool) {
	return p.LookupSeedMethod(path, http.MethodGet, seed)
}

func (p *Pack) LookupSeedMethod(path, method string, seed []byte) (PathRule, bool) {
	if p == nil {
		return PathRule{}, false
	}
	path = normalizePath(path)
	if rule, ok := p.exact[path]; ok && methodOK(rule, method) {
		return rule, true
	}
	if len(seed) > 0 {
		for _, rule := range p.templates {
			live := normalizePath(expand(rule.Path, p, seed, ""))
			if live != "" && live == path && methodOK(rule, method) {
				return rule, true
			}
		}
	}
	for _, rule := range p.prefix {
		if !methodOK(rule, method) {
			continue
		}
		pref := normalizePath(rule.Prefix)
		if path == pref || strings.HasPrefix(path, strings.TrimSuffix(pref, "/")+"/") || strings.HasPrefix(path, pref) {
			return rule, true
		}
	}
	return PathRule{}, false
}

func methodOK(rule PathRule, method string) bool {
	want := strings.ToUpper(strings.TrimSpace(rule.Method))
	if want == "" {
		return true
	}
	got := strings.ToUpper(strings.TrimSpace(method))
	if got == "" {
		got = http.MethodGet
	}
	return got == want
}

func (p *Pack) Render(rule PathRule, seed []byte, token string) Rendered {
	return p.RenderReq(rule, seed, token, nil)
}

func (p *Pack) RenderReq(rule PathRule, seed []byte, token string, req *http.Request) Rendered {
	status := rule.Status
	if status == 0 {
		status = http.StatusOK
	}
	mime := rule.MIME
	if mime == "" {
		mime = "text/plain"
	}
	body := expand(rule.Body, p, seed, token)
	signal := rule.Signal
	switch strings.ToLower(strings.TrimSpace(rule.Generator)) {
	case generatorIMDSCredentials:
		body = renderIMDSCredentials(p, seed)
	case generatorSSRFFetch:
		var strong bool
		body, strong = renderSSRFFetch(p, seed, req)
		if strong && !strongSignal(signal) {
			signal = "strong"
		}
	}
	return Rendered{
		Status: status,
		MIME:   mime,
		Body:   []byte(body),
		Type:   p.Type,
		PackID: p.ID,
		Signal: signal,
	}
}

func (p *Pack) PrimaryPath() string {
	if p == nil {
		return ""
	}
	for _, r := range p.Paths {
		if r.Path != "" {
			return normalizePath(r.Path)
		}
	}
	return ""
}

func (p *Pack) InGroup(groups []string) bool {
	if len(groups) == 0 || len(p.Groups) == 0 {
		return true
	}
	want := map[string]struct{}{}
	for _, g := range groups {
		want[g] = struct{}{}
	}
	for _, g := range p.Groups {
		if _, ok := want[g]; ok {
			return true
		}
	}
	return false
}

func (p *Pack) prepare() error {
	if p.ID == "" {
		return fmt.Errorf("pack id is required")
	}
	if p.Type == "" {
		p.Type = p.ID
	}
	p.Stage = NormalizeStage(p.Stage)
	p.Paths = append(p.Paths, p.FollowThrough...)
	p.exact = make(map[string]PathRule)
	p.templates = nil
	var prefixes []PathRule
	for _, r := range p.Paths {
		if r.Status == 0 {
			r.Status = http.StatusOK
		}
		if r.MIME == "" {
			r.MIME = "text/plain"
		}
		if r.Path != "" {
			if pathHasCanary(r.Path) {
				p.templates = append(p.templates, r)
				continue
			}
			p.exact[normalizePath(r.Path)] = r
			continue
		}
		if r.Prefix != "" {
			r.Prefix = normalizePath(r.Prefix)
			prefixes = append(prefixes, r)
		}
	}
	sort.Slice(prefixes, func(i, j int) bool {
		return len(prefixes[i].Prefix) > len(prefixes[j].Prefix)
	})
	p.prefix = prefixes
	if len(p.exact) == 0 && len(p.prefix) == 0 && len(p.templates) == 0 {
		return fmt.Errorf("pack %s has no paths", p.ID)
	}
	for _, inj := range p.Inject {
		switch strings.ToLower(inj.Kind) {
		case "comment", "meta", "attr", "":
		default:
			return fmt.Errorf("pack %s: unknown inject kind %q", p.ID, inj.Kind)
		}
	}
	return nil
}

func pathHasCanary(s string) bool {
	return strings.Contains(s, "{{canary:") || strings.Contains(s, "{{hmac:")
}

func NormalizeStage(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case StageDump, "enumeration", "enum":
		return StageDump
	case StageCreds, "cred-discovery", "credentials", "auth":
		return StageCreds
	default:
		return StageRecon
	}
}

func loadPackFile(path string) (*Pack, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	p := &Pack{}
	if err := yaml.Unmarshal(b, p); err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	if err := p.prepare(); err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	return p, nil
}

func normalizePath(p string) string {
	if p == "" {
		return "/"
	}
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return p
}

func renderHTTP(req *http.Request, r Rendered) *http.Response {
	status := r.Status
	if status == 0 {
		status = http.StatusOK
	}
	mime := r.MIME
	if mime == "" {
		mime = "text/plain"
	}
	resp := &http.Response{
		StatusCode:    status,
		Status:        http.StatusText(status),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        make(http.Header),
		Body:          io.NopCloser(bytes.NewReader(r.Body)),
		ContentLength: int64(len(r.Body)),
		Request:       req,
		Close:         true,
	}
	resp.Header.Set("Content-Type", mime)
	resp.Header.Set("Content-Length", fmt.Sprintf("%d", len(r.Body)))
	return resp
}
