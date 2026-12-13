package sinklet

import (
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Sinklet is implemented by YAML packs.
type Sinklet interface {
	Name() string
	Match(*http.Request) bool
	MutateRequest(*http.Request) (*http.Request, *http.Response, error)
	MutateResponse(*http.Response) (*http.Response, error)
}

// Engine is a registry of YAML decoy packs loaded at startup.
type Engine struct {
	packs []*Pack
	byID  map[string]*Pack
}

func NewEngine() *Engine {
	return &Engine{byID: map[string]*Pack{}}
}

func NewWithPacks(packs []*Pack) *Engine {
	e := NewEngine()
	for _, p := range packs {
		if p == nil {
			continue
		}
		e.packs = append(e.packs, p)
		e.byID[p.ID] = p
	}
	return e
}

// Load reads *.yaml packs from dir. Attack-mode packs are skipped.
func Load(dir string) (*Engine, error) {
	e := NewEngine()
	if dir == "" {
		return e, nil
	}
	st, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("sinklets dir: %w", err)
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("sinklets dir %q is not a directory", dir)
	}
	var files []string
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if ext != ".yaml" && ext != ".yml" {
			return nil
		}
		files = append(files, path)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	for _, path := range files {
		p, err := loadPackFile(path)
		if err != nil {
			return nil, err
		}
		if p == nil {
			continue
		}
		if _, exists := e.byID[p.ID]; exists {
			return nil, fmt.Errorf("duplicate pack id %q", p.ID)
		}
		e.packs = append(e.packs, p)
		e.byID[p.ID] = p
	}
	return e, nil
}

func (e *Engine) Packs() []*Pack {
	if e == nil {
		return nil
	}
	return e.packs
}

func (e *Engine) Match(req *http.Request) []Sinklet {
	if e == nil || req == nil {
		return nil
	}
	var out []Sinklet
	for _, p := range e.packs {
		if p.Match(req) {
			out = append(out, p)
		}
	}
	return out
}

// ShortCircuit is unused for HMAC packs; the proxy renders with the client seed.
func (e *Engine) ShortCircuit(_ *http.Request) *http.Response {
	return nil
}

func (e *Engine) Lookup(path string, groups []string) (*Pack, PathRule, bool) {
	return e.LookupMode(path, groups, false)
}

func (e *Engine) LookupMode(path string, groups []string, allowAttack bool) (*Pack, PathRule, bool) {
	return e.LookupSelected(path, groups, nil, allowAttack)
}

func (e *Engine) LookupSelected(path string, groups, ids []string, allowAttack bool) (*Pack, PathRule, bool) {
	return e.LookupRewritten(path, groups, ids, allowAttack, nil)
}

func (e *Engine) LookupRewritten(path string, groups, ids []string, allowAttack bool, rw RewriteSet) (*Pack, PathRule, bool) {
	return e.LookupRewrittenSeed(path, groups, ids, allowAttack, rw, nil)
}

func (e *Engine) LookupRewrittenSeed(path string, groups, ids []string, allowAttack bool, rw RewriteSet, seed []byte) (*Pack, PathRule, bool) {
	return e.LookupRewrittenMethod(path, http.MethodGet, groups, ids, allowAttack, rw, seed)
}

func (e *Engine) LookupRewrittenMethod(path, method string, groups, ids []string, allowAttack bool, rw RewriteSet, seed []byte) (*Pack, PathRule, bool) {
	if e == nil {
		return nil, PathRule{}, false
	}
	for _, p := range e.packs {
		if !packAllowed(p, groups, ids, allowAttack) {
			continue
		}
		yamlPath := rw.ToYAML(p.ID, path)
		if yamlPath == "" {
			continue
		}
		if rule, ok := p.LookupSeedMethod(yamlPath, method, seed); ok {
			return p, rule, true
		}
	}
	return nil, PathRule{}, false
}

func packAllowed(p *Pack, groups, ids []string, allowAttack bool) bool {
	if p == nil {
		return false
	}
	if p.IsAttack() && !allowAttack {
		return false
	}
	if len(ids) > 0 {
		for _, id := range ids {
			if id == p.ID || id == p.Type {
				return true
			}
		}
		return false
	}
	return p.InGroup(groups)
}

func (e *Engine) Render(path string, groups []string, seed []byte, token string) (Rendered, bool) {
	return e.RenderMode(path, groups, seed, token, false)
}

func (e *Engine) RenderMode(path string, groups []string, seed []byte, token string, allowAttack bool) (Rendered, bool) {
	return e.RenderSelected(path, groups, nil, seed, token, allowAttack)
}

func (e *Engine) RenderSelected(path string, groups, ids []string, seed []byte, token string, allowAttack bool) (Rendered, bool) {
	return e.RenderRewritten(path, groups, ids, seed, token, allowAttack, nil)
}

func (e *Engine) RenderRewritten(path string, groups, ids []string, seed []byte, token string, allowAttack bool, rw RewriteSet) (Rendered, bool) {
	return e.RenderRewrittenReq(path, http.MethodGet, groups, ids, seed, token, allowAttack, rw, nil)
}

func (e *Engine) RenderRequest(req *http.Request, groups []string, seed []byte, token string) (Rendered, bool) {
	return e.RenderRequestSelected(req, groups, nil, seed, token, false, nil)
}

func (e *Engine) RenderRequestSelected(req *http.Request, groups, ids []string, seed []byte, token string, allowAttack bool, rw RewriteSet) (Rendered, bool) {
	if req == nil || req.URL == nil {
		return Rendered{}, false
	}
	return e.RenderRewrittenReq(req.URL.Path, req.Method, groups, ids, seed, token, allowAttack, rw, req)
}

func (e *Engine) RenderRewrittenReq(path, method string, groups, ids []string, seed []byte, token string, allowAttack bool, rw RewriteSet, req *http.Request) (Rendered, bool) {
	if req != nil && req.Method != "" {
		method = req.Method
	}
	p, rule, ok := e.LookupRewrittenMethod(path, method, groups, ids, allowAttack, rw, seed)
	if !ok {
		return Rendered{}, false
	}
	out := p.RenderReq(rule, seed, token, req)
	if len(rw) > 0 {
		out.Body = []byte(rw.ApplyBody(p.ID, string(out.Body)))
	}
	return out, true
}

func (e *Engine) IsPackPath(path string, groups []string) bool {
	return e.IsPackPathMode(path, groups, false)
}

func (e *Engine) IsPackPathMode(path string, groups []string, allowAttack bool) bool {
	_, _, ok := e.LookupMode(path, groups, allowAttack)
	return ok
}

func (e *Engine) DecoyDefs(groups []string) []DecoyDef {
	return e.DecoyDefsMode(groups, false)
}

func (e *Engine) DecoyDefsMode(groups []string, allowAttack bool) []DecoyDef {
	return e.DecoyDefsSelected(groups, nil, allowAttack)
}

func (e *Engine) DecoyDefsSelected(groups, ids []string, allowAttack bool) []DecoyDef {
	return e.DecoyDefsRewritten(groups, ids, allowAttack, nil)
}

func (e *Engine) DecoyDefsRewritten(groups, ids []string, allowAttack bool, rw RewriteSet) []DecoyDef {
	if e == nil {
		return nil
	}
	var out []DecoyDef
	seen := map[string]struct{}{}
	for _, p := range e.packs {
		if !packAllowed(p, groups, ids, allowAttack) {
			continue
		}
		if _, ok := seen[p.Type]; ok {
			continue
		}
		seen[p.Type] = struct{}{}
		out = append(out, DecoyDef{Type: p.Type, Path: rw.ToLive(p.ID, p.PrimaryPath())})
	}
	return out
}

type DecoyDef struct {
	Type string
	Path string
}

func (e *Engine) MaterializeCanaries(seed []byte, groups []string) []MaterializedCanary {
	return e.MaterializeCanariesMode(seed, groups, false)
}

func (e *Engine) MaterializeCanariesMode(seed []byte, groups []string, allowAttack bool) []MaterializedCanary {
	return e.MaterializeCanariesSelected(seed, groups, nil, allowAttack)
}

func (e *Engine) MaterializeCanariesSelected(seed []byte, groups, ids []string, allowAttack bool) []MaterializedCanary {
	if e == nil {
		return nil
	}
	var out []MaterializedCanary
	for _, p := range e.packs {
		if !packAllowed(p, groups, ids, allowAttack) {
			continue
		}
		out = append(out, p.MaterializeCanaries(seed)...)
	}
	return out
}

func (e *Engine) StageOf(decoyType string) string {
	if decoyType == "canary" {
		return StageCreds
	}
	if e != nil {
		for _, p := range e.packs {
			if p.Type == decoyType || p.ID == decoyType {
				return p.Stage
			}
		}
	}
	return DefaultStage(decoyType)
}

func DefaultStage(decoyType string) string {
	switch decoyType {
	case "env", "canary", "stateful-form", "keyless-ops", "billing-sdk", "ssrf":
		return StageCreds
	case "backup", "debug", "pickled-backups", "shadowed-bytecode", "unpatched-advisory", "packed-js", "source-map":
		return StageDump
	default:
		return StageRecon
	}
}

func DiscoverDir() string {
	wd, err := os.Getwd()
	if err != nil {
		return "sinklets"
	}
	for d := wd; ; d = filepath.Dir(d) {
		p := filepath.Join(d, "sinklets")
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			return p
		}
		if d == filepath.Dir(d) {
			break
		}
	}
	return "sinklets"
}
