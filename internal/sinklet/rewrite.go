package sinklet

import (
	"path"
	"sort"
	"strings"
)

// PrefixMap remaps one pack prefix for a site after origin traffic showed a conflict.
type PrefixMap struct {
	PackID string
	From   string
	To     string
}

// RewriteSet is the live prefix map for one hostname.
type RewriteSet []PrefixMap

func (rw RewriteSet) mapsFor(packID string) []PrefixMap {
	var out []PrefixMap
	for _, m := range rw {
		if m.PackID == packID && m.From != "" && m.To != "" {
			out = append(out, m)
		}
	}
	return out
}

// ToYAML maps a live request path onto YAML pack paths. Empty means the
// original prefix was abandoned after a rename (origin owns it).
func (rw RewriteSet) ToYAML(packID, livePath string) string {
	livePath = normalizePath(livePath)
	maps := rw.mapsFor(packID)
	sort.Slice(maps, func(i, j int) bool { return len(maps[i].To) > len(maps[j].To) })
	for _, m := range maps {
		from := strings.TrimSuffix(normalizePath(m.From), "/")
		to := strings.TrimSuffix(normalizePath(m.To), "/")
		if pathUnder(to, livePath) {
			return splicePrefix(livePath, to, from)
		}
		if from != to && pathUnder(from, livePath) {
			return ""
		}
	}
	return livePath
}

// ToLive maps a YAML path onto the current advertised path.
func (rw RewriteSet) ToLive(packID, yamlPath string) string {
	yamlPath = normalizePath(yamlPath)
	maps := rw.mapsFor(packID)
	sort.Slice(maps, func(i, j int) bool { return len(maps[i].From) > len(maps[j].From) })
	for _, m := range maps {
		from := strings.TrimSuffix(normalizePath(m.From), "/")
		to := strings.TrimSuffix(normalizePath(m.To), "/")
		if pathUnder(from, yamlPath) {
			return splicePrefix(yamlPath, from, to)
		}
	}
	return yamlPath
}

// ApplyBody rewrites advertised prefixes inside a rendered pack body.
func (rw RewriteSet) ApplyBody(packID, body string) string {
	maps := rw.mapsFor(packID)
	sort.Slice(maps, func(i, j int) bool { return len(maps[i].From) > len(maps[j].From) })
	for _, m := range maps {
		from := strings.TrimSuffix(normalizePath(m.From), "/")
		to := strings.TrimSuffix(normalizePath(m.To), "/")
		if from == to {
			continue
		}
		body = strings.ReplaceAll(body, from+"/", to+"/")
		body = strings.ReplaceAll(body, from+"?", to+"?")
		body = strings.ReplaceAll(body, from+`"`, to+`"`)
		body = strings.ReplaceAll(body, from+"'", to+"'")
		body = strings.ReplaceAll(body, from+"<", to+"<")
		if strings.HasSuffix(body, from) {
			body = body[:len(body)-len(from)] + to
		}
	}
	return body
}

func splicePrefix(p, from, to string) string {
	from = strings.TrimSuffix(normalizePath(from), "/")
	to = strings.TrimSuffix(normalizePath(to), "/")
	p = normalizePath(p)
	rest := strings.TrimPrefix(p, from)
	if rest == p {
		return p
	}
	if rest == "" {
		return to
	}
	if !strings.HasPrefix(rest, "/") {
		rest = "/" + rest
	}
	return to + rest
}

func pathUnder(prefix, p string) bool {
	prefix = strings.TrimSuffix(normalizePath(prefix), "/")
	p = normalizePath(p)
	if prefix == "" || prefix == "/" {
		return false
	}
	return p == prefix || strings.HasPrefix(p, prefix+"/")
}

// PrimaryRewrite maps an operator-chosen live primary path onto a prefix rewrite.
// drop means the pack should use YAML paths on this site.
func PrimaryRewrite(pack *Pack, live string) (from, to string, drop bool) {
	if pack == nil {
		return "", "", true
	}
	yamlP := normalizePath(pack.PrimaryPath())
	live = normalizePath(live)
	if yamlP == "" || yamlP == "/" {
		return "", "", true
	}
	if live == "" || live == "/" || live == yamlP {
		return yamlP, yamlP, true
	}
	owned := strings.TrimSuffix(normalizePath(pack.OwnedPrefix(yamlP)), "/")
	rest := strings.TrimPrefix(yamlP, owned)
	if owned != "" && owned != yamlP && strings.HasPrefix(rest, "/") && strings.HasSuffix(live, rest) {
		to = strings.TrimSuffix(live[:len(live)-len(rest)], "/")
		if to == "" {
			to = live
		}
		return owned, to, to == owned
	}
	return yamlP, live, false
}

// OwnedPrefix is the pack tree that should move together when origin owns yamlPath.
func (p *Pack) OwnedPrefix(yamlPath string) string {
	if p == nil {
		return normalizePath(yamlPath)
	}
	yamlPath = normalizePath(yamlPath)
	best := ""
	for _, pr := range p.prefix {
		pref := strings.TrimSuffix(normalizePath(pr.Prefix), "/")
		if pathUnder(pref, yamlPath) && len(pref) >= len(best) {
			best = pref
		}
	}
	if best != "" {
		return best
	}
	dir := path.Dir(yamlPath)
	if dir == "." || dir == "/" {
		return yamlPath
	}
	share := 0
	for ep := range p.exact {
		if ep == dir || pathUnder(dir, ep) {
			share++
		}
	}
	if share > 1 {
		return dir
	}
	return yamlPath
}
