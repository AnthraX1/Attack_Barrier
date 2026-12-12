package sinklet

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"net/http"
	"sort"
	"strings"
)

const (
	labyrinthMinLinks = 2
	labyrinthMaxLinks = 4
)

// FollowThroughPaths returns exact follow-through URLs from loaded packs.
func (e *Engine) FollowThroughPaths(groups []string, allowAttack bool) []string {
	return e.FollowThroughSelected(groups, nil, allowAttack)
}

func (e *Engine) FollowThroughSelected(groups, ids []string, allowAttack bool) []string {
	return e.FollowThroughRewritten(groups, ids, allowAttack, nil)
}

func (e *Engine) FollowThroughRewritten(groups, ids []string, allowAttack bool, rw RewriteSet) []string {
	if e == nil {
		return nil
	}
	seen := map[string]struct{}{}
	var out []string
	for _, p := range e.packs {
		if !packAllowed(p, groups, ids, allowAttack) {
			continue
		}
		for _, r := range p.FollowThrough {
			if r.Path == "" || pathHasCanary(r.Path) {
				continue
			}
			live := rw.ToLive(p.ID, normalizePath(r.Path))
			if _, ok := seen[live]; ok {
				continue
			}
			seen[live] = struct{}{}
			out = append(out, live)
		}
	}
	sort.Strings(out)
	return out
}

// LabyrinthPage is a small, HMAC-stable landing with 2–4 follow-through links.
// No sleeps. Same client + path => identical bytes.
func (e *Engine) LabyrinthPage(reqPath string, groups []string, seed []byte, token string, allowAttack bool) Rendered {
	return e.LabyrinthSelected(reqPath, groups, nil, seed, token, allowAttack)
}

func (e *Engine) LabyrinthSelected(reqPath string, groups, ids []string, seed []byte, token string, allowAttack bool) Rendered {
	return e.LabyrinthRewritten(reqPath, groups, ids, seed, token, allowAttack, nil)
}

func (e *Engine) LabyrinthRewritten(reqPath string, groups, ids []string, seed []byte, token string, allowAttack bool, rw RewriteSet) Rendered {
	links := pickLinks(e.FollowThroughRewritten(groups, ids, allowAttack, rw), seed, reqPath)
	var b strings.Builder
	b.WriteString("<!DOCTYPE html>\n<html><head><title>Index</title></head>\n<body>\n<ul>\n")
	for _, href := range links {
		if token != "" && !strings.Contains(href, "?") {
			href = href + "?k=" + token
		}
		label := strings.TrimPrefix(strings.Split(href, "?")[0], "/")
		if label == "" {
			label = "index"
		}
		b.WriteString(`<li><a href="` + href + `">` + label + `</a></li>` + "\n")
	}
	b.WriteString("</ul>\n</body></html>\n")
	return Rendered{
		Status: http.StatusOK,
		MIME:   "text/html; charset=utf-8",
		Body:   []byte(b.String()),
		Type:   "labyrinth",
		PackID: "labyrinth",
	}
}

func pickLinks(paths []string, seed []byte, key string) []string {
	if len(paths) == 0 {
		return nil
	}
	type item struct {
		path string
		rank uint64
	}
	items := make([]item, len(paths))
	for i, p := range paths {
		items[i] = item{path: p, rank: hmacRank(seed, key+"\x00"+p)}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].rank == items[j].rank {
			return items[i].path < items[j].path
		}
		return items[i].rank < items[j].rank
	})
	n := labyrinthMinLinks + int(hmacRank(seed, key+"\x00n")%uint64(labyrinthMaxLinks-labyrinthMinLinks+1))
	if n > len(items) {
		n = len(items)
	}
	if n < 1 {
		n = 1
	}
	out := make([]string, n)
	for i := 0; i < n; i++ {
		out[i] = items[i].path
	}
	return out
}

func hmacRank(seed []byte, key string) uint64 {
	if seed == nil {
		seed = make([]byte, 32)
	}
	mac := hmac.New(sha256.New, seed)
	_, _ = mac.Write([]byte(key))
	sum := mac.Sum(nil)
	return binary.BigEndian.Uint64(sum[:8])
}
