package config

import (
	"sync"

	"github.com/AnthraX1/Attack_Barrier/internal/mode"
)

// Catalog is the live hostname → site map used by the proxy and admin console.
type Catalog struct {
	mu     sync.RWMutex
	byHost map[string]*Site
}

func NewCatalog(sites []*Site) *Catalog {
	c := &Catalog{byHost: map[string]*Site{}}
	c.Replace(sites)
	return c
}

func (c *Catalog) Replace(sites []*Site) {
	if c == nil {
		return
	}
	next := make(map[string]*Site, len(sites))
	for _, s := range sites {
		if s == nil || s.Hostname == "" {
			continue
		}
		next[s.Hostname] = s
	}
	c.mu.Lock()
	c.byHost = next
	c.mu.Unlock()
}

func (c *Catalog) Lookup(host string) *Site {
	if c == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.byHost[CanonicalHost(host)]
}

func (c *Catalog) List() []*Site {
	if c == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]*Site, 0, len(c.byHost))
	for _, s := range c.byHost {
		out = append(out, s)
	}
	return out
}

func (c *Catalog) Upsert(s *Site) {
	if c == nil || s == nil || s.Hostname == "" {
		return
	}
	c.mu.Lock()
	if c.byHost == nil {
		c.byHost = map[string]*Site{}
	}
	c.byHost[s.Hostname] = s
	c.mu.Unlock()
}

func (c *Catalog) Delete(host string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	delete(c.byHost, CanonicalHost(host))
	c.mu.Unlock()
}

func (c *Catalog) Len() int {
	if c == nil {
		return 0
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.byHost)
}

func (s *Site) Controller() *mode.Controller {
	if s == nil {
		return nil
	}
	if s.modeCtrl != nil {
		return s.modeCtrl
	}
	return nil
}
