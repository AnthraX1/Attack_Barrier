package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"

	"github.com/AnthraX1/Attack_Barrier/internal/mode"
	"gopkg.in/yaml.v3"
)

type SitesFile struct {
	Sites []Site `yaml:"sites"`
}

type Decoy struct {
	Type string `yaml:"type"`
	Path string `yaml:"path"`
}

type Site struct {
	Hostname            string              `yaml:"hostname"`
	Origin              string              `yaml:"origin"`
	PreserveHost        *bool               `yaml:"preserve_host"`
	SinkletGroups       []string            `yaml:"sinklet_groups"`
	SinkletIDs          []string            `yaml:"sinklet_ids"`
	OriginRouteDenylist []string            `yaml:"origin_route_denylist"`
	Decoys              []Decoy             `yaml:"decoys"`
	DecoyPaths          []string            `yaml:"decoy_paths"`
	InjectComments      *bool               `yaml:"inject_comments"`
	Policy              string              `yaml:"policy"`
	DefaultMode         string              `yaml:"default"`
	AfterTrip           string              `yaml:"after_trip"`
	TripThreshold       int                 `yaml:"trip_threshold"`
	IsolateOrigin       string              `yaml:"isolate_origin"`
	AttackAck           bool                `yaml:"attack_mode_acknowledged"`
	OriginURL           *url.URL            `yaml:"-"`
	Deny                map[string]struct{} `yaml:"-"`
	modeCtrl            *mode.Controller
	decoyExact          map[string]string
	decoyPrefix         []string
}

func LoadSites(path string) ([]*Site, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f SitesFile
	if err := yaml.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	out := make([]*Site, 0, len(f.Sites))
	seen := map[string]struct{}{}
	for i := range f.Sites {
		s := f.Sites[i]
		if err := s.Prepare(); err != nil {
			return nil, fmt.Errorf("site %q: %w", s.Hostname, err)
		}
		key := CanonicalHost(s.Hostname)
		if _, ok := seen[key]; ok {
			return nil, fmt.Errorf("duplicate site hostname %q", s.Hostname)
		}
		seen[key] = struct{}{}
		cp := s
		out = append(out, &cp)
	}
	return out, nil
}

func (s *Site) Prepare() error {
	if s.Hostname == "" {
		return fmt.Errorf("hostname is required")
	}
	if s.Origin == "" {
		return fmt.Errorf("origin is required")
	}
	u, err := url.Parse(s.Origin)
	if err != nil {
		return fmt.Errorf("origin: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("origin scheme must be http or https")
	}
	if u.Host == "" {
		return fmt.Errorf("origin host is required")
	}
	s.OriginURL = u
	s.Hostname = CanonicalHost(s.Hostname)
	s.Deny = make(map[string]struct{}, len(s.OriginRouteDenylist))
	for _, p := range s.OriginRouteDenylist {
		s.Deny[normalizePath(p)] = struct{}{}
	}
	for _, p := range s.DecoyPaths {
		t := strings.Trim(strings.ReplaceAll(p, "/", "."), ".")
		if t == "" {
			t = "path"
		}
		s.Decoys = append(s.Decoys, Decoy{Type: t, Path: p})
	}
	s.decoyExact = make(map[string]string)
	for _, d := range s.Decoys {
		p := normalizePath(d.Path)
		if strings.HasSuffix(d.Path, "/") && d.Path != "/" {
			s.decoyPrefix = append(s.decoyPrefix, p)
			continue
		}
		s.decoyExact[p] = d.Type
	}
	s.bindMode()
	return nil
}

func (s *Site) bindMode() {
	if s == nil {
		return
	}
	has := s.Policy != "" || s.DefaultMode != "" || s.AfterTrip != "" || s.AttackAck || s.IsolateOrigin != ""
	if s.TripThreshold <= 0 {
		s.TripThreshold = 2
	}
	if !has {
		s.modeCtrl = nil
		return
	}
	s.Policy = mode.ParsePolicy(s.Policy)
	s.DefaultMode = mode.Parse(s.DefaultMode)
	s.AfterTrip = mode.Parse(s.AfterTrip)
	if s.DefaultMode == "" {
		s.DefaultMode = mode.PassThrough
	}
	if s.AfterTrip == "" {
		s.AfterTrip = mode.PassThrough
	}
	var isolate *url.URL
	if s.IsolateOrigin != "" {
		if u, err := url.Parse(s.IsolateOrigin); err == nil && u.Host != "" {
			isolate = u
		}
	}
	s.modeCtrl = mode.NewController(s.DefaultMode, s.Policy, s.AfterTrip, s.AttackAck, isolate)
}

func (s *Site) ShouldPreserveHost() bool {
	if s.PreserveHost == nil {
		return true
	}
	return *s.PreserveHost
}

func (s *Site) ShouldInjectComments() bool {
	if s.InjectComments == nil {
		return true
	}
	return *s.InjectComments
}

func (s *Site) IsDecoyPath(path string) bool {
	p := normalizePath(path)
	if s.IsDeniedOriginRoute(p) {
		return false
	}
	if _, ok := s.decoyExact[p]; ok {
		return true
	}
	for _, prefix := range s.decoyPrefix {
		if p == prefix || strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

func (s *Site) DecoyType(path string) string {
	p := normalizePath(path)
	if t, ok := s.decoyExact[p]; ok && t != "" {
		return t
	}
	for _, d := range s.Decoys {
		np := normalizePath(d.Path)
		if np == p || (strings.HasSuffix(d.Path, "/") && strings.HasPrefix(p, np)) {
			if d.Type != "" {
				return d.Type
			}
		}
	}
	return "decoy"
}

func (s *Site) DecoyList() []Decoy {
	return s.Decoys
}

func LookupSite(sites []*Site, host string) *Site {
	want := CanonicalHost(host)
	for _, s := range sites {
		if s.Hostname == want {
			return s
		}
	}
	return nil
}

func CanonicalHost(host string) string {
	host = strings.TrimSpace(strings.ToLower(host))
	h, _, err := net.SplitHostPort(host)
	if err == nil {
		return h
	}
	return host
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
