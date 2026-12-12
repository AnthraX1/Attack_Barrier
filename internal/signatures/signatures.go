package signatures

import (
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

type List struct {
	Deny        []string `yaml:"deny"`
	Attestation []string `yaml:"attestation"`
}

func Builtin() *List {
	return &List{
		Deny: []string{
			"SSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u2",
			"SSH-2.0-OpenSSH_5.1p1 Debian-4",
			"SSH-2.0-OpenSSH_5.1p1 Debian-5",
			"bad packet length",
			"FTP server ready",
			"Apache/2.2.22 (Ubuntu)",
			"5.5.43-0ubuntu0.14.04.1",
			"My Resource/",
			"Nepenthes Development Team",
			"dionaea.carnivore.it",
		},
		Attestation: []string{
			"honeypot",
			"tarpit",
			"defense proxy",
			"this is a trap",
		},
	}
}

func Load(path string) (*List, error) {
	if path == "" {
		return Builtin(), nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := Builtin()
	file := &List{}
	if err := yaml.Unmarshal(b, file); err != nil {
		return nil, err
	}
	if len(file.Deny) > 0 {
		out.Deny = mergeUniq(out.Deny, file.Deny)
	}
	if len(file.Attestation) > 0 {
		out.Attestation = mergeUniq(out.Attestation, file.Attestation)
	}
	return out, nil
}

func (l *List) Contains(s string) bool {
	if l == nil || s == "" {
		return false
	}
	for _, n := range l.Deny {
		if n != "" && strings.Contains(s, n) {
			return true
		}
	}
	return false
}

func (l *List) Attests(s string) bool {
	if l == nil || s == "" {
		return false
	}
	lower := strings.ToLower(s)
	for _, n := range l.Attestation {
		if n != "" && strings.Contains(lower, strings.ToLower(n)) {
			return true
		}
	}
	return false
}

func (l *List) Blocked(s string) bool {
	return l.Contains(s) || l.Attests(s)
}

func mergeUniq(a, b []string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, xs := range [][]string{a, b} {
		for _, s := range xs {
			if s == "" {
				continue
			}
			if _, ok := seen[s]; ok {
				continue
			}
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}
