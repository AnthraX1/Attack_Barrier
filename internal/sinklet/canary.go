package sinklet

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// MaterializedCanary is a per-client secret derived from the client seed.
type MaterializedCanary struct {
	PackID string
	Type   string
	Name   string
	Value  string
}

func CanaryHex(seed []byte, packID, name string, n int) string {
	if n <= 0 {
		n = 32
	}
	if seed == nil {
		seed = make([]byte, 32)
	}
	mac := hmac.New(sha256.New, seed)
	_, _ = mac.Write([]byte("canary"))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(packID))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(name))
	sum := hex.EncodeToString(mac.Sum(nil))
	if n > len(sum) {
		n = len(sum)
	}
	return sum[:n]
}

func (p *Pack) MaterializeCanaries(seed []byte) []MaterializedCanary {
	if p == nil {
		return nil
	}
	out := make([]MaterializedCanary, 0, len(p.Canaries))
	for _, spec := range p.Canaries {
		if spec.Name == "" {
			continue
		}
		out = append(out, MaterializedCanary{
			PackID: p.ID,
			Type:   p.Type,
			Name:   spec.Name,
			Value:  CanaryHex(seed, p.ID, spec.Name, spec.Length),
		})
	}
	return out
}

func expand(s string, p *Pack, seed []byte, token string) string {
	if s == "" {
		return s
	}
	s = strings.ReplaceAll(s, "{{token}}", token)
	if p == nil {
		return s
	}
	for _, spec := range p.Canaries {
		val := CanaryHex(seed, p.ID, spec.Name, spec.Length)
		s = strings.ReplaceAll(s, "{{canary:"+spec.Name+"}}", val)
		s = strings.ReplaceAll(s, "{{hmac:"+spec.Name+"}}", val)
	}
	return s
}
