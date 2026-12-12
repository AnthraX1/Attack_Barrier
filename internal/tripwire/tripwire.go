package tripwire

import (
	"net/http"

	"github.com/AnthraX1/Attack_Barrier/internal/sinklet"
)

const (
	StageObserve = "observe"
	StageRecon   = sinklet.StageRecon
	StageDump    = sinklet.StageDump
	StageCreds   = sinklet.StageCreds
)

// Detector counts distinct decoy types. ShouldFlip is the trip signal only;
// Observe vs Enforce and per-group modes live in the proxy.
type Detector struct {
	Threshold int
}

func New(threshold int) *Detector {
	if threshold <= 0 {
		threshold = 2
	}
	return &Detector{Threshold: threshold}
}

func (d *Detector) ShouldFlip(distinctTypes int) bool {
	if d == nil {
		return distinctTypes >= 2
	}
	return distinctTypes >= d.Threshold
}

func (d *Detector) Immediate(canary bool) bool {
	return canary
}

func (d *Detector) Tripped(distinctTypes int, canary bool) bool {
	return d.Immediate(canary) || d.ShouldFlip(distinctTypes)
}

func (d *Detector) Observe(_ *http.Request) {}

func stageRank(s string) int {
	switch s {
	case StageCreds:
		return 3
	case StageDump:
		return 2
	case StageRecon:
		return 1
	default:
		return 0
	}
}

// InferStage maps a sequence of decoy types onto recon → dump → creds.
func InferStage(types []string, stageOf func(string) string) string {
	best := StageObserve
	bestRank := 0
	for _, t := range types {
		s := sinklet.DefaultStage(t)
		if stageOf != nil {
			if v := stageOf(t); v != "" {
				s = v
			}
		}
		if r := stageRank(s); r > bestRank {
			bestRank = r
			best = s
		}
	}
	return best
}
