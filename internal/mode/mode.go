package mode

import (
	"net/url"
	"strings"
)

// Operator response modes. honeypot is the decoy-origin key; attack is isolate.
const (
	PassThrough = "pass-through"
	Labyrinth   = "labyrinth"
	Block       = "block"
	Honeypot    = "honeypot" // decoy-origin: pack follow-through only, never origin
	Attack      = "attack"   // isolate: opt-in alternate origin
)

const (
	PolicyObserve = "observe"
	PolicyEnforce = "enforce"
)

type Controller struct {
	Policy        string
	Default       string
	AfterTrip     string
	AttackAck     bool
	IsolateOrigin *url.URL
}

func New(current string) *Controller {
	return NewController(Parse(current), PolicyObserve, PassThrough, false, nil)
}

func NewController(defaultMode, policy, afterTrip string, attackAck bool, isolate *url.URL) *Controller {
	c := &Controller{
		Policy:        ParsePolicy(policy),
		Default:       Parse(defaultMode),
		AfterTrip:     Parse(afterTrip),
		AttackAck:     attackAck,
		IsolateOrigin: isolate,
	}
	if c.Default == "" {
		c.Default = PassThrough
	}
	return c
}

func Parse(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case PassThrough, "passthrough", "pass_through":
		return PassThrough
	case Labyrinth:
		return Labyrinth
	case Block:
		return Block
	case Honeypot, "decoy-origin", "decoy_origin":
		return Honeypot
	case Attack, "isolate":
		return Attack
	default:
		return PassThrough
	}
}

func ParsePolicy(s string) string {
	if strings.EqualFold(strings.TrimSpace(s), PolicyEnforce) {
		return PolicyEnforce
	}
	return PolicyObserve
}

func (c *Controller) Observing() bool {
	return c == nil || c.Policy != PolicyEnforce
}

func (c *Controller) AfterTripMode() string {
	if c == nil {
		return PassThrough
	}
	m := Parse(c.AfterTrip)
	if m == Attack && !c.canIsolate() {
		return PassThrough
	}
	return m
}

func (c *Controller) canIsolate() bool {
	return c != nil && c.AttackAck && c.IsolateOrigin != nil && c.IsolateOrigin.Host != ""
}

func (c *Controller) Effective(groupMode string) string {
	if c.Observing() {
		return PassThrough
	}
	m := Parse(groupMode)
	if m == "" {
		m = c.Default
	}
	if m == Attack && !c.canIsolate() {
		return PassThrough
	}
	return m
}

func (c *Controller) AllowAttack(effective string) bool {
	return effective == Attack && c != nil && c.canIsolate()
}

func (c *Controller) IsolateURL() *url.URL {
	if c == nil || !c.canIsolate() {
		return nil
	}
	u := *c.IsolateOrigin
	return &u
}
