package mode

import (
	"net/url"
	"testing"
)

func TestParseDefault(t *testing.T) {
	if Parse("") != PassThrough {
		t.Fatal("default")
	}
	if Parse("labyrinth") != Labyrinth {
		t.Fatal("labyrinth")
	}
	if Parse("decoy-origin") != Honeypot {
		t.Fatal("decoy-origin alias")
	}
	if Parse("isolate") != Attack {
		t.Fatal("isolate alias")
	}
	m := New("")
	if m.Default != PassThrough || !m.Observing() {
		t.Fatal("new observe pass-through")
	}
}

func TestObserveIgnoresGroupMode(t *testing.T) {
	c := NewController(PassThrough, PolicyObserve, Labyrinth, false, nil)
	if c.Effective(Labyrinth) != PassThrough {
		t.Fatal("observe must stay pass-through")
	}
	if c.AfterTripMode() != Labyrinth {
		t.Fatal("after_trip is still recorded")
	}
}

func TestEnforceUsesGroupMode(t *testing.T) {
	c := NewController(PassThrough, PolicyEnforce, Block, false, nil)
	if c.Effective(PassThrough) != PassThrough {
		t.Fatal("pre-trip")
	}
	if c.Effective(Block) != Block {
		t.Fatal("enforced block")
	}
	if c.AfterTripMode() != Block {
		t.Fatal("after trip")
	}
}

func TestAttackGatedUntilAckAndOrigin(t *testing.T) {
	c := NewController(PassThrough, PolicyEnforce, Attack, false, nil)
	if c.AfterTripMode() != PassThrough {
		t.Fatal("attack without ack")
	}
	u, err := url.Parse("http://127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	c.AttackAck = true
	c.IsolateOrigin = u
	if c.AfterTripMode() != Attack {
		t.Fatal("attack with ack and origin")
	}
	if !c.AllowAttack(Attack) {
		t.Fatal("allow attack")
	}
	if c.AllowAttack(Labyrinth) {
		t.Fatal("labyrinth is not isolate")
	}
}
