package tripwire

import "testing"

func TestThresholdDefaultAndTrip(t *testing.T) {
	d := New(0)
	if d.Threshold != 2 {
		t.Fatalf("threshold %d", d.Threshold)
	}
	if d.ShouldFlip(1) {
		t.Fatal("one type must not trip")
	}
	if !d.ShouldFlip(2) {
		t.Fatal("two distinct types must trip")
	}
	if d.Tripped(1, false) {
		t.Fatal("single decoy is not a trip")
	}
	if !d.Tripped(1, true) {
		t.Fatal("canary reuse must trip immediately")
	}
	if !d.Tripped(2, false) {
		t.Fatal("threshold trip")
	}
}

func TestInferStageSequence(t *testing.T) {
	if got := InferStage(nil, nil); got != StageObserve {
		t.Fatalf("empty %s", got)
	}
	if got := InferStage([]string{"git"}, nil); got != StageRecon {
		t.Fatalf("git %s", got)
	}
	if got := InferStage([]string{"git", "backup"}, nil); got != StageDump {
		t.Fatalf("git then backup %s", got)
	}
	if got := InferStage([]string{"git", "backup", "env"}, nil); got != StageCreds {
		t.Fatalf("recon dump creds %s", got)
	}
	if got := InferStage([]string{"canary"}, nil); got != StageCreds {
		t.Fatalf("canary %s", got)
	}
	lookup := func(t string) string {
		if t == "custom" {
			return StageDump
		}
		return ""
	}
	if got := InferStage([]string{"custom"}, lookup); got != StageDump {
		t.Fatalf("lookup %s", got)
	}
}
