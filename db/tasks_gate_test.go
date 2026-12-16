package db

import "testing"

func boolp(b bool) *bool { return &b }

// Piece 3 (I-1): a brief-created task defaults the target gate ON, a manual task
// leaves it OFF, and an explicit operator choice always wins either way.
func TestResolveTargetGate(t *testing.T) {
	cases := []struct {
		name       string
		opt        *bool
		fromBounty bool
		want       bool
	}{
		{"manual task, no choice -> off", nil, false, false},
		{"brief task, no choice -> on", nil, true, true},
		{"brief task, operator opts out -> off", boolp(false), true, false},
		{"brief task, operator opts in -> on", boolp(true), true, true},
		{"manual task, operator opts in -> on", boolp(true), false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := resolveTargetGate(c.opt, c.fromBounty); got != c.want {
				t.Fatalf("resolveTargetGate(%v, %v) = %v, want %v", c.opt, c.fromBounty, got, c.want)
			}
		})
	}
}
