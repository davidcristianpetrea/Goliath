package guard

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/intercept"
)

// L-7: the pre-mutation guard must run independently of the tool-disabled /
// gate-off early return. A full guard with no interceptor takes the early-return
// path (no rules enabled, gate off, not a persistence tool); the stateful
// mutation guard must still block a mutating request that has no baseline.
func TestStatefulGuardRunsOnDisabledToolPath(t *testing.T) {
	g := New() // no interceptor: rules=false, gated=false, persist=false → early return
	sg := intercept.NewStatefulTargetGuard()
	ctx := intercept.WithStatefulActor(intercept.WithStatefulGuard(context.Background(), sg), "task-1", 1)

	input, _ := json.Marshal(map[string]string{"command": "curl -X POST https://192.0.2.5/submit"})

	// No baseline yet → the mutation must be blocked even though the tool has no
	// intercept rules and the target gate is off.
	block, _, _ := g.Hooks().PreToolUse(ctx, "Bash", input)
	if !block {
		t.Fatal("expected a mutating request with no pre-mutation baseline to be blocked on the disabled-tool path")
	}

	// Once a read-only baseline exists for the host, the same call passes the
	// stateful guard — confirming the block came from the guard, not an unrelated
	// rule.
	sg.RecordBaseline("task-1", "192.0.2.5")
	block2, _, _ := g.Hooks().PreToolUse(ctx, "Bash", input)
	if block2 {
		t.Fatal("expected the mutating request to pass once a baseline is recorded for the host")
	}
}
