// Package claudebridge_test runs the Python bridge prototype from Go, so that
// `go test ./...` covers it and Goliath's own provider is the client.
package claudebridge_test

import (
	"bufio"
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/llm"
)

func python(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not found")
	}
	if exec.Command(path, "-I", "-c", "import sys; sys.exit(sys.version_info < (3, 10))").Run() != nil {
		t.Skip("python3 is older than 3.10")
	}
	return path
}

func TestBridgeUnitTests(t *testing.T) {
	t.Parallel()
	if out, err := exec.Command(python(t), "-I", "test_bridge.py").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// TestSubscriptionProviderThroughBridge drives a saved-profile-shaped config through
// the real bridge code; only the Agent SDK behind it is fake.
func TestSubscriptionProviderThroughBridge(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, python(t), "-I", "fake_sdk.py")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	port, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatalf("bridge did not start: %v", err)
	}

	prov, err := agent.ConfigFrom("subscription", "claude-opus-5-6", "http://127.0.0.1:"+strings.TrimSpace(port), "", "").NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	ask := func(history []llm.Message) (llm.Message, string) {
		acc, stop := llm.NewAccumulator(), ""
		for ev, err := range prov.Stream(ctx, llm.CompletionRequest{
			System:   []string{"you are a scanner"},
			Messages: history,
			Tools: []llm.ToolSchema{{Name: "bash", Description: "run a shell command", InputSchema: map[string]any{
				"type": "object", "properties": map[string]any{"command": map[string]any{"type": "string"}}}}},
			MaxTokens: 256,
		}) {
			if err != nil {
				t.Fatal(err)
			}
			acc.Add(ev)
			if ev.StopReason != "" {
				stop = ev.StopReason
			}
		}
		return acc.Message(), stop
	}

	history := []llm.Message{llm.UserText("whoami")}
	reply, stop := ask(history)
	var results []llm.ContentBlock
	var want []string
	for _, b := range reply.Content {
		if b.Type == llm.BlockToolUse {
			if b.Name != "bash" {
				t.Fatalf("tool name %q, want the caller's own name", b.Name)
			}
			out := "ran " + string(b.Input)
			results = append(results, llm.ToolResultText(b.ID, out, false))
			want = append(want, b.ID+"="+out)
		}
	}
	if len(results) != 2 || stop != "tool_use" {
		t.Fatalf("got %d tool calls, stop %q; want 2 parallel calls", len(results), stop)
	}

	// Goliath runs the tools behind its own gates, then sends the results back. The
	// fake only echoes them if they arrived as native results in the open session.
	reply, stop = ask(append(history, reply, llm.Message{Role: llm.RoleUser, Content: results}))
	if len(reply.Content) != 1 || reply.Content[0].Text != strings.Join(want, "; ") || stop != "end_turn" {
		t.Fatalf("reply %+v, stop %q; want %q", reply.Content, stop, want)
	}
}
