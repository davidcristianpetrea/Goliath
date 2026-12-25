package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// TestSubscriptionConfigKeylessLoopback pins the account-model guarantees of the
// subscription backend: it resolves to the Anthropic wire format, is keyless (the
// bridge owns the credential), and never leaves BaseURL empty (an empty Anthropic
// BaseURL falls back to the public api.anthropic.com).
func TestSubscriptionConfigKeylessLoopback(t *testing.T) {
	// A full endpoint URL is tolerated and normalized back to the bridge root.
	c := ConfigFrom("subscription", "", "http://127.0.0.1:8787/v1/messages", "", "")
	if c.Format != FormatSubscription {
		t.Fatalf("format=%q want %q", c.Format, FormatSubscription)
	}
	if c.NeedsAPIKey() {
		t.Fatal("subscription must be keyless: the bridge holds the credential, not Goliath")
	}
	if c.BaseURL != "http://127.0.0.1:8787" {
		t.Fatalf("base url=%q want trimmed bridge root", c.BaseURL)
	}
	if c.Provider() != "subscription" {
		t.Fatalf("provider()=%q want subscription", c.Provider())
	}
	if c.Model != "claude-opus-4-8" {
		t.Fatalf("model default=%q", c.Model)
	}

	// An empty base URL must default to loopback, not the public API.
	if got := ConfigFrom("subscription", "", "", "", "").BaseURL; got != DefaultSubscriptionBaseURL {
		t.Fatalf("empty base url=%q want %q", got, DefaultSubscriptionBaseURL)
	}
}

// TestSubscriptionToolCallRoundTrip proves the whole subscription path end to end
// through Goliath's provider: a profile with format "subscription" and no API key,
// pointed at a fake local bridge that speaks the Anthropic Messages API, performs
// a real tool-calling round-trip (the agents need reliable tool_use, not just
// text). The bridge stands in for the operator's live Claude Code subscription,
// so this is the exact wire path a real bridge would serve — only the credential
// handling behind the bridge needs the operator's own account to finish.
func TestSubscriptionToolCallRoundTrip(t *testing.T) {
	// Anthropic SSE for a single tool_use block (content_block_start +
	// input_json_delta), which norma normalizes to SEToolUseStart + SEToolInputJSON.
	sse := strings.Join([]string{
		`event: message_start`,
		`data: {"type":"message_start","message":{"id":"msg_1","usage":{"input_tokens":12,"output_tokens":1}}}`,
		``,
		`event: content_block_start`,
		`data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_1","name":"bash"}}`,
		``,
		`event: content_block_delta`,
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"command\":\"id\"}"}}`,
		``,
		`event: content_block_stop`,
		`data: {"type":"content_block_stop","index":0}`,
		``,
		`event: message_delta`,
		`data: {"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":9}}`,
		``,
		`event: message_stop`,
		`data: {"type":"message_stop"}`,
		``,
	}, "\n")

	var gotPath, gotAuth, serverSaw string
	bridge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		// The bridge authenticates with the operator's subscription; Goliath must
		// send only the placeholder, never a real cloud key.
		gotAuth = r.Header.Get("x-api-key")
		b, _ := io.ReadAll(r.Body)
		serverSaw = string(b)
		w.Header().Set("content-type", "text/event-stream")
		_, _ = io.WriteString(w, sse)
	}))
	defer bridge.Close()

	// Exactly how a saved subscription profile is resolved: format "subscription",
	// no API key, base URL = the local bridge.
	cfg := ConfigFrom("subscription", "claude-opus-4-8", bridge.URL, "", "")
	if cfg.NeedsAPIKey() {
		t.Fatal("subscription profile reported as needing a key")
	}
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}

	req := llm.CompletionRequest{
		System:   []string{"you are a scanner"},
		Messages: []llm.Message{{Role: "user", Content: []llm.ContentBlock{{Type: "text", Text: "whoami"}}}},
		Tools: []llm.ToolSchema{{
			Name:        "bash",
			Description: "run a shell command",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{"command": map[string]any{"type": "string"}}},
		}},
		MaxTokens: 256,
	}

	var toolID, toolName, toolInput, stop string
	for ev, err := range prov.Stream(context.Background(), req) {
		if err != nil {
			t.Fatalf("stream: %v", err)
		}
		switch ev.Type {
		case llm.SEToolUseStart:
			toolID, toolName = ev.ToolID, ev.ToolName
		case llm.SEToolInputJSON:
			toolInput += ev.Text
		}
		if ev.StopReason != "" {
			stop = ev.StopReason
		}
	}

	if gotPath != "/v1/messages" {
		t.Fatalf("bridge path=%q want /v1/messages (Anthropic wire)", gotPath)
	}
	if gotAuth != subscriptionPlaceholderKey {
		t.Fatalf("bridge saw x-api-key=%q want placeholder %q (no real key may leak)", gotAuth, subscriptionPlaceholderKey)
	}
	if toolName != "bash" || toolID != "toolu_1" {
		t.Fatalf("tool_use not delivered: id=%q name=%q", toolID, toolName)
	}
	if toolInput != `{"command":"id"}` {
		t.Fatalf("tool input=%q want {\"command\":\"id\"}", toolInput)
	}
	if stop != "tool_use" {
		t.Fatalf("stop reason=%q want tool_use", stop)
	}
	// The bridge received a well-formed Anthropic request carrying the tool schema.
	var body map[string]any
	if err := json.Unmarshal([]byte(serverSaw), &body); err != nil {
		t.Fatalf("bridge got invalid JSON: %v", err)
	}
	if body["model"] != "claude-opus-4-8" {
		t.Errorf("model=%v want claude-opus-4-8", body["model"])
	}
	if tools, _ := body["tools"].([]any); len(tools) != 1 {
		t.Errorf("tools=%v want the bash schema forwarded", body["tools"])
	}
}
