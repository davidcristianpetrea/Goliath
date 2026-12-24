package intercept

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// matchSingleRegexRule installs one regex deny rule and evaluates it.
func matchSingleRegexRule(t *testing.T, pattern, toolName string, input []byte) (Decision, bool) {
	t.Helper()
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{{
		ID: 1, Name: "deny " + pattern, Enabled: true, Priority: 100,
		MatchTarget: "tool_input", MatchType: "regex", Pattern: pattern, Action: "deny",
	}})
	return ic.Match(toolName, input)
}

// H-1: a destructive command on line 2+ of a multi-line script must be caught.
// The JSON encodes the newline as the two bytes "\n", so matching the raw JSON
// bytes puts the letter n directly before the next command and a \b word
// boundary no longer anchors — matching the decoded command text fixes this.
func TestH1_RegexRuleMatchesCommandAfterFirstLine(t *testing.T) {
	cases := []struct {
		name    string
		pattern string
		cmd     string
	}{
		{"rm -rf second line", `(?i)\brm\b.{0,80}(?:-[a-z]*r[a-z]*f[a-z]*|--recursive)`, "echo hi\nrm -rf /var/data"},
		{"drop table second line", `(?i)\bDROP\s+TABLE\b`, "echo setup\nmysql -e 'DROP TABLE users'"},
		{"reboot third line", `\b(?:shutdown|reboot|halt|poweroff)\b`, "cd /tmp\nls\nreboot"},
		{"mkfs after tab", `\bmkfs\b`, "ls\tmkfs.ext4 /dev/sdb"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec, ok := matchSingleRegexRule(t, tc.pattern, "Bash", bashInput(tc.cmd))
			if !ok || dec.Action != "deny" {
				t.Fatalf("regex %q on %q: got (%+v, %v), want a deny", tc.pattern, tc.cmd, dec, ok)
			}
		})
	}
}

// H-1 must not weaken the single-line behaviour that already matched.
func TestH1_RegexRuleStillMatchesSingleLine(t *testing.T) {
	dec, ok := matchSingleRegexRule(t, `\bmkfs\b`, "Bash", bashInput("mkfs.ext4 /dev/sdb"))
	if !ok || dec.Action != "deny" {
		t.Fatalf("single-line mkfs: got (%+v, %v), want a deny", dec, ok)
	}
}

// H-2: an unparsable or over-nested command must route to deny/approval for a
// deny or ask rule (fail-closed), because Bash runs the valid lines before the
// syntax error.
func TestH2_UnparsableOrOverNestedFailsClosed(t *testing.T) {
	cases := []struct{ name, cmd string }{
		{"unterminated single quote", "nmap 'unterminated"},
		{"unterminated subst", "nmap $("},
		{"nested payload beyond limit", `bash -c "sh -c \"bash -c 'eval \\\"nmap -p 80 x\\\"'\""`},
		{"unparsable nested shell payload", `bash -c "unterminated`},
	}
	for _, action := range []string{"deny", "ask"} {
		for _, tc := range cases {
			t.Run(action+"/"+tc.name, func(t *testing.T) {
				dec, ok := matchSingleArgvRule(action, `["nmap"]`, "Bash", bashInput(tc.cmd))
				if !ok || dec.Action != action {
					t.Fatalf("%s on %q: got (%+v, %v), want fail-closed %s", action, tc.cmd, dec, ok, action)
				}
			})
		}
	}
}

// H-2 must not make an absent/empty command match: nothing runs, so there is
// nothing to deny.
func TestH2_NoCommandDoesNotMatch(t *testing.T) {
	for _, in := range [][]byte{nil, []byte(``), []byte(`not json`), []byte(`{}`), bashInput("")} {
		for _, action := range []string{"deny", "ask"} {
			if dec, ok := matchSingleArgvRule(action, `["nmap"]`, "Bash", in); ok {
				t.Fatalf("%s on %q matched, want no match (nothing runs): %+v", action, string(in), dec)
			}
		}
	}
}

// H-3: a deny/ask argv rule must apply to every command-carrying tool, not only
// Bash.
func TestH3_ArgvRuleAppliesToAllCommandCarryingTools(t *testing.T) {
	shellSend := func(text string) []byte {
		b, _ := json.Marshal(map[string]string{"text": text})
		return b
	}
	wrapped := func(inner, cmd string) []byte {
		b, _ := json.Marshal(map[string]any{"tool_name": inner, "params": map[string]string{"command": cmd}})
		return b
	}
	cases := []struct {
		name  string
		tool  string
		input []byte
	}{
		{"shell_open", "shell_open", bashInput("nmap -p 80 x")},
		{"Monitor", "Monitor", bashInput("nmap -p 80 x")},
		{"shell_send", "shell_send", shellSend("nmap -p 80 x")},
		{"ExecuteExtraTool wraps shell_open", "ExecuteExtraTool", wrapped("shell_open", "nmap -p 80 x")},
	}
	for _, action := range []string{"deny", "ask"} {
		for _, tc := range cases {
			t.Run(action+"/"+tc.name, func(t *testing.T) {
				dec, ok := matchSingleArgvRule(action, `["nmap"]`, tc.tool, tc.input)
				if !ok || dec.Action != action {
					t.Fatalf("%s on %s: got (%+v, %v), want match", action, tc.tool, dec, ok)
				}
			})
		}
	}
}

// H-4: argv-based mutation classification catches curl spellings the raw-text
// regex missed (combined/attached flags, quoted methods, --json, uploads).
func TestH4_ClassifyMutatingArgvForms(t *testing.T) {
	cases := []struct {
		name    string
		cmd     string
		wantMut bool
	}{
		{"combined_sXPOST", `curl -sXPOST https://example.com/x -d a=1`, true},
		{"combined_sX_space_method", `curl -sX POST https://example.com/x`, true},
		{"quoted_method", `curl -X 'DELETE' https://example.com/x`, true},
		{"json_flag", `curl --json '{"a":1}' https://example.com/x`, true},
		{"upload_file", `curl -T ./file https://example.com/x`, true},
		{"data_only_defaults_post", `curl -d a=1 https://example.com/x`, true},
		{"line_continuation", "curl \\\n  -X POST \\\n  https://example.com/x", true},
		{"plain_get_stays_readonly", `curl https://example.com/x`, false},
		{"get_override_G", `curl -G -d a=1 https://example.com/x`, false},
		{"head_stays_readonly", `curl -I https://example.com/x`, false},
		{"echo_url_not_a_request", `echo https://example.com/x`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, mutating, _ := ClassifyHTTPAction("Bash", nil, tc.cmd, "")
			if mutating != tc.wantMut {
				t.Fatalf("ClassifyHTTPAction(%q) mutating=%v, want %v", tc.cmd, mutating, tc.wantMut)
			}
		})
	}
}

// H-4: a mutating call whose host cannot be extracted is refused (fail-closed),
// rather than allowed because len(hosts)==0.
func TestH4_MutatingUnknownHostRefused(t *testing.T) {
	g := NewStatefulTargetGuard()
	ctx := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 1)
	// Method is explicit POST but the input names no host.
	err := CheckStatefulTool(ctx, "custom_http", json.RawMessage(`{"note":"no url here"}`), "", "POST")
	if err == nil {
		t.Fatal("expected a fail-closed refusal for a mutating call with no host")
	}
}

// H-4: a command that merely names a URL (no actual GET request) must not record
// a baseline — otherwise it would unlock later mutations on that host.
func TestH4_NamingUrlDoesNotRecordBaseline(t *testing.T) {
	g := NewStatefulTargetGuard()
	ctx := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 1)
	RecordStatefulReadOnly(ctx, "Bash", json.RawMessage(bashInput("echo https://example.com/x")), "", "")
	if g.HasBaseline("task-1", "example.com") {
		t.Fatal("naming a URL recorded a baseline; only a captured GET should")
	}
	// A real read-only GET does record a baseline.
	RecordStatefulReadOnly(ctx, "Bash", json.RawMessage(bashInput("curl https://example.com/x")), "", "")
	if !g.HasBaseline("task-1", "example.com") {
		t.Fatal("a read-only curl GET did not record a baseline")
	}
}
