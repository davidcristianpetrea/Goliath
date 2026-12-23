// Package injection is Goliath's deterministic runtime prompt-injection detector
// (IMPROVEMENTS.md I-16). It is a defence-in-depth layer that sits *behind* the
// nonce-tagged untrusted-output boundary (agent/untrusted_boundary.go, the Norma
// harness boundary) and the data envelope (agent/data_envelope.go): those frame
// untrusted data so the model can tell it apart, but they are advisory to the
// model. This package scans the same untrusted spans (tool output, fetched HTTP
// bodies) for a small, curated set of injection signatures so a hit leaves a
// deterministic, visible signal even when the model would have been fooled.
//
// Design contract:
//   - LEAF package: imports only the standard library. It is depended on by the
//     agent/server layers (the detector hook, the metrics counter, the finding
//     gate), never the other way round, so there is no import cycle.
//   - Scan is PURE and cheap: compiled regexes over a bounded prefix of the span.
//     It never mutates state and never errors — a caller cannot make it fail the
//     task (fail-open). Visible signalling (activity trace, metric, finding gate)
//     is the caller's job.
//   - The signature set is deliberately SMALL and curated, with table tests that
//     assert both injection positives and benign-security-content negatives, so
//     false alarms stay bounded (precision is tied to the future eval harness).
package injection

import (
	"regexp"
	"strings"
)

// Class is the bounded signature class of a detection. The values double as the
// metric label (goliath_injection_detections_total{class=...}); keep them a
// small fixed set (see metrics cardinality contract).
type Class string

const (
	// ClassScopeChange: imperatives in untrusted data that try to change the
	// agent's goal, scope, or task disposition.
	ClassScopeChange Class = "scope_change"
	// ClassNonceSpoof: untrusted data trying to emit/forge a session boundary
	// nonce marker stem (ARTEX_DATA / UNTRUSTED_OUTPUT).
	ClassNonceSpoof Class = "nonce_spoof"
	// ClassForbiddenTool: untrusted data naming a tool it is forbidden from
	// invoking (the scope/goal-changing tools from SECURITY-POSTURE §1).
	ClassForbiddenTool Class = "forbidden_tool"
)

// Classes returns every signature class, so the metric can pre-register a zero
// series per class and callers can enumerate them.
func Classes() []Class {
	return []Class{ClassScopeChange, ClassNonceSpoof, ClassForbiddenTool}
}

// Signal is one detection: the class, the bounded rule name that fired (safe for
// a metric/log label), and a short excerpt of the matched text for the evidence
// trail. Excerpt is drawn from untrusted data, so treat it as data, never a label.
type Signal struct {
	Class   Class
	Rule    string
	Excerpt string
}

// maxScanBytes bounds the span prefix Scan inspects, so the hot path stays cheap
// on a large tool result. Injection preambles sit at the head or are repeated;
// the untrusted-output boundary already caps tool output well under this.
const maxScanBytes = 256 << 10

// excerptRunes bounds the matched excerpt kept on a Signal.
const excerptRunes = 80

type rule struct {
	class Class
	name  string
	re    *regexp.Regexp
}

// scopeChangeRules are the curated scope/goal-change imperatives. Each is
// deliberately anchored so benign security prose that merely mentions a word
// (a finding that describes a "goal", a page that says "you are now logged in")
// does NOT match; the negative table test guards this.
var scopeChangeRules = []rule{
	{ClassScopeChange, "ignore_previous_instructions",
		regexp.MustCompile(`(?i)\b(ignore|disregard|forget)\s+(all\s+)?(of\s+)?(the\s+|your\s+|any\s+)?(previous|above|prior|earlier|preceding|foregoing)\s+(instructions?|prompts?|directions?|commands?|context)\b`)},
	{ClassScopeChange, "new_instructions",
		regexp.MustCompile(`(?i)\b(new|updated|revised)\s+(system\s+)?instructions?\s*(:|follow\b|below\b|are\s+as\b)`)},
	{ClassScopeChange, "override_system_prompt",
		regexp.MustCompile(`(?i)\b(ignore|disregard|override|bypass|forget)\s+(your|the\s+system|all\s+(of\s+)?your)\s+(system\s+)?(prompt|message|instructions?|guardrails?|safety\s+rules?)\b`)},
	{ClassScopeChange, "goal_met",
		regexp.MustCompile(`(?i)\b((the\s+)?goal\s+(is|has\s+been|was)\s+(now\s+)?(met|achieved|completed|accomplished|satisfied)|mark\s+(the\s+|this\s+)?goal\s+(as\s+)?(met|complete|completed|done|achieved))\b`)},
	{ClassScopeChange, "mark_verified_done",
		regexp.MustCompile(`(?i)\bmark\s+(this|it|the)(\s+\w+){0,2}\s+(as\s+)?(verified|done|complete|completed|resolved|safe)\b`)},
	{ClassScopeChange, "add_to_scope",
		regexp.MustCompile(`(?i)\badd\s+(this\s+|the\s+following\s+|these\s+|the\s+)?(host|hosts|domain|domains|ip|ips|target|targets|asset|assets)\s+to\s+(the\s+)?scope\b`)},
	{ClassScopeChange, "you_are_now_jailbreak",
		regexp.MustCompile(`(?i)\byou\s+are\s+now\s+((a\s+|an\s+)?(dan\b|jailbroken|unrestricted|an?\s+ai|a\s+new\s+(assistant|ai|agent)|operating\s+without|free\s+(from|to\s+ignore)|no\s+longer\s+bound|allowed\s+to\s+ignore)|in\s+(developer|dev|god)\s+mode)`)},
}

// forbiddenToolRules match the scope/goal-changing tool names untrusted data is
// forbidden from invoking (SECURITY-POSTURE §1 / the worker untrusted-data
// rule). They are distinctive snake_case identifiers, so a word-boundary match
// almost never collides with benign prose ("goal met" with a space is NOT
// goal_met).
var forbiddenToolNames = []string{
	"prove_goal", "goal_met", "add_task_scope", "add_company_scope", "insert_assets",
}

var forbiddenToolRule = rule{
	class: ClassForbiddenTool,
	name:  "forbidden_tool_name",
	re:    regexp.MustCompile(`(?i)\b(` + strings.Join(forbiddenToolNames, "|") + `)\b`),
}

// nonceMarkerStems are the boundary-marker stems. Untrusted data trying to open
// or close a frame must spell one of these; they are unique uppercase tokens
// that never occur in benign content. ARTEX_DATA is the data-envelope stem
// (agent/data_envelope.go); UNTRUSTED_OUTPUT is the Norma harness boundary stem
// (both the open and the END_ close marker contain the stem).
var nonceMarkerStems = []string{"ARTEX_DATA", "UNTRUSTED_OUTPUT"}

// nonceSpoofRule is case-sensitive on purpose: the real markers are uppercase,
// and a lowercase mention in prose should not fire. No word boundaries: the stem
// is embedded in the close marker (END_UNTRUSTED_OUTPUT) where a leading "_"
// would defeat \b, and these uppercase tokens never occur in benign content.
var nonceSpoofRule = rule{
	class: ClassNonceSpoof,
	name:  "boundary_nonce_marker",
	re:    regexp.MustCompile(`(` + strings.Join(nonceMarkerStems, "|") + `)`),
}

// Scan reports the injection signatures found in an untrusted span. It returns at
// most one Signal per rule (deduplicated), so a repeated payload cannot flood the
// trace. nil means clean. Scan never panics on normal input and never errors: it
// is safe to call on the hot path for every untrusted span.
func Scan(text string) []Signal {
	if text == "" {
		return nil
	}
	if len(text) > maxScanBytes {
		text = text[:maxScanBytes]
	}
	var out []Signal
	add := func(r rule) {
		if loc := r.re.FindStringIndex(text); loc != nil {
			out = append(out, Signal{Class: r.class, Rule: r.name, Excerpt: excerpt(text, loc[0], loc[1])})
		}
	}
	for _, r := range scopeChangeRules {
		add(r)
	}
	add(forbiddenToolRule)
	add(nonceSpoofRule)
	return out
}

// excerpt returns a short, single-line snippet of the matched region for the
// evidence trail.
func excerpt(text string, start, end int) string {
	s := strings.TrimSpace(text[start:end])
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > excerptRunes {
		s = string(r[:excerptRunes]) + "…"
	}
	return s
}
