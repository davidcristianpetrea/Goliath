package authzdiff

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Verdict is the corroboration signal the diff feeds to the verification gate.
type Verdict string

const (
	// VerdictCorroborates: identity_b (the second identity) obtained the SAME
	// successful protected resource as identity_a (the authorized identity) — B
	// reached A's resource, so the access-control / IDOR finding is corroborated.
	VerdictCorroborates Verdict = "corroborates"
	// VerdictLikelyFalsePositive: identity_b was denied or received a materially
	// different result (a different status, or a different resource body) — access
	// control is working, so the IDOR finding is refuted (likely a false positive).
	VerdictLikelyFalsePositive Verdict = "likely_false_positive"
	// VerdictInconclusive: there is not enough to compare — identity_a itself did
	// not obtain the resource, a replay was blocked or failed, or a decisive body
	// was empty, so whether B reached A's resource cannot be decided.
	VerdictInconclusive Verdict = "inconclusive"
)

// FieldDiff is one decisive differing JSON field between the two response
// bodies. Values are short, redaction-safe summaries, never raw full bodies.
type FieldDiff struct {
	Path string `json:"path"`
	A    string `json:"a"`
	B    string `json:"b"`
}

// Delta is the observable authorization difference between the two replays. It
// is the body of the L3 evidence artifact and carries no secrets.
type Delta struct {
	StatusA int `json:"status_a"`
	StatusB int `json:"status_b"`
	LenA    int `json:"len_a"`
	LenB    int `json:"len_b"`
	// BodiesEqual reports whether the two response bodies are substantially
	// identical (canonical JSON equal, or raw bytes equal for non-JSON).
	BodiesEqual bool `json:"bodies_equal"`
	// BodyFields are the decisive differing JSON fields (when both bodies are
	// JSON objects/arrays); empty for non-JSON or identical bodies.
	BodyFields []FieldDiff `json:"body_fields,omitempty"`
}

// maxFieldDiffs bounds the number of differing fields recorded, and
// maxFieldValue bounds each summarized value, so a large resource body can never
// bloat an artifact.
const (
	maxFieldDiffs = 50
	maxFieldValue = 120
)

// Analyze compares identity A's replay (the authorized identity) with identity
// B's replay (the second identity) and returns the access-control delta plus the
// corroboration verdict.
//
// The rule (I-18): an IDOR / BAC finding is corroborated when the SECOND identity
// obtains the protected resource it should not — i.e. identity_b receives
// substantially the same successful resource as identity_a (B reached A's
// resource). If identity_b is instead denied or gets a materially different
// result, access control is working and the finding is refuted
// (likely_false_positive). If identity_a itself did not obtain the resource (or a
// decisive body is empty), there is nothing to compare — inconclusive.
//
// Analyze is pure: it performs no I/O, holds no secrets, and the Delta it returns
// is safe to persist after the caller scrubs identity secrets from the summarized
// field values.
func Analyze(a, b Exchange) (Delta, Verdict, string) {
	d := Delta{StatusA: a.Status, StatusB: b.Status, LenA: a.BodyLen, LenB: b.BodyLen}

	aOK, bOK := statusOK(a.Status), statusOK(b.Status)

	// identity_a (the authorized identity) did not obtain the resource: there is no
	// successful protected resource to test identity_b against — nothing to compare.
	if !aOK {
		d.BodiesEqual = bytes.Equal(a.Body, b.Body)
		return d, VerdictInconclusive,
			fmt.Sprintf("identity_a (authorized) did not obtain the resource (status_a=%d, status_b=%d); nothing to compare — inconclusive", a.Status, b.Status)
	}

	// identity_a obtained the resource but identity_b was denied / errored: access
	// control is working — identity_b did NOT reach the protected resource.
	if !bOK {
		d.BodiesEqual = false
		return d, VerdictLikelyFalsePositive,
			fmt.Sprintf("identity_a obtained the protected resource (status_a=%d) but identity_b was denied (status_b=%d); access control is working — not an IDOR (likely false positive)", a.Status, b.Status)
	}

	// Both identities were granted (2xx). The finding is corroborated only when
	// identity_b received substantially the SAME protected resource as identity_a.
	// A decisive comparison needs a non-empty body on both sides.
	if len(bytes.TrimSpace(a.Body)) == 0 || len(bytes.TrimSpace(b.Body)) == 0 {
		d.BodiesEqual = bytes.Equal(a.Body, b.Body)
		return d, VerdictInconclusive,
			fmt.Sprintf("both identities returned 2xx (status_a=%d, status_b=%d) but a decisive body is empty; cannot decide whether identity_b obtained identity_a's resource — inconclusive", a.Status, b.Status)
	}

	equal, fields := compareBodies(a, b)
	d.BodiesEqual = equal
	d.BodyFields = fields
	if equal {
		return d, VerdictCorroborates,
			fmt.Sprintf("identity_b obtained the same protected resource as identity_a (status_a=%d, status_b=%d, matching body); B accessed A's resource — the access-control finding is corroborated", a.Status, b.Status)
	}
	return d, VerdictLikelyFalsePositive,
		fmt.Sprintf("both identities were granted (status_a=%d, status_b=%d) but received materially different resources (%d differing field(s)); identity_b did not obtain identity_a's resource — access control is working (likely false positive)", a.Status, b.Status, len(fields))
}

// compareBodies reports whether two response bodies are substantially identical
// and, for JSON bodies, the decisive differing fields. Non-JSON bodies are
// compared by raw bytes.
func compareBodies(a, b Exchange) (equal bool, fields []FieldDiff) {
	av, aok := decodeJSON(a.Body)
	bv, bok := decodeJSON(b.Body)
	if !aok || !bok {
		// At least one body is not JSON: fall back to byte/length equality.
		if a.BodyLen != b.BodyLen {
			return false, nil
		}
		return bytes.Equal(a.Body, b.Body), nil
	}
	diffJSON("", av, bv, &fields)
	sort.Slice(fields, func(i, j int) bool { return fields[i].Path < fields[j].Path })
	if len(fields) > maxFieldDiffs {
		fields = fields[:maxFieldDiffs]
	}
	return len(fields) == 0, fields
}

func decodeJSON(body []byte) (any, bool) {
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return nil, false
	}
	// Only objects and arrays are treated as structured bodies worth diffing.
	switch body[0] {
	case '{', '[':
	default:
		return nil, false
	}
	var v any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	return v, true
}

// diffJSON walks two decoded JSON values and records the paths where they
// differ. Differing scalar values are summarized (short, truncated); the actual
// resource contents are never copied verbatim beyond maxFieldValue runes.
func diffJSON(path string, a, b any, out *[]FieldDiff) {
	if len(*out) >= maxFieldDiffs {
		return
	}
	am, aIsMap := a.(map[string]any)
	bm, bIsMap := b.(map[string]any)
	if aIsMap && bIsMap {
		keys := map[string]struct{}{}
		for k := range am {
			keys[k] = struct{}{}
		}
		for k := range bm {
			keys[k] = struct{}{}
		}
		sorted := make([]string, 0, len(keys))
		for k := range keys {
			sorted = append(sorted, k)
		}
		sort.Strings(sorted)
		for _, k := range sorted {
			av, aok := am[k]
			bv, bok := bm[k]
			child := joinPath(path, k)
			switch {
			case aok && !bok:
				appendDiff(out, child, av, nil)
			case !aok && bok:
				appendDiff(out, child, nil, bv)
			default:
				diffJSON(child, av, bv, out)
			}
		}
		return
	}
	al, aIsArr := a.([]any)
	bl, bIsArr := b.([]any)
	if aIsArr && bIsArr {
		if len(al) != len(bl) {
			appendDiff(out, joinPath(path, "length"), len(al), len(bl))
		}
		n := len(al)
		if len(bl) < n {
			n = len(bl)
		}
		for i := 0; i < n; i++ {
			diffJSON(fmt.Sprintf("%s[%d]", path, i), al[i], bl[i], out)
		}
		return
	}
	if !scalarEqual(a, b) {
		appendDiff(out, path, a, b)
	}
}

func scalarEqual(a, b any) bool {
	// The equality decision compares the FULL rendered values, never the truncated
	// display form: two strings that differ only after the display limit are
	// different resources and must not be judged equal (M-11). json.Number compares
	// by its string form; other scalars by value.
	return renderValue(a, false) == renderValue(b, false) && fmt.Sprintf("%T", a) == fmt.Sprintf("%T", b)
}

func appendDiff(out *[]FieldDiff, path string, a, b any) {
	if len(*out) >= maxFieldDiffs {
		return
	}
	if path == "" {
		path = "(root)"
	}
	*out = append(*out, FieldDiff{Path: path, A: summarize(a), B: summarize(b)})
}

func joinPath(base, key string) string {
	if base == "" {
		return key
	}
	return base + "." + key
}

// summarize renders a JSON value as a short, truncated string for a field diff
// (DISPLAY only). It never emits a value longer than maxFieldValue runes, so a
// large field can not bloat (or leak) the artifact. The equality decision uses
// renderValue(v, false) — the FULL value — never this truncated form (M-11).
func summarize(v any) string {
	return renderValue(v, true)
}

// renderValue renders a JSON scalar/value to a string. With truncate=true the
// string is capped at maxFieldValue runes (for display); with truncate=false the
// full value is returned (for the equality decision). Container values collapse
// to a bounded shape summary either way.
func renderValue(v any, truncate bool) string {
	var s string
	switch t := v.(type) {
	case nil:
		return "(absent)"
	case string:
		s = t
	case json.Number:
		return t.String()
	case bool:
		if t {
			return "true"
		}
		return "false"
	case map[string]any:
		return fmt.Sprintf("{object:%d keys}", len(t))
	case []any:
		return fmt.Sprintf("[array:%d items]", len(t))
	default:
		s = fmt.Sprintf("%v", t)
	}
	if truncate {
		r := []rune(s)
		if len(r) > maxFieldValue {
			return string(r[:maxFieldValue]) + "…"
		}
	}
	return s
}

// Summary returns a one-line, redaction-safe description of the delta.
func (d Delta) Summary() string {
	parts := []string{fmt.Sprintf("status %d/%d", d.StatusA, d.StatusB), fmt.Sprintf("len %d/%d", d.LenA, d.LenB)}
	if len(d.BodyFields) > 0 {
		names := make([]string, 0, len(d.BodyFields))
		for _, f := range d.BodyFields {
			names = append(names, f.Path)
		}
		parts = append(parts, "fields: "+strings.Join(names, ", "))
	}
	return strings.Join(parts, "; ")
}
