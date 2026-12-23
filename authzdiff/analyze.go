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
	// VerdictCorroborates: a genuine privilege delta between the two identities
	// was observed — the access-control finding is corroborated.
	VerdictCorroborates Verdict = "corroborates"
	// VerdictLikelyFalsePositive: no delta — both identities received the same
	// protected resource, which does not corroborate an access-control finding.
	VerdictLikelyFalsePositive Verdict = "likely_false_positive"
	// VerdictInconclusive: the comparison could not decide (a replay was blocked
	// or failed, or neither identity reached a resource so there is nothing to
	// compare).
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

// Analyze compares identity A's replay (expected-authorized) with identity B's
// replay and returns the privilege delta plus the corroboration verdict.
//
// The rule (I-18): a privilege-meaningful delta corroborates the finding; two
// identities receiving the same protected resource is a likely-false-positive;
// a case with nothing to compare is inconclusive. Analyze is pure: it performs
// no I/O, holds no secrets, and the Delta it returns is safe to persist after
// the caller scrubs identity secrets from the summarized field values.
func Analyze(a, b Exchange) (Delta, Verdict, string) {
	d := Delta{StatusA: a.Status, StatusB: b.Status, LenA: a.BodyLen, LenB: b.BodyLen}

	aOK, bOK := statusOK(a.Status), statusOK(b.Status)

	// Neither identity reached a resource: both were denied/errored. There is no
	// privilege delta to prove and no resource was exposed — inconclusive.
	if !aOK && !bOK {
		d.BodiesEqual = bytes.Equal(a.Body, b.Body)
		return d, VerdictInconclusive,
			fmt.Sprintf("neither identity reached the resource (status %d vs %d); no privilege delta observable", a.Status, b.Status)
	}

	// Exactly one identity was granted: the clearest privilege delta.
	if aOK != bOK {
		d.BodiesEqual = false
		granted, denied := a.Status, b.Status
		if bOK {
			granted, denied = b.Status, a.Status
		}
		return d, VerdictCorroborates,
			fmt.Sprintf("privilege delta: one identity granted (%d), the other denied (%d)", granted, denied)
	}

	// Both identities were granted (2xx). Compare the resource they received.
	equal, fields := compareBodies(a, b)
	d.BodiesEqual = equal
	d.BodyFields = fields
	if equal {
		return d, VerdictLikelyFalsePositive,
			"both identities received the same protected resource; no privilege delta (likely false positive)"
	}
	return d, VerdictCorroborates,
		fmt.Sprintf("privilege delta: both identities were granted but the resource differs (%d vs %d bytes, %d differing field(s))", a.BodyLen, b.BodyLen, len(fields))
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
	// json.Number compares by its string form; other scalars by value.
	return summarize(a) == summarize(b) && fmt.Sprintf("%T", a) == fmt.Sprintf("%T", b)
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

// summarize renders a JSON value as a short, truncated string for a field diff.
// It never emits a value longer than maxFieldValue runes, so a large field can
// not bloat (or leak) the artifact.
func summarize(v any) string {
	var s string
	switch t := v.(type) {
	case nil:
		return "(absent)"
	case string:
		s = t
	case json.Number:
		s = t.String()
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
	r := []rune(s)
	if len(r) > maxFieldValue {
		return string(r[:maxFieldValue]) + "…"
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
