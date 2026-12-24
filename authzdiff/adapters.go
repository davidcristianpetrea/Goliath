package authzdiff

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
)

// --- Gate adapter: the task target gate -------------------------------------

// TargetGate is the production Gate: it enforces the task's target gate exactly
// as WebFetch and the retester do, through intercept.CheckTargets. A URL out of
// scope, hitting a block rule, or not yet pinned (would need a human approval) is
// refused — it is never dialed. With the gate off (Scope.Enabled nil/false) it
// defers to the system's own semantics, like every other tool.
type TargetGate struct {
	Interceptor *intercept.Interceptor
	Scope       intercept.TargetScope
}

func (g TargetGate) Allow(ctx context.Context, rawURL string) error {
	if g.Interceptor == nil {
		return fmt.Errorf("authzdiff: no interceptor wired for the target gate")
	}
	// "WebFetch" is the tool whose input names its target exactly (see
	// intercept.extractDeclared), so the gate reads the URL as the single target.
	// The probe input MUST be valid JSON: a URL with unusual bytes encoded with
	// Go's %q is not always valid JSON, the decode is ignored, no target is
	// extracted, and "no unapproved targets" would read as APPROVED (M-12). Build
	// it with json.Marshal so the gate sees the real URL.
	input, err := json.Marshal(map[string]string{"url": rawURL})
	if err != nil {
		return fmt.Errorf("authzdiff: could not encode URL for the target gate: %w", err)
	}
	// Fail closed: a non-empty URL that yields no extractable target must be
	// refused, not treated as approved — an empty target set means CheckTargets
	// would pass the call unconditionally (M-12).
	if strings.TrimSpace(rawURL) != "" && len(intercept.ExtractTargets("WebFetch", input)) == 0 {
		return fmt.Errorf("target gate could not extract a target from the captured URL; refusing (fail-closed) rather than replaying an ungated request")
	}
	requests, res := g.Interceptor.CheckTargets(ctx, g.Scope, "WebFetch", input)
	if res.Code != "" {
		reason := res.Reason
		if reason == "" {
			reason = res.Code
		}
		return fmt.Errorf("blocked (%s): %s", res.Code, reason)
	}
	if len(requests) > 0 {
		// The target is not covered by an active pin: it would need a human
		// decision. diff_identity never opens an approval or dials unpinned —
		// pin the target first, then re-run.
		return fmt.Errorf("target not approved: %d unpinned target(s) would need operator approval first", len(requests))
	}
	return nil
}

// --- Replayer adapter: the recording proxy ----------------------------------

// ProxyReplayer is the production Replayer: it sends each identity's request
// through the recording proxy with traffic.Replay, so both exchanges are
// captured by the proxy's sink exactly like the capture path the retester uses.
// ApplyRules stays false (the default) so the replay is not rewritten.
type ProxyReplayer struct {
	Traffic *traffic.Traffic
}

func (p ProxyReplayer) Replay(ctx context.Context, method, rawURL string, headers []Header, body []byte) (Exchange, error) {
	if p.Traffic == nil {
		return Exchange{}, fmt.Errorf("authzdiff: traffic capture is disabled; cannot replay through the recording proxy")
	}
	rh := make([]traffic.ReplayHeader, 0, len(headers))
	for _, h := range headers {
		rh = append(rh, traffic.ReplayHeader{Name: h.Name, Value: h.Value})
	}
	res, err := p.Traffic.Replay(ctx, traffic.ReplayRequest{Method: method, URL: rawURL, Headers: rh, Body: body})
	if err != nil {
		return Exchange{}, err
	}
	respBody := responseBodyFromRaw(res.Raw)
	return Exchange{
		Status:      res.Status,
		BodyLen:     len(respBody),
		Body:        respBody,
		ContentType: contentTypeOf(res.Headers),
	}, nil
}

// responseBodyFromRaw extracts the body from a traffic.ReplayResult.Raw, whose
// format is "<proto> <status>\n<header lines each \n-terminated>\n<body>". The
// first blank line (\n\n) separates the status line + headers from the body;
// header values cannot contain a line break (traffic.Replay rejects them), so
// the split is unambiguous.
func responseBodyFromRaw(raw string) []byte {
	if i := strings.Index(raw, "\n\n"); i >= 0 {
		return []byte(raw[i+2:])
	}
	return nil
}

func contentTypeOf(headers []traffic.ReplayHeader) string {
	for _, h := range headers {
		if strings.EqualFold(h.Name, "Content-Type") {
			return h.Value
		}
	}
	return ""
}

// --- Sink adapter: corroboration on the verification gate -------------------

// maxCorroborationNote bounds a single appended corroboration line, and
// maxVerificationNote bounds the TOTAL verification_note column so repeated runs
// cannot grow it without bound.
const (
	maxCorroborationNote = 600
	maxVerificationNote  = 4000
)

// findingVerifier is the slice of *db.DB the sink needs. Declared as an interface
// so the sink is unit-testable without a database. AppendFindingVerificationNote
// is a single atomic (row-locked, transactional) append that never touches
// verification_status or poe_level and caps the column on a rune boundary — so a
// concurrent run cannot clobber the note and a split UTF-8 character can never
// reach the column.
type findingVerifier interface {
	AppendFindingVerificationNote(findingID int64, line string, totalCap int) error
}

// VerificationNoteSink feeds the artifact to the verification gate as
// corroboration: it appends a redacted one-line signal to the finding's
// verification_note and PRESERVES the existing verification_status and poe_level.
// It never sets "verified" and never submits — the existing gate still decides
// the verdict. The appended note records corroboration for a privilege delta and
// a likely-false-positive signal for a no-delta result alike.
type VerificationNoteSink struct {
	DB findingVerifier
}

func (s VerificationNoteSink) RecordCorroboration(_ context.Context, art *Artifact) error {
	if s.DB == nil {
		return fmt.Errorf("authzdiff: no finding store wired for corroboration")
	}
	// One atomic append: the DB row-locks the finding, appends the line and caps
	// the column in a single transaction. verification_status and poe_level are
	// never touched — corroboration never upgrades a finding's machine-checked
	// verdict on its own — so a concurrent run cannot clobber the note either.
	return s.DB.AppendFindingVerificationNote(art.FindingID, corroborationLine(art), maxVerificationNote)
}

// corroborationLine renders the one-line, redaction-safe corroboration note. The
// Artifact is already scrubbed of secrets, so this only summarizes it. The line
// is cut on a rune boundary so a multi-byte character is never split.
func corroborationLine(art *Artifact) string {
	signal := "non-corroborating"
	if art.Corroborates {
		signal = "corroborating"
	}
	line := fmt.Sprintf("authz-diff (I-18, L%d) %s: %s [%s vs %s] %s",
		art.ProofLevel, signal, art.Verdict, art.IdentityA.Class, art.IdentityB.Class, art.Delta.Summary())
	if r := []rune(line); len(r) > maxCorroborationNote {
		line = string(r[:maxCorroborationNote]) + "…"
	}
	return line
}

// compile-time checks that the production adapters satisfy the interfaces.
var (
	_ Gate            = TargetGate{}
	_ Replayer        = ProxyReplayer{}
	_ Sink            = VerificationNoteSink{}
	_ findingVerifier = (*db.DB)(nil)
)
