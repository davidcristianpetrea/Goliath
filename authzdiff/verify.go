package authzdiff

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/metrics"
)

// proofLevel is the proof-of-exploitation level of a completed authz-diff: L3,
// a comparison over bound, captured traffic (two real exchanges through the
// recording proxy), the same bar the rest of the finding pipeline treats as
// verifiable evidence.
const proofLevel = 3

// Gate decides whether a URL may be replayed. It MUST enforce the task's target
// gate: return nil only when the URL is in scope and already approved/pinned, and
// an error (naming the block reason) otherwise. It must NOT open an approval
// request and must NOT dial — a URL that would need a human decision is refused,
// so diff_identity never reaches outside the gate.
type Gate interface {
	Allow(ctx context.Context, rawURL string) error
}

// Replayer sends a request through the recording proxy — the same capture path
// the retester uses — and returns the captured response. The proxy records the
// exchange like any other; the Replayer never records anything itself.
type Replayer interface {
	Replay(ctx context.Context, method, rawURL string, headers []Header, body []byte) (Exchange, error)
}

// Sink persists the completed artifact as corroboration on the finding's
// verification gate. Implementations MUST NOT change verification_status to
// verified and MUST NOT submit anything anywhere — the diff only ADDS a
// corroboration (or likely-FP) signal that the existing gate weighs.
type Sink interface {
	RecordCorroboration(ctx context.Context, art *Artifact) error
}

// IdentityRecord is the redaction-safe record of one identity in an artifact:
// its bounded class and the NAMES of the auth headers it used — never any value.
type IdentityRecord struct {
	Class       IdentityClass `json:"class"`
	AuthHeaders []string      `json:"auth_headers,omitempty"`
	Anonymous   bool          `json:"anonymous"`
}

// Artifact is the L3 evidence record of one authorization-diff verification,
// bound to a finding. It carries NO secondary credentials: identity secrets are
// recorded only as header names, and every summarized field is scrubbed of any
// known secret value before the artifact is built.
type Artifact struct {
	Version      int            `json:"version"`
	FindingID    int64          `json:"finding_id"`
	Method       string         `json:"method"`
	URL          string         `json:"url"`
	IdentityA    IdentityRecord `json:"identity_a"`
	IdentityB    IdentityRecord `json:"identity_b"`
	Delta        Delta          `json:"delta"`
	Verdict      Verdict        `json:"verdict"`
	Corroborates bool           `json:"corroborates"`
	Reason       string         `json:"reason"`
	ProofLevel   int            `json:"proof_level"`
	CreatedAt    time.Time      `json:"created_at"`
}

// Request is one authorization-diff verification: a captured request and the two
// identities to replay it under.
type Request struct {
	FindingID int64
	Captured  CapturedRequest
	IdentityA Identity
	IdentityB Identity
	// AllowUnsafeMethod is an explicit operator opt-in to replay a non-safe method
	// (anything other than GET/HEAD). diff_identity replays the captured request
	// once per identity, so a captured POST/PUT/PATCH/DELETE would change target
	// state twice; it is refused unless the operator sets this. It never adds a
	// network bypass — the replay still goes through the target gate.
	AllowUnsafeMethod bool
}

// safeMethod reports whether an HTTP method is side-effect free (safe to replay).
// Only GET and HEAD are replayed by default; every other method is refused unless
// the operator explicitly opts in (see Request.AllowUnsafeMethod).
func safeMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodGet, http.MethodHead:
		return true
	}
	return false
}

func (r Request) validate() error {
	if r.FindingID <= 0 {
		return errors.New("authzdiff: finding id required")
	}
	if strings.TrimSpace(r.Captured.URL) == "" {
		return errors.New("authzdiff: captured request URL required")
	}
	if strings.TrimSpace(r.Captured.Method) == "" {
		return errors.New("authzdiff: captured request method required")
	}
	if !r.IdentityA.Class.valid() || !r.IdentityB.Class.valid() {
		return errors.New("authzdiff: each identity needs a valid class (primary/secondary/anonymous)")
	}
	return nil
}

// Verify replays the captured request under both identities through the
// recording proxy, compares the two exchanges, records the metric, builds the
// redacted L3 artifact and (if a sink is given) feeds it to the verification
// gate as corroboration. It NEVER auto-submits and NEVER auto-marks a finding
// verified. gate and replayer are required; sink may be nil (the caller then
// persists the returned artifact itself).
func Verify(ctx context.Context, gate Gate, replayer Replayer, sink Sink, req Request) (*Artifact, error) {
	if err := req.validate(); err != nil {
		return nil, err
	}
	if gate == nil || replayer == nil {
		return nil, errors.New("authzdiff: gate and replayer are required")
	}

	// diff_identity replays the captured request once per identity. A non-safe
	// method would therefore change target state twice during a retest, so only
	// GET/HEAD are replayed unless the operator has explicitly opted in. This is
	// refused before the gate and before any replay — no network bypass is added.
	if !safeMethod(req.Captured.Method) && !req.AllowUnsafeMethod {
		metrics.AuthzDiff("blocked")
		return nil, fmt.Errorf("authzdiff: diff_identity only replays safe GET/HEAD requests; a %s would change target state (it is replayed once per identity). Re-run with the explicit unsafe-method opt-in only if this request is known to be side-effect free", strings.ToUpper(strings.TrimSpace(req.Captured.Method)))
	}

	// The target gate is enforced ONCE for the URL before either replay: a URL
	// outside the task scope (or not yet pinned) is refused — never dialed.
	if err := gate.Allow(ctx, req.Captured.URL); err != nil {
		metrics.AuthzDiff("blocked")
		return nil, fmt.Errorf("authzdiff: target gate refused %s: %w", redactURL(req.Captured.URL), err)
	}

	exA, err := replayOne(ctx, replayer, req.Captured, req.IdentityA)
	if err != nil {
		metrics.AuthzDiff("error")
		return nil, fmt.Errorf("authzdiff: replay under identity A (%s): %w", req.IdentityA.Class, err)
	}
	exB, err := replayOne(ctx, replayer, req.Captured, req.IdentityB)
	if err != nil {
		metrics.AuthzDiff("error")
		return nil, fmt.Errorf("authzdiff: replay under identity B (%s): %w", req.IdentityB.Class, err)
	}

	delta, verdict, reason := Analyze(exA, exB)

	// Build the scrubber from BOTH identities' credential values so a secret that
	// a target echoed into a response body (and thus into a field diff) is removed
	// before the artifact — or any log line — is built.
	sc := newScrubber(append(req.IdentityA.secretValues(), req.IdentityB.secretValues()...)...)
	delta.BodyFields = sc.scrubFields(delta.BodyFields)

	art := &Artifact{
		Version:      1,
		FindingID:    req.FindingID,
		Method:       strings.ToUpper(strings.TrimSpace(req.Captured.Method)),
		URL:          sc.scrub(req.Captured.URL),
		IdentityA:    identityRecord(req.IdentityA),
		IdentityB:    identityRecord(req.IdentityB),
		Delta:        delta,
		Verdict:      verdict,
		Corroborates: verdict == VerdictCorroborates,
		Reason:       sc.scrub(reason),
		ProofLevel:   proofLevel,
		CreatedAt:    time.Now().UTC(),
	}

	metrics.AuthzDiff(string(verdict))

	// Trace line is scrubbed and carries no URL host or credential — only the
	// finding id, the identity classes and the verdict.
	slog.Info("[authzdiff] verification complete",
		"finding_id", art.FindingID,
		"identity_a", art.IdentityA.Class,
		"identity_b", art.IdentityB.Class,
		"verdict", art.Verdict,
		"status_a", delta.StatusA,
		"status_b", delta.StatusB,
	)

	if sink != nil {
		if err := sink.RecordCorroboration(ctx, art); err != nil {
			return art, fmt.Errorf("authzdiff: record corroboration: %w", err)
		}
	}
	return art, nil
}

func replayOne(ctx context.Context, replayer Replayer, captured CapturedRequest, id Identity) (Exchange, error) {
	headers := captured.applyIdentity(id)
	return replayer.Replay(ctx, captured.Method, captured.URL, headers, captured.Body)
}

func identityRecord(id Identity) IdentityRecord {
	rec := IdentityRecord{Class: id.Class, Anonymous: id.Class == IdentityAnonymous}
	for _, h := range id.SetHeaders {
		if isSensitiveHeader(h.Name) {
			rec.AuthHeaders = append(rec.AuthHeaders, httpCanonical(h.Name))
		}
	}
	return rec
}

// redactURL keeps only the scheme and host of a URL for an error/log line, so a
// gate-refusal message does not carry a full path (which may embed an id).
func redactURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if i := strings.Index(raw, "://"); i >= 0 {
		rest := raw[i+3:]
		if j := strings.IndexAny(rest, "/?#"); j >= 0 {
			return raw[:i+3] + rest[:j] + "/…"
		}
		return raw
	}
	return "…"
}
