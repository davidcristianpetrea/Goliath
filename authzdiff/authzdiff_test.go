package authzdiff

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

// --- fakes ------------------------------------------------------------------

type fakeGate struct {
	deny    bool
	seenURL string
}

func (g *fakeGate) Allow(_ context.Context, rawURL string) error {
	g.seenURL = rawURL
	if g.deny {
		return errors.New("out of scope")
	}
	return nil
}

// fakeReplayer returns a canned Exchange per identity, keyed by whether the
// request carries the secondary identity's Authorization header.
type fakeReplayer struct {
	byAuth map[string]Exchange // Authorization header value -> response
	anon   Exchange            // response when no Authorization header is present
	calls  []replayCall
}

type replayCall struct {
	headers []Header
	auth    string
}

func (r *fakeReplayer) Replay(_ context.Context, _, _ string, headers []Header, _ []byte) (Exchange, error) {
	auth := ""
	for _, h := range headers {
		if strings.EqualFold(h.Name, "Authorization") {
			auth = h.Value
		}
	}
	r.calls = append(r.calls, replayCall{headers: headers, auth: auth})
	if auth == "" {
		return r.anon, nil
	}
	if ex, ok := r.byAuth[auth]; ok {
		return ex, nil
	}
	return Exchange{Status: 200, Body: []byte(`{"ok":true}`), BodyLen: 11}, nil
}

func primaryAndSecondary(primaryTok, secondaryTok string) (Identity, Identity) {
	a := Identity{Class: IdentityPrimary, SetHeaders: []Header{{Name: "Authorization", Value: primaryTok}}}
	b := Identity{Class: IdentitySecondary, SetHeaders: []Header{{Name: "Authorization", Value: secondaryTok}}}
	return a, b
}

// --- Analyze unit tests -----------------------------------------------------

func TestAnalyzePrivilegeDeltaCorroborates(t *testing.T) {
	// Primary (owner) is granted; secondary (other user) is denied: a genuine
	// privilege delta that corroborates the access-control finding.
	a := Exchange{Status: 200, Body: []byte(`{"email":"owner@example.com","balance":100}`)}
	a.BodyLen = len(a.Body)
	b := Exchange{Status: 403, Body: []byte(`{"error":"forbidden"}`)}
	b.BodyLen = len(b.Body)

	_, verdict, reason := Analyze(a, b)
	if verdict != VerdictCorroborates {
		t.Fatalf("want corroborates, got %q (%s)", verdict, reason)
	}
}

func TestAnalyzeBothGrantedDifferentBodyCorroborates(t *testing.T) {
	// Both identities get 200 but see different resources: a content privilege
	// delta still corroborates, and the decisive differing fields are recorded.
	a := Exchange{Status: 200, Body: []byte(`{"id":1,"owner":"alice","secret":"A"}`)}
	a.BodyLen = len(a.Body)
	b := Exchange{Status: 200, Body: []byte(`{"id":1,"owner":"bob","secret":"B"}`)}
	b.BodyLen = len(b.Body)

	delta, verdict, _ := Analyze(a, b)
	if verdict != VerdictCorroborates {
		t.Fatalf("want corroborates, got %q", verdict)
	}
	gotPaths := map[string]bool{}
	for _, f := range delta.BodyFields {
		gotPaths[f.Path] = true
	}
	for _, want := range []string{"owner", "secret"} {
		if !gotPaths[want] {
			t.Fatalf("expected differing field %q in %+v", want, delta.BodyFields)
		}
	}
	if gotPaths["id"] {
		t.Fatalf("id is equal and must not be reported as differing: %+v", delta.BodyFields)
	}
}

func TestAnalyzeNoDeltaFlagsLikelyFalsePositive(t *testing.T) {
	// Both identities receive the SAME protected resource: no privilege delta,
	// recorded as a likely false positive (non-corroborating).
	body := []byte(`{"id":1,"owner":"alice","balance":100}`)
	a := Exchange{Status: 200, Body: body, BodyLen: len(body)}
	b := Exchange{Status: 200, Body: append([]byte(nil), body...), BodyLen: len(body)}

	delta, verdict, reason := Analyze(a, b)
	if verdict != VerdictLikelyFalsePositive {
		t.Fatalf("want likely_false_positive, got %q (%s)", verdict, reason)
	}
	if !delta.BodiesEqual {
		t.Fatalf("expected bodies_equal true")
	}
	if len(delta.BodyFields) != 0 {
		t.Fatalf("expected no field diffs, got %+v", delta.BodyFields)
	}
}

func TestAnalyzeBothDeniedInconclusive(t *testing.T) {
	a := Exchange{Status: 401, Body: []byte(`{"error":"unauthorized"}`)}
	a.BodyLen = len(a.Body)
	b := Exchange{Status: 403, Body: []byte(`{"error":"forbidden"}`)}
	b.BodyLen = len(b.Body)

	_, verdict, _ := Analyze(a, b)
	if verdict != VerdictInconclusive {
		t.Fatalf("want inconclusive, got %q", verdict)
	}
}

func TestAnalyzeNonJSONLengthDelta(t *testing.T) {
	a := Exchange{Status: 200, Body: []byte("short"), BodyLen: 5}
	b := Exchange{Status: 200, Body: []byte("a much longer response body"), BodyLen: 27}
	_, verdict, _ := Analyze(a, b)
	if verdict != VerdictCorroborates {
		t.Fatalf("non-JSON length delta should corroborate, got %q", verdict)
	}
}

// --- Verify integration (with fakes) ----------------------------------------

func baseRequest(a, b Identity) Request {
	return Request{
		FindingID: 42,
		Captured: CapturedRequest{
			Method:  "GET",
			URL:     "https://example.com/api/orders/123",
			Headers: []Header{{Name: "Accept", Value: "application/json"}},
		},
		IdentityA: a,
		IdentityB: b,
	}
}

func TestVerifyCorroboratesAndNeverAutoVerifies(t *testing.T) {
	a, b := primaryAndSecondary("Bearer owner-token-1111", "Bearer other-token-2222")
	rp := &fakeReplayer{byAuth: map[string]Exchange{
		"Bearer owner-token-1111": {Status: 200, Body: []byte(`{"owner":"alice"}`), BodyLen: 17},
		"Bearer other-token-2222": {Status: 403, Body: []byte(`{"error":"forbidden"}`), BodyLen: 21},
	}}
	gate := &fakeGate{}
	sink := &recordingSink{}

	art, err := Verify(context.Background(), gate, rp, sink, baseRequest(a, b))
	if err != nil {
		t.Fatal(err)
	}
	if !art.Corroborates || art.Verdict != VerdictCorroborates {
		t.Fatalf("expected corroborating verdict, got %q", art.Verdict)
	}
	if art.ProofLevel != 3 {
		t.Fatalf("expected L3, got %d", art.ProofLevel)
	}
	if gate.seenURL != "https://example.com/api/orders/123" {
		t.Fatalf("gate was not consulted with the URL: %q", gate.seenURL)
	}
	if len(rp.calls) != 2 {
		t.Fatalf("expected exactly two replays, got %d", len(rp.calls))
	}
	if sink.got == nil || sink.got.FindingID != 42 {
		t.Fatalf("artifact not fed to the verification gate")
	}
}

func TestVerifyBlockedByGateDoesNotReplay(t *testing.T) {
	a, b := primaryAndSecondary("Bearer owner-token-1111", "Bearer other-token-2222")
	rp := &fakeReplayer{}
	gate := &fakeGate{deny: true}

	_, err := Verify(context.Background(), gate, rp, nil, baseRequest(a, b))
	if err == nil {
		t.Fatal("expected a gate-refusal error")
	}
	if len(rp.calls) != 0 {
		t.Fatalf("a blocked target must never be replayed, got %d replays", len(rp.calls))
	}
	// The refusal message must not leak the full path (it may carry an id).
	if strings.Contains(err.Error(), "/orders/123") {
		t.Fatalf("gate-refusal error leaked the request path: %v", err)
	}
}

func TestVerifyAnonymousStripsCapturedAuth(t *testing.T) {
	// authenticated-vs-anonymous: identity B strips the captured Authorization.
	primary := Identity{Class: IdentityPrimary, SetHeaders: []Header{{Name: "Authorization", Value: "Bearer owner-token-1111"}}}
	anon := Identity{Class: IdentityAnonymous, StripHeaders: []string{"Authorization"}}
	req := baseRequest(primary, anon)
	req.Captured.Headers = append(req.Captured.Headers, Header{Name: "Authorization", Value: "Bearer owner-token-1111"})

	rp := &fakeReplayer{
		byAuth: map[string]Exchange{"Bearer owner-token-1111": {Status: 200, Body: []byte(`{"owner":"alice"}`), BodyLen: 17}},
		anon:   Exchange{Status: 401, Body: []byte(`{"error":"login required"}`), BodyLen: 26},
	}
	art, err := Verify(context.Background(), &fakeGate{}, rp, nil, req)
	if err != nil {
		t.Fatal(err)
	}
	if art.Verdict != VerdictCorroborates {
		t.Fatalf("auth-vs-anon privilege delta should corroborate, got %q", art.Verdict)
	}
	// The anonymous replay must have carried NO Authorization header.
	for _, c := range rp.calls {
		if c.auth == "" {
			// the anonymous call
			for _, h := range c.headers {
				if strings.EqualFold(h.Name, "Authorization") {
					t.Fatalf("anonymous replay still carried Authorization")
				}
			}
		}
	}
}

type recordingSink struct{ got *Artifact }

func (s *recordingSink) RecordCorroboration(_ context.Context, art *Artifact) error {
	s.got = art
	return nil
}

// --- Redaction tests --------------------------------------------------------

func TestVerifyNeverPersistsSecondaryCredentials(t *testing.T) {
	const ownerTok = "Bearer owner-token-SECRET-aaaa1111"
	const otherTok = "Bearer other-token-SECRET-bbbb2222"
	a, b := primaryAndSecondary(ownerTok, otherTok)
	req := baseRequest(a, b)
	// A hostile target echoes BOTH tokens back inside the response body, trying
	// to smuggle a credential into the evidence artifact / field diffs.
	rp := &fakeReplayer{byAuth: map[string]Exchange{
		ownerTok: {Status: 200, Body: []byte(`{"owner":"alice","echo":"` + ownerTok + `"}`), BodyLen: 60},
		otherTok: {Status: 200, Body: []byte(`{"owner":"bob","echo":"` + otherTok + `"}`), BodyLen: 60},
	}}

	// Capture the trace while running.
	var logbuf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logbuf, nil)))
	defer slog.SetDefault(old)

	sink := &recordingSink{}
	art, err := Verify(context.Background(), &fakeGate{}, rp, sink, req)
	if err != nil {
		t.Fatal(err)
	}

	// Serialize the full artifact (as it would be stored) and assert NO raw
	// credential value appears anywhere in it.
	blob, err := json.Marshal(art)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{ownerTok, otherTok, "owner-token-SECRET-aaaa1111", "other-token-SECRET-bbbb2222"} {
		if bytes.Contains(blob, []byte(secret)) {
			t.Fatalf("artifact leaked a secondary credential %q:\n%s", secret, blob)
		}
		if strings.Contains(logbuf.String(), secret) {
			t.Fatalf("trace leaked a secondary credential %q:\n%s", secret, logbuf.String())
		}
	}
	// The corroboration note (what the sink would persist) must also be clean.
	note := corroborationLine(art)
	for _, secret := range []string{ownerTok, otherTok} {
		if strings.Contains(note, secret) {
			t.Fatalf("corroboration note leaked a credential: %s", note)
		}
	}
	// The artifact still records WHICH auth header each identity used (names only).
	if len(art.IdentityA.AuthHeaders) == 0 || art.IdentityA.AuthHeaders[0] != "Authorization" {
		t.Fatalf("expected the identity to record its auth header name, got %+v", art.IdentityA.AuthHeaders)
	}
}

func TestSafeHeaderNamesDropsSensitiveValues(t *testing.T) {
	sc := newScrubber("super-secret-cookie-value")
	headers := []Header{
		{Name: "cookie", Value: "session=super-secret-cookie-value"},
		{Name: "authorization", Value: "Bearer abcdef123456"},
		{Name: "accept", Value: "application/json"},
	}
	out := safeHeaderNames(headers, sc)
	for _, h := range out {
		if strings.Contains(h.Value, "super-secret-cookie-value") || strings.Contains(h.Value, "Bearer abcdef123456") {
			t.Fatalf("sensitive header value survived: %+v", h)
		}
	}
}

// --- VerificationNoteSink: never upgrades status ----------------------------

type fakeVerifier struct {
	status string
	poe    int
	note   string
}

func (f *fakeVerifier) FindingVerification(int64) (string, int, string, error) {
	return f.status, f.poe, f.note, nil
}
func (f *fakeVerifier) SetFindingVerification(_ int64, status string, poe int, note string) error {
	f.status, f.poe, f.note = status, poe, note
	return nil
}

func TestVerificationNoteSinkPreservesStatus(t *testing.T) {
	fv := &fakeVerifier{status: "unverified", poe: 1, note: "prior note"}
	sink := VerificationNoteSink{DB: fv}
	art := &Artifact{FindingID: 7, Corroborates: true, Verdict: VerdictCorroborates, ProofLevel: 3,
		IdentityA: IdentityRecord{Class: IdentityPrimary}, IdentityB: IdentityRecord{Class: IdentitySecondary},
		Delta: Delta{StatusA: 200, StatusB: 403}}
	if err := sink.RecordCorroboration(context.Background(), art); err != nil {
		t.Fatal(err)
	}
	if fv.status != "unverified" {
		t.Fatalf("sink must never change verification_status, got %q", fv.status)
	}
	if fv.poe != 1 {
		t.Fatalf("sink must not change poe_level, got %d", fv.poe)
	}
	if !strings.Contains(fv.note, "prior note") || !strings.Contains(fv.note, "corroborating") {
		t.Fatalf("expected appended corroboration, got %q", fv.note)
	}
}
