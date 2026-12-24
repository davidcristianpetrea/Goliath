package authzdiff

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/intercept"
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

func TestAnalyzeSecondIdentityDeniedRefutes(t *testing.T) {
	// identity_a (owner) is granted; identity_b (other user) is DENIED: access
	// control is working, so the IDOR finding is refuted (likely false positive),
	// NOT corroborated.
	a := Exchange{Status: 200, Body: []byte(`{"email":"owner@example.com","balance":100}`)}
	a.BodyLen = len(a.Body)
	b := Exchange{Status: 403, Body: []byte(`{"error":"forbidden"}`)}
	b.BodyLen = len(b.Body)

	_, verdict, reason := Analyze(a, b)
	if verdict != VerdictLikelyFalsePositive {
		t.Fatalf("want likely_false_positive (B denied → access control works), got %q (%s)", verdict, reason)
	}
}

func TestAnalyzeSecondIdentityGetsSameResourceCorroborates(t *testing.T) {
	// identity_b obtains the SAME protected resource as identity_a: B reached A's
	// resource — a true IDOR that corroborates the finding.
	body := []byte(`{"id":1,"owner":"alice","balance":100}`)
	a := Exchange{Status: 200, Body: body, BodyLen: len(body)}
	b := Exchange{Status: 200, Body: append([]byte(nil), body...), BodyLen: len(body)}

	delta, verdict, reason := Analyze(a, b)
	if verdict != VerdictCorroborates {
		t.Fatalf("want corroborates (B got A's resource), got %q (%s)", verdict, reason)
	}
	if !delta.BodiesEqual {
		t.Fatalf("expected bodies_equal true")
	}
	if len(delta.BodyFields) != 0 {
		t.Fatalf("expected no field diffs, got %+v", delta.BodyFields)
	}
}

func TestAnalyzeBothGrantedDifferentBodyRefutes(t *testing.T) {
	// Both identities get 200 but see DIFFERENT resources: identity_b did not
	// obtain identity_a's resource (each saw their own) — access control is
	// working, so this refutes the IDOR; the decisive differing fields are still
	// recorded for the human.
	a := Exchange{Status: 200, Body: []byte(`{"id":1,"owner":"alice","secret":"A"}`)}
	a.BodyLen = len(a.Body)
	b := Exchange{Status: 200, Body: []byte(`{"id":1,"owner":"bob","secret":"B"}`)}
	b.BodyLen = len(b.Body)

	delta, verdict, _ := Analyze(a, b)
	if verdict != VerdictLikelyFalsePositive {
		t.Fatalf("want likely_false_positive (different resources), got %q", verdict)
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

func TestAnalyzeAuthorizedIdentityDeniedInconclusive(t *testing.T) {
	// identity_a itself did not obtain the resource: there is no successful
	// protected resource to test identity_b against — inconclusive.
	a := Exchange{Status: 401, Body: []byte(`{"error":"unauthorized"}`)}
	a.BodyLen = len(a.Body)
	b := Exchange{Status: 403, Body: []byte(`{"error":"forbidden"}`)}
	b.BodyLen = len(b.Body)

	_, verdict, _ := Analyze(a, b)
	if verdict != VerdictInconclusive {
		t.Fatalf("want inconclusive (A failed), got %q", verdict)
	}
}

func TestAnalyzeNonJSONSameBodyCorroborates(t *testing.T) {
	// Both 200 with identical non-JSON bodies: identity_b got A's resource.
	body := []byte("the same opaque protected resource payload")
	a := Exchange{Status: 200, Body: body, BodyLen: len(body)}
	b := Exchange{Status: 200, Body: append([]byte(nil), body...), BodyLen: len(body)}
	_, verdict, _ := Analyze(a, b)
	if verdict != VerdictCorroborates {
		t.Fatalf("identical non-JSON resource should corroborate, got %q", verdict)
	}
}

func TestAnalyzeNonJSONDifferentBodyRefutes(t *testing.T) {
	// Both 200 but different non-JSON bodies: B did not get A's resource.
	a := Exchange{Status: 200, Body: []byte("short"), BodyLen: 5}
	b := Exchange{Status: 200, Body: []byte("a much longer response body"), BodyLen: 27}
	_, verdict, _ := Analyze(a, b)
	if verdict != VerdictLikelyFalsePositive {
		t.Fatalf("non-JSON different resource should refute, got %q", verdict)
	}
}

func TestAnalyzeEmptyBodyInconclusive(t *testing.T) {
	// Both 200 but a decisive body is empty: cannot decide whether B got A's
	// resource — inconclusive.
	a := Exchange{Status: 200, Body: []byte(`{"id":1}`), BodyLen: 8}
	b := Exchange{Status: 204, Body: nil, BodyLen: 0}
	_, verdict, _ := Analyze(a, b)
	if verdict != VerdictInconclusive {
		t.Fatalf("empty decisive body should be inconclusive, got %q", verdict)
	}
}

func TestAnalyzeDifferenceBeyondDisplayLimitRefutes(t *testing.T) {
	// Two JSON strings that are identical up to the 120-char display limit but
	// differ AFTER it must be judged different resources (full-value compare, M-11)
	// — so B did not get A's resource and the finding is refuted, not a false
	// "same resource" corroboration.
	prefix := strings.Repeat("x", maxFieldValue+10)
	a := Exchange{Status: 200, Body: []byte(`{"blob":"` + prefix + `AAAA"}`)}
	a.BodyLen = len(a.Body)
	b := Exchange{Status: 200, Body: []byte(`{"blob":"` + prefix + `BBBB"}`)}
	b.BodyLen = len(b.Body)

	delta, verdict, _ := Analyze(a, b)
	if verdict != VerdictLikelyFalsePositive {
		t.Fatalf("values differing only after the display limit must count as different (M-11), got %q", verdict)
	}
	if delta.BodiesEqual {
		t.Fatalf("bodies must not be reported equal when they differ past the display limit")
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
	// identity_b obtains the SAME protected resource as identity_a: a true IDOR
	// that corroborates the finding.
	resource := []byte(`{"order":123,"owner":"alice","total":100}`)
	rp := &fakeReplayer{byAuth: map[string]Exchange{
		"Bearer owner-token-1111": {Status: 200, Body: append([]byte(nil), resource...), BodyLen: len(resource)},
		"Bearer other-token-2222": {Status: 200, Body: append([]byte(nil), resource...), BodyLen: len(resource)},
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
	// Here the anonymous replay OBTAINS the same protected resource the authorized
	// identity does — the unified anon-corroborates case (anonymous reaching the
	// resource is the real exposure).
	primary := Identity{Class: IdentityPrimary, SetHeaders: []Header{{Name: "Authorization", Value: "Bearer owner-token-1111"}}}
	anon := Identity{Class: IdentityAnonymous, StripHeaders: []string{"Authorization"}}
	req := baseRequest(primary, anon)
	req.Captured.Headers = append(req.Captured.Headers, Header{Name: "Authorization", Value: "Bearer owner-token-1111"})

	resource := []byte(`{"order":123,"owner":"alice"}`)
	rp := &fakeReplayer{
		byAuth: map[string]Exchange{"Bearer owner-token-1111": {Status: 200, Body: append([]byte(nil), resource...), BodyLen: len(resource)}},
		anon:   Exchange{Status: 200, Body: append([]byte(nil), resource...), BodyLen: len(resource)},
	}
	art, err := Verify(context.Background(), &fakeGate{}, rp, nil, req)
	if err != nil {
		t.Fatal(err)
	}
	if art.Verdict != VerdictCorroborates {
		t.Fatalf("anonymous obtaining the protected resource should corroborate, got %q", art.Verdict)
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

// --- M-12: target gate fails closed when no target is extracted -------------

func TestTargetGateRefusesWhenNoTargetExtracted(t *testing.T) {
	// A non-empty URL with no extractable host must be REFUSED (fail-closed), not
	// treated as "no unapproved targets" = approved (M-12). The interceptor is
	// non-nil but the refusal happens before CheckTargets is consulted.
	gate := TargetGate{Interceptor: intercept.New(nil)}
	err := gate.Allow(context.Background(), "http:///no/host/only/a/path")
	if err == nil {
		t.Fatal("a URL yielding no target must be refused, not approved")
	}
	if !strings.Contains(err.Error(), "fail-closed") {
		t.Fatalf("expected a fail-closed refusal, got %v", err)
	}
}

func TestTargetGateAllowsWellFormedURLWithGateOff(t *testing.T) {
	// A well-formed URL extracts a target; with the gate off (Scope.Enabled nil)
	// CheckTargets defers and the call is allowed, as before.
	gate := TargetGate{Interceptor: intercept.New(nil)}
	if err := gate.Allow(context.Background(), "https://example.com/api/orders/123"); err != nil {
		t.Fatalf("a well-formed in-URL target with the gate off should pass, got %v", err)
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

// fakeVerifier is an in-memory stand-in for the atomic-append DB method. It never
// exposes status/poe writes, mirroring that AppendFindingVerificationNote touches
// only verification_note, so status/poe are preserved by construction.
type fakeVerifier struct {
	status  string // only read in assertions; the append path never writes it
	poe     int
	note    string
	appends int
}

func (f *fakeVerifier) AppendFindingVerificationNote(_ int64, line string, totalCap int) error {
	if f.note != "" {
		f.note += "\n"
	}
	f.note += line
	if totalCap > 0 {
		if r := []rune(f.note); len(r) > totalCap {
			f.note = string(r[len(r)-totalCap:])
		}
	}
	f.appends++
	return nil
}

func TestVerificationNoteSinkAppendsAndPreservesStatus(t *testing.T) {
	fv := &fakeVerifier{status: "unverified", poe: 1, note: "prior note"}
	sink := VerificationNoteSink{DB: fv}
	art := &Artifact{FindingID: 7, Corroborates: true, Verdict: VerdictCorroborates, ProofLevel: 3,
		IdentityA: IdentityRecord{Class: IdentityPrimary}, IdentityB: IdentityRecord{Class: IdentitySecondary},
		Delta: Delta{StatusA: 200, StatusB: 200}}
	if err := sink.RecordCorroboration(context.Background(), art); err != nil {
		t.Fatal(err)
	}
	// The sink goes only through the atomic append; it never calls any
	// status/poe-mutating method (the interface exposes none), so status/poe are
	// preserved by construction.
	if fv.status != "unverified" || fv.poe != 1 {
		t.Fatalf("sink must never change verification_status/poe_level, got %q/%d", fv.status, fv.poe)
	}
	if !strings.Contains(fv.note, "prior note") || !strings.Contains(fv.note, "corroborating") {
		t.Fatalf("expected appended corroboration, got %q", fv.note)
	}
	if fv.appends != 1 {
		t.Fatalf("expected exactly one atomic append, got %d", fv.appends)
	}
}

// --- M-10: safe-method refusal ----------------------------------------------

func TestVerifyRefusesUnsafeMethodByDefault(t *testing.T) {
	for _, m := range []string{"POST", "put", "PATCH", "DELETE"} {
		a, b := primaryAndSecondary("Bearer owner-token-1111", "Bearer other-token-2222")
		req := baseRequest(a, b)
		req.Captured.Method = m
		rp := &fakeReplayer{}
		_, err := Verify(context.Background(), &fakeGate{}, rp, nil, req)
		if err == nil {
			t.Fatalf("%s must be refused by default", m)
		}
		if !strings.Contains(err.Error(), "GET/HEAD") {
			t.Fatalf("expected a safe-method refusal for %s, got %v", m, err)
		}
		if len(rp.calls) != 0 {
			t.Fatalf("a refused %s must never be replayed, got %d replays", m, len(rp.calls))
		}
	}
}

func TestVerifyAllowsUnsafeMethodWithOptIn(t *testing.T) {
	a, b := primaryAndSecondary("Bearer owner-token-1111", "Bearer other-token-2222")
	req := baseRequest(a, b)
	req.Captured.Method = "POST"
	req.AllowUnsafeMethod = true
	resource := []byte(`{"ok":true,"id":1}`)
	rp := &fakeReplayer{byAuth: map[string]Exchange{
		"Bearer owner-token-1111": {Status: 200, Body: append([]byte(nil), resource...), BodyLen: len(resource)},
		"Bearer other-token-2222": {Status: 200, Body: append([]byte(nil), resource...), BodyLen: len(resource)},
	}}
	art, err := Verify(context.Background(), &fakeGate{}, rp, nil, req)
	if err != nil {
		t.Fatalf("explicit opt-in should allow a non-safe method: %v", err)
	}
	if len(rp.calls) != 2 {
		t.Fatalf("expected two replays with the opt-in, got %d", len(rp.calls))
	}
	if art.Method != "POST" {
		t.Fatalf("expected POST recorded, got %q", art.Method)
	}
}

// --- L-5: bare token / password scrubbing -----------------------------------

func TestVerifyScrubsBareTokenAndBasicPassword(t *testing.T) {
	const bareToken = "owner-bearer-token-aaaa1111"
	const password = "S3cr3t-Passw0rd-bbbb2222"
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:"+password))
	a := Identity{Class: IdentityPrimary, SetHeaders: []Header{{Name: "Authorization", Value: "Bearer " + bareToken}}}
	b := Identity{Class: IdentitySecondary, SetHeaders: []Header{{Name: "Authorization", Value: basic}}}
	req := baseRequest(a, b)

	// The target echoes the BARE token and the BARE password back in the body —
	// not the full Authorization value — trying to smuggle them into the artifact.
	rp := &fakeReplayer{byAuth: map[string]Exchange{
		"Bearer " + bareToken: {Status: 200, Body: []byte(`{"owner":"alice","echo":"` + bareToken + `"}`)},
		basic:                 {Status: 200, Body: []byte(`{"owner":"bob","echo":"` + password + `"}`)},
	}}
	for k, ex := range rp.byAuth {
		ex.BodyLen = len(ex.Body)
		rp.byAuth[k] = ex
	}
	art, err := Verify(context.Background(), &fakeGate{}, rp, &recordingSink{}, req)
	if err != nil {
		t.Fatal(err)
	}
	blob, _ := json.Marshal(art)
	for _, secret := range []string{bareToken, password} {
		if bytes.Contains(blob, []byte(secret)) {
			t.Fatalf("artifact leaked a bare secret %q:\n%s", secret, blob)
		}
	}
}

// --- M-11: full-value compare via Verify ------------------------------------

func TestVerifyFullValueCompareRefutesPastDisplayLimit(t *testing.T) {
	a, b := primaryAndSecondary("Bearer owner-token-1111", "Bearer other-token-2222")
	req := baseRequest(a, b)
	prefix := strings.Repeat("x", maxFieldValue+10)
	rp := &fakeReplayer{byAuth: map[string]Exchange{
		"Bearer owner-token-1111": {Status: 200, Body: []byte(`{"blob":"` + prefix + `AAAA"}`)},
		"Bearer other-token-2222": {Status: 200, Body: []byte(`{"blob":"` + prefix + `BBBB"}`)},
	}}
	for k, ex := range rp.byAuth {
		ex.BodyLen = len(ex.Body)
		rp.byAuth[k] = ex
	}
	art, err := Verify(context.Background(), &fakeGate{}, rp, nil, req)
	if err != nil {
		t.Fatal(err)
	}
	if art.Verdict != VerdictLikelyFalsePositive {
		t.Fatalf("values differing past the display limit are different resources (M-11); want likely_false_positive, got %q", art.Verdict)
	}
}
