package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/authzdiff"
	"github.com/Autumn-27/artex/db"
)

// These tests exercise the diff_identity WIRING — the glue this file adds between
// the retest flow and the authzdiff primitive — with synthetic data and fakes, so
// they need no database or recording proxy. The primitive's own behaviour (Analyze,
// redaction, the real VerificationNoteSink) is covered in authzdiff/authzdiff_test.go.

// --- fakes implementing the authzdiff interfaces ----------------------------

type fakeGate struct {
	deny  bool
	calls int
}

func (g *fakeGate) Allow(_ context.Context, _ string) error {
	g.calls++
	if g.deny {
		return errors.New("out of scope")
	}
	return nil
}

type fakeReplayer struct {
	byAuth map[string]authzdiff.Exchange
	calls  int
}

func (r *fakeReplayer) Replay(_ context.Context, _, _ string, headers []authzdiff.Header, _ []byte) (authzdiff.Exchange, error) {
	r.calls++
	auth := ""
	for _, h := range headers {
		if strings.EqualFold(h.Name, "Authorization") {
			auth = h.Value
		}
	}
	if ex, ok := r.byAuth[auth]; ok {
		return ex, nil
	}
	return authzdiff.Exchange{Status: 404, Body: []byte(`{"error":"not found"}`), BodyLen: 21}, nil
}

// noteSink mirrors the real VerificationNoteSink contract: it APPENDS a line and
// PRESERVES status/poe, so the wiring test can assert status is never upgraded.
type noteSink struct {
	status string
	poe    int
	note   string
}

func (s *noteSink) RecordCorroboration(_ context.Context, art *authzdiff.Artifact) error {
	if s.note != "" {
		s.note += "\n"
	}
	s.note += string(art.Verdict) + " " + art.Delta.Summary()
	return nil // status/poe deliberately untouched
}

// --- authzdiffIdentity (vault → Identity) -----------------------------------

func TestAuthzdiffIdentityFromVault(t *testing.T) {
	creds := []db.TaskCredential{{ID: 7, Username: "owner", Password: "owner-pw"}}
	id, err := authzdiffIdentity(creds, "7", authzdiff.IdentityPrimary)
	if err != nil {
		t.Fatal(err)
	}
	if id.Class != authzdiff.IdentityPrimary {
		t.Fatalf("class = %q", id.Class)
	}
	if len(id.SetHeaders) != 1 || !strings.EqualFold(id.SetHeaders[0].Name, "Authorization") {
		t.Fatalf("expected a single Authorization header, got %+v", id.SetHeaders)
	}
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("owner:owner-pw"))
	if id.SetHeaders[0].Value != want {
		t.Fatalf("basic auth = %q, want %q", id.SetHeaders[0].Value, want)
	}
	if !contains(id.StripHeaders, "Cookie") {
		t.Fatalf("credentialed identity must strip the captured Cookie, got %+v", id.StripHeaders)
	}
}

func TestAuthzdiffIdentityAnonymous(t *testing.T) {
	id, err := authzdiffIdentity(nil, "anonymous", authzdiff.IdentitySecondary)
	if err != nil {
		t.Fatal(err)
	}
	if id.Class != authzdiff.IdentityAnonymous {
		t.Fatalf("class = %q", id.Class)
	}
	if len(id.SetHeaders) != 0 {
		t.Fatalf("anonymous identity must carry no credential, got %+v", id.SetHeaders)
	}
	for _, want := range []string{"Authorization", "Cookie"} {
		if !contains(id.StripHeaders, want) {
			t.Fatalf("anonymous identity must strip %s, got %+v", want, id.StripHeaders)
		}
	}
}

func TestAuthzdiffIdentityErrors(t *testing.T) {
	creds := []db.TaskCredential{{ID: 1, Username: "u", Password: ""}}
	cases := map[string]string{
		"empty":       "",
		"non-id":      "bob",
		"missing-id":  "99",
		"no-password": "1",
	}
	for name, sel := range cases {
		if _, err := authzdiffIdentity(creds, sel, authzdiff.IdentityPrimary); err == nil {
			t.Fatalf("%s: expected an error for selector %q", name, sel)
		}
	}
}

// --- parseStoredReqHeaders --------------------------------------------------

func TestParseStoredReqHeaders(t *testing.T) {
	raw := "GET /api/orders/123 HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer x\r\nAccept: application/json\r\n"
	got := parseStoredReqHeaders(raw)
	if len(got) != 3 {
		t.Fatalf("expected 3 headers (request line dropped), got %d: %+v", len(got), got)
	}
	if got[0].Name != "Host" || got[0].Value != "example.com" {
		t.Fatalf("first header = %+v", got[0])
	}
}

// --- full wiring through Verify ---------------------------------------------

func diffTestInputs(t *testing.T) (*fakeReplayer, authzdiff.Request) {
	t.Helper()
	creds := []db.TaskCredential{
		{ID: 1, Username: "owner", Password: "owner-pw-SECRET-aaaa"},
		{ID: 2, Username: "other", Password: "other-pw-SECRET-bbbb"},
	}
	idA, err := authzdiffIdentity(creds, "1", authzdiff.IdentityPrimary)
	if err != nil {
		t.Fatal(err)
	}
	idB, err := authzdiffIdentity(creds, "2", authzdiff.IdentitySecondary)
	if err != nil {
		t.Fatal(err)
	}
	authA := idA.SetHeaders[0].Value
	authB := idB.SetHeaders[0].Value
	// identity_b obtains the SAME protected resource identity_a does — a true IDOR
	// that corroborates the finding. The hostile target echoes identity_a's
	// credential back in A's resource body, which B then also receives; it must be
	// scrubbed from the artifact, note and trace.
	resource := []byte(`{"owner":"alice","order":123,"echo":"` + authA + `"}`)
	rp := &fakeReplayer{byAuth: map[string]authzdiff.Exchange{
		authA: {Status: 200, Body: append([]byte(nil), resource...), BodyLen: len(resource)},
		authB: {Status: 200, Body: append([]byte(nil), resource...), BodyLen: len(resource)},
	}}
	req := authzdiff.Request{
		FindingID: 42,
		Captured: authzdiff.CapturedRequest{
			Method:  "GET",
			URL:     "https://example.com/api/orders/123",
			Headers: parseStoredReqHeaders("GET /api/orders/123 HTTP/1.1\r\nHost: example.com\r\nCookie: session=captured-session-SECRET\r\n"),
		},
		IdentityA: idA,
		IdentityB: idB,
	}
	return rp, req
}

func TestDiffIdentityWiringCorroboratesWithoutUpgradingStatus(t *testing.T) {
	rp, req := diffTestInputs(t)
	gate := &fakeGate{}
	sink := &noteSink{status: "unverified", poe: 1, note: "prior note"}

	var logbuf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logbuf, nil)))
	defer slog.SetDefault(old)

	art, err := authzdiff.Verify(context.Background(), gate, rp, sink, req)
	if err != nil {
		t.Fatal(err)
	}
	if !art.Corroborates || art.Verdict != authzdiff.VerdictCorroborates {
		t.Fatalf("expected corroborating verdict, got %q", art.Verdict)
	}
	if rp.calls != 2 {
		t.Fatalf("expected exactly two replays, got %d", rp.calls)
	}
	// The sink appended a corroboration line and left status/poe untouched.
	if sink.status != "unverified" || sink.poe != 1 {
		t.Fatalf("diff_identity must never upgrade status/poe, got %q/%d", sink.status, sink.poe)
	}
	if !strings.Contains(sink.note, "prior note") || !strings.Contains(sink.note, "corroborates") {
		t.Fatalf("expected appended corroboration, got %q", sink.note)
	}
	// No credential value may appear in the artifact, the persisted note or the trace.
	blob, _ := json.Marshal(art)
	for _, secret := range []string{
		req.IdentityA.SetHeaders[0].Value, req.IdentityB.SetHeaders[0].Value,
		"owner-pw-SECRET-aaaa", "other-pw-SECRET-bbbb", "captured-session-SECRET",
	} {
		if bytes.Contains(blob, []byte(secret)) {
			t.Fatalf("artifact leaked a credential %q:\n%s", secret, blob)
		}
		if strings.Contains(sink.note, secret) {
			t.Fatalf("persisted note leaked a credential %q: %s", secret, sink.note)
		}
		if strings.Contains(logbuf.String(), secret) {
			t.Fatalf("trace leaked a credential %q:\n%s", secret, logbuf.String())
		}
	}
	// The artifact still records WHICH header each identity authenticated with (name only).
	if len(art.IdentityA.AuthHeaders) == 0 || art.IdentityA.AuthHeaders[0] != "Authorization" {
		t.Fatalf("expected the identity to record its auth header name, got %+v", art.IdentityA.AuthHeaders)
	}
}

func TestDiffIdentityWiringGateRefusalDoesNotDial(t *testing.T) {
	rp, req := diffTestInputs(t)
	gate := &fakeGate{deny: true}
	sink := &noteSink{status: "unverified"}

	_, err := authzdiff.Verify(context.Background(), gate, rp, sink, req)
	if err == nil {
		t.Fatal("expected a gate-refusal error")
	}
	if rp.calls != 0 {
		t.Fatalf("a refused target must never be replayed, got %d replays", rp.calls)
	}
	if sink.note != "" {
		t.Fatalf("a refused diff must not append anything, got %q", sink.note)
	}
	// The refusal must not leak the captured request path (it can embed an id).
	if strings.Contains(err.Error(), "/orders/123") {
		t.Fatalf("gate-refusal error leaked the request path: %v", err)
	}
}
