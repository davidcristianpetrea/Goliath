package server

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/authzdiff"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// --- pure override/diff logic (no DB, no network) ---------------------------

func strptr(s string) *string { return &s }

func TestBuildTamperedAppliesOverrides(t *testing.T) {
	src := traffic.CapturedRequest{
		Method: "GET",
		URL:    "https://t1.example/api/item?id=1",
		Headers: []traffic.ReplayHeader{
			{Name: "Accept", Value: "application/json"},
			{Name: "X-Old", Value: "drop-me"},
			{Name: "Host", Value: "t1.example"},
		},
		Body: []byte("original"),
	}
	ov := repeaterOverrides{
		Method:        "post",
		Query:         strptr("id=2"),
		SetHeaders:    map[string]string{"X-New": "added", "Accept": "text/html"},
		RemoveHeaders: []string{"X-Old"},
		Body:          strptr("tampered"),
	}
	method, rawURL, headers, body, err := buildTampered(src, ov)
	if err != nil {
		t.Fatal(err)
	}
	if method != "POST" {
		t.Fatalf("method = %q, want POST", method)
	}
	if rawURL != "https://t1.example/api/item?id=2" {
		t.Fatalf("url = %q, want the query overridden", rawURL)
	}
	if string(body) != "tampered" {
		t.Fatalf("body = %q", body)
	}
	// X-Old removed; Host dropped (driven by URL); Accept replaced; X-New added.
	got := map[string]string{}
	for _, h := range headers {
		if strings.EqualFold(h.Name, "Host") {
			t.Fatalf("Host header must be dropped, Replay sets it from the URL")
		}
		got[h.Name] = h.Value
	}
	if _, ok := got["X-Old"]; ok {
		t.Fatalf("X-Old should have been removed: %+v", headers)
	}
	if got["X-New"] != "added" || got["Accept"] != "text/html" {
		t.Fatalf("set_headers not applied: %+v", headers)
	}
}

func TestBuildTamperedPathOverrideKeepsHost(t *testing.T) {
	src := traffic.CapturedRequest{Method: "GET", URL: "https://t1.example/old?x=1"}
	_, rawURL, _, _, err := buildTampered(src, repeaterOverrides{Path: "new/sub"})
	if err != nil {
		t.Fatal(err)
	}
	if rawURL != "https://t1.example/new/sub" {
		t.Fatalf("url = %q, want path replaced on the same host", rawURL)
	}
}

func TestBuildTamperedRejectsNonHTTPURL(t *testing.T) {
	src := traffic.CapturedRequest{Method: "GET", URL: "https://t1.example/"}
	if _, _, _, _, err := buildTampered(src, repeaterOverrides{URL: "ftp://t1.example/x"}); err == nil {
		t.Fatal("a non-http(s) override URL must be rejected")
	}
}

func TestBuildTamperedBase64Body(t *testing.T) {
	src := traffic.CapturedRequest{Method: "POST", URL: "https://t1.example/"}
	// base64 of the bytes 0x00 0x01 'A'
	_, _, _, body, err := buildTampered(src, repeaterOverrides{Body: strptr("AAFB"), BodyBase64: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(body) != 3 || body[0] != 0 || body[1] != 1 || body[2] != 'A' {
		t.Fatalf("base64 body not decoded: %v", body)
	}
}

// --- gate seam: the tool NEVER sends when the gate refuses ------------------

type stubGate struct{ deny bool }

func (g stubGate) Allow(_ context.Context, _ string) error {
	if g.deny {
		return fmt.Errorf("blocked (OUT_OF_SCOPE): not in scope")
	}
	return nil
}

type stubSender struct {
	called bool
	resp   repeaterResponse
}

func (s *stubSender) Send(_ context.Context, _, _ string, _ []traffic.ReplayHeader, _ []byte) (repeaterResponse, error) {
	s.called = true
	return s.resp, nil
}

func TestRunRepeaterGateRefusalSendsNothing(t *testing.T) {
	src := traffic.CapturedRequest{ID: "ex1", Method: "GET", URL: "https://attacker.example/", RespStatus: 200}
	sender := &stubSender{}
	_, err := runRepeater(context.Background(), stubGate{deny: true}, sender, src, src, repeaterOverrides{})
	if err == nil {
		t.Fatal("a gate refusal must return an error")
	}
	if !strings.Contains(err.Error(), "target gate refused") {
		t.Fatalf("error should name the gate refusal: %v", err)
	}
	if sender.called {
		t.Fatal("CRITICAL: the Repeater sent a request after the gate refused it")
	}
}

func TestRunRepeaterHappyPathDiffsBaseline(t *testing.T) {
	src := traffic.CapturedRequest{
		ID: "ex1", Method: "GET", URL: "https://t1.example/search?q=a",
		RespStatus: 200, RespBody: []byte("hello"), RespLen: 5,
	}
	sender := &stubSender{resp: repeaterResponse{
		Status: 200, Body: []byte("hello world"), Recorded: true, DurationMS: 7,
		Headers: []traffic.ReplayHeader{{Name: "Content-Type", Value: "text/plain"}},
	}}
	res, err := runRepeater(context.Background(), stubGate{}, sender, src, src, repeaterOverrides{Query: strptr("q=b")})
	if err != nil {
		t.Fatal(err)
	}
	if !sender.called {
		t.Fatal("the sender should run when the gate allows")
	}
	diff := res.Diff
	if diff["status_changed"] != false {
		t.Fatalf("status_changed = %v, want false", diff["status_changed"])
	}
	if diff["length_delta"].(int) != 6 {
		t.Fatalf("length_delta = %v, want 6", diff["length_delta"])
	}
	if diff["body_changed"] != true {
		t.Fatalf("body_changed = %v, want true", diff["body_changed"])
	}
	if res.Response["recorded"] != true {
		t.Fatalf("recorded = %v, want true", res.Response["recorded"])
	}
}

// --- REAL gate: an out-of-scope host is refused, an in-scope one passes ------

// TestRepeaterRealGateRefusesOutOfScope exercises the production gate
// (authzdiff.TargetGate over the task's real intercept scope) that the tool
// wires in: an out-of-scope target is refused and nothing is sent, while a
// pinned in-scope target passes the same gate. PG-gated (self-skips without
// ARTEX_PG_DSN); runs in CI.
func TestRepeaterRealGateRefusesOutOfScope(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})

	// The production gate the tool builds, wait bound 0 (an unpinned target is
	// refused at once rather than opening an approval).
	scope := task.targetScope(0)
	gate := authzdiff.TargetGate{Interceptor: g.m.interceptor, Scope: scope}
	ctx := context.Background()

	const inScopePort = 8099
	inScopeURL := fmt.Sprintf("http://127.0.0.1:%d/api", inScopePort)
	outOfScopeURL := "http://203.0.113.9:80/api" // TEST-NET-3, never pinned, never dialed

	// Out of scope with the gate on: refused.
	if err := gate.Allow(ctx, outOfScopeURL); err == nil {
		t.Fatal("the real gate must refuse an out-of-scope host")
	}

	// Drive the tool's core through the real gate with an out-of-scope override:
	// the gate refuses and the sender is never reached (nothing is sent).
	src := traffic.CapturedRequest{ID: "cap1", Method: "GET", URL: inScopeURL, RespStatus: 200}
	sender := &stubSender{}
	if _, err := runRepeater(ctx, gate, sender, src, src, repeaterOverrides{URL: outOfScopeURL}); err == nil {
		t.Fatal("runRepeater must refuse an out-of-scope override through the real gate")
	}
	if sender.called {
		t.Fatal("CRITICAL: a request was sent to an out-of-scope host through the real gate")
	}

	// Pin the in-scope target, then the SAME gate allows it.
	n, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.m.pg.Exec(`INSERT INTO target_pins(task_id, host, port, version, pinned_ips, status)
VALUES ($1, '127.0.0.1', $2, 1, '{127.0.0.1}', 'active')`, n, inScopePort); err != nil {
		t.Fatal(err)
	}
	if err := gate.Allow(ctx, inScopeURL); err != nil {
		t.Fatalf("the real gate must allow a pinned in-scope host, got %v", err)
	}
}
