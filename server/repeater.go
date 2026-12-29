package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/authzdiff"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

// http_repeater is a Burp-style Repeater exposed as an agent tool: it loads a
// previously-captured request by its traffic id, applies the caller's tamper
// overrides (method / path / query / headers / body), resends ONE request, and
// captures the response as evidence — the confirm-by-replay loop for app-testing
// (reflection/boolean diffing, payload iteration).
//
// SAFETY — the replay rides Goliath's EXISTING gates, it opens no bypass:
//   - Target/scope gate: the resolved URL is checked through intercept.CheckTargets
//     via authzdiff.TargetGate (WaitBound forced to 0) BEFORE anything is sent.
//     An out-of-scope, block-ruled or not-yet-pinned host is refused and NOTHING
//     is dialed — exactly as WebFetch, the http tool and diff_identity are gated.
//   - Egress/recording: the send goes through traffic.Replay, i.e. the local
//     recording proxy (whose own dialer is the globally gated interceptor dialer),
//     so the exchange is captured into the traffic/evidence store and is
//     searchable like any other captured traffic. No raw socket, no bare
//     http.Client, no path around the proxy.
//
// It submits nothing and discloses nothing: a replayed response is evidence. One
// request per call — there is no batch/flooding helper.
//
// Provenance: the "load a captured request and replay it under caller overrides"
// shape and the valid-UTF-8 response preview are adapted from the Repeater in the
// AGPL-3.0 ARTEX fork failsafe-security/artex (server/repeater.go). That fork
// sends through a bare http.Client guarded only by an ad-hoc local-address
// blocklist; this reimplementation drops that network path entirely and routes
// every send through Goliath's target gate + recording proxy instead. See
// CHANGELOG (Unreleased) for the AGPL attribution.

const (
	// repeaterMaxReplayBody bounds how much of a captured request/response body
	// the Repeater reads back, mirroring the JSON body caps elsewhere.
	repeaterMaxReplayBody = 1 << 20 // 1 MiB
	// repeaterPreviewBytes bounds the response body preview returned to the model
	// (the full exchange is recorded; read it with traffic_get for more).
	repeaterPreviewBytes = 16 << 10 // 16 KiB
)

// repeaterGate decides whether the resolved URL may be reached; the production
// implementation is authzdiff.TargetGate over the task's scope.
type repeaterGate interface {
	Allow(ctx context.Context, rawURL string) error
}

// repeaterSender resends one request through the recording proxy and returns the
// captured response; the production implementation wraps traffic.Replay. It
// never records anything itself — the proxy's sink does.
type repeaterSender interface {
	Send(ctx context.Context, method, rawURL string, headers []traffic.ReplayHeader, body []byte) (repeaterResponse, error)
}

type repeaterResponse struct {
	Status     int
	Headers    []traffic.ReplayHeader
	Body       []byte
	Truncated  bool
	Recorded   bool
	DurationMS int64
}

// repeaterOverrides is the tamper step: every field is optional, and an omitted
// field keeps the captured request's value.
type repeaterOverrides struct {
	Method        string            `json:"method"`
	URL           string            `json:"url"`
	Path          string            `json:"path"`
	Query         *string           `json:"query"`
	SetHeaders    map[string]string `json:"set_headers"`
	RemoveHeaders []string          `json:"remove_headers"`
	Body          *string           `json:"body"`
	BodyBase64    bool              `json:"body_base64"`
}

// buildTampered applies the overrides to a captured request and returns the
// request to send. It is pure (no I/O): the gate and the send happen afterwards.
func buildTampered(src traffic.CapturedRequest, ov repeaterOverrides) (method, rawURL string, headers []traffic.ReplayHeader, body []byte, err error) {
	method = src.Method
	if m := strings.TrimSpace(ov.Method); m != "" {
		method = strings.ToUpper(m)
	}

	base := src.URL
	if u := strings.TrimSpace(ov.URL); u != "" {
		base = u
	}
	rawURL, err = applyURLComponents(base, ov.Path, ov.Query)
	if err != nil {
		return "", "", nil, nil, err
	}

	headers = mergeHeaders(src.Headers, ov.SetHeaders, ov.RemoveHeaders)

	body = src.Body
	if ov.Body != nil {
		if ov.BodyBase64 {
			decoded, derr := base64.StdEncoding.DecodeString(*ov.Body)
			if derr != nil {
				return "", "", nil, nil, fmt.Errorf("body is not valid base64: %w", derr)
			}
			body = decoded
		} else {
			body = []byte(*ov.Body)
		}
	}
	return method, rawURL, headers, body, nil
}

// applyURLComponents rebuilds base with an optional path and/or query override,
// preserving the rest of the URL. The result must be an absolute http/https URL.
func applyURLComponents(base, path string, query *string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(base))
	if err != nil {
		return "", fmt.Errorf("url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("url must be an absolute http or https URL")
	}
	if u.Host == "" {
		return "", fmt.Errorf("url has no host")
	}
	if p := strings.TrimSpace(path); p != "" {
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		// Parse the path (with any inline query) so percent-encoding is handled
		// the same way net/url handles the captured path.
		ref, rerr := url.Parse(p)
		if rerr != nil {
			return "", fmt.Errorf("path: %w", rerr)
		}
		u.Path = ref.Path
		u.RawPath = ref.RawPath
		if query == nil {
			u.RawQuery = ref.RawQuery
			u.ForceQuery = ref.ForceQuery
		}
	}
	if query != nil {
		u.RawQuery = strings.TrimPrefix(strings.TrimSpace(*query), "?")
		u.ForceQuery = false
	}
	u.Fragment, u.RawFragment = "", ""
	return u.String(), nil
}

// mergeHeaders takes the captured headers, drops the ones named in remove (and
// any the caller re-sets), and appends the set headers. Case-insensitive on name.
func mergeHeaders(captured []traffic.ReplayHeader, set map[string]string, remove []string) []traffic.ReplayHeader {
	drop := map[string]bool{}
	for _, name := range remove {
		drop[strings.ToLower(strings.TrimSpace(name))] = true
	}
	for name := range set {
		drop[strings.ToLower(strings.TrimSpace(name))] = true
	}
	out := make([]traffic.ReplayHeader, 0, len(captured)+len(set))
	for _, h := range captured {
		name := strings.TrimSpace(h.Name)
		// Host is driven by the URL; carrying a captured Host would make Replay
		// reject the send when a url/path override changes the host.
		if strings.EqualFold(name, "Host") || drop[strings.ToLower(name)] {
			continue
		}
		out = append(out, h)
	}
	for name, value := range set {
		name = strings.TrimSpace(name)
		if name == "" || strings.EqualFold(name, "Host") {
			// Host is driven by the URL; Replay rejects a divergent Host header.
			continue
		}
		out = append(out, traffic.ReplayHeader{Name: name, Value: value})
	}
	return out
}

// repeaterResult is the tool's JSON return.
type repeaterResult struct {
	Request  map[string]any `json:"request"`
	Response map[string]any `json:"response"`
	Baseline map[string]any `json:"baseline"`
	Diff     map[string]any `json:"diff"`
	Note     string         `json:"note"`
}

// runRepeater is the gated replay: gate the resolved URL, send one request, and
// diff the response against the baseline. It never sends when the gate refuses.
func runRepeater(ctx context.Context, gate repeaterGate, sender repeaterSender, src traffic.CapturedRequest, baseline traffic.CapturedRequest, ov repeaterOverrides) (repeaterResult, error) {
	method, rawURL, headers, body, err := buildTampered(src, ov)
	if err != nil {
		return repeaterResult{}, err
	}

	// Scope/target gate FIRST — nothing is dialed on refusal.
	if err := gate.Allow(ctx, rawURL); err != nil {
		return repeaterResult{}, fmt.Errorf("target gate refused the replay: %w", err)
	}

	resp, err := sender.Send(ctx, method, rawURL, headers, body)
	if err != nil {
		return repeaterResult{}, err
	}

	preview, truncated := bodyPreview(resp.Body, repeaterPreviewBytes)
	respHeaders := map[string]string{}
	for _, h := range resp.Headers {
		if _, ok := respHeaders[h.Name]; !ok {
			respHeaders[h.Name] = h.Value
		}
	}
	res := repeaterResult{
		Request: map[string]any{
			"method": method, "url": rawURL, "header_count": len(headers), "body_bytes": len(body),
		},
		Response: map[string]any{
			"status": resp.Status, "headers": respHeaders,
			"body_preview": preview, "body_bytes": len(resp.Body),
			"body_preview_truncated": truncated || resp.Truncated,
			"duration_ms":            resp.DurationMS,
			"recorded":               resp.Recorded,
		},
		Baseline: map[string]any{
			"source_id": baseline.ID, "status": baseline.RespStatus, "body_bytes": baseline.RespLen,
		},
		Diff: map[string]any{
			"status_changed": baseline.RespStatus != 0 && baseline.RespStatus != resp.Status,
			"length_delta":   len(resp.Body) - baseline.RespLen,
			"body_changed":   !bytesEqualNormalized(resp.Body, baseline.RespBody),
		},
		Note: "evidence only: this replay is recorded for search and never submits or discloses anything. One request per call.",
	}
	if !resp.Recorded {
		res.Note = "this https host is tunneled without interception, so the replay was NOT recorded (passthrough); " + res.Note
	}
	return res, nil
}

// bodyPreview returns a bounded, valid-UTF-8 preview so a binary response cannot
// inject control bytes into the JSON/model view (adapted from the fork's
// repeaterBodyText). The second result reports truncation.
func bodyPreview(data []byte, max int) (string, bool) {
	truncated := false
	if len(data) > max {
		data = data[:max]
		truncated = true
	}
	if utf8.Valid(data) && !strings.ContainsRune(string(data), 0) {
		return string(data), truncated
	}
	cleaned := strings.Map(func(r rune) rune {
		if r == utf8.RuneError || r == 0 {
			return '\uFFFD'
		}
		return r
	}, string(data))
	return cleaned, truncated
}

func bytesEqualNormalized(a, b []byte) bool {
	return string(a) == string(b)
}

// proxyRepeaterSender is the production sender: it resends through the recording
// proxy with traffic.Replay, so the exchange is captured like any other traffic.
type proxyRepeaterSender struct{ tr *traffic.Traffic }

func (p proxyRepeaterSender) Send(ctx context.Context, method, rawURL string, headers []traffic.ReplayHeader, body []byte) (repeaterResponse, error) {
	if p.tr == nil {
		return repeaterResponse{}, fmt.Errorf("traffic capture is disabled; the Repeater replays through the recording proxy")
	}
	res, err := p.tr.Replay(ctx, traffic.ReplayRequest{Method: method, URL: rawURL, Headers: headers, Body: body})
	if err != nil {
		return repeaterResponse{}, err
	}
	return repeaterResponse{
		Status:     res.Status,
		Headers:    res.Headers,
		Body:       responseBodyFromReplayRaw(res.Raw),
		Truncated:  res.Truncated,
		Recorded:   res.Recorded,
		DurationMS: res.DurationMS,
	}, nil
}

// responseBodyFromReplayRaw extracts the body from traffic.ReplayResult.Raw,
// whose format is "<proto> <status>\n<header lines>\n<body>" (the first blank
// line separates headers from body; header values cannot contain a line break).
func responseBodyFromReplayRaw(raw string) []byte {
	if i := strings.Index(raw, "\n\n"); i >= 0 {
		return []byte(raw[i+2:])
	}
	return nil
}

func (s *Server) toolRepeater() actool.CoreTool {
	return wrTool("http_repeater",
		"Burp-style Repeater: replay a previously-CAPTURED request with your tamper edits and capture the response as evidence — the confirm-by-replay loop for app-testing (reflection/boolean diffing, SSTI eval-vs-literal, open-redirect destination control, path-traversal, CORS/header probes, payload iteration). request_id is a captured traffic id from traffic_search; load it with traffic_get first to see what you are editing. Every override is optional and defaults to the captured value: method, url (full in-scope replacement), path, query, set_headers (object name→value), remove_headers (array of names), body (with body_base64 for binary). The response is diffed against a baseline (the source's own recorded response, or baseline_id) and returned with status/length/body-changed deltas and a bounded response preview; for boolean/reflection confirmation, replay the untampered request once to record a fresh baseline, then replay the tampered one and read the diff. SAFETY: the replay goes ONLY after the target gate approves the resolved URL (an out-of-scope or not-yet-pinned host is refused and nothing is sent — pin it first) and ONLY through the recording proxy, so the exchange is searchable evidence like any captured traffic. It replays exactly ONE request per call, never auto-submits and never discloses anything; a state-changing method (POST/PUT/PATCH/DELETE) resends the captured side effect, so only use it on requests you are authorized to repeat.",
		objSchema(map[string]any{
			"request_id":     strParam("captured traffic exchange id to start from (from traffic_search / traffic_get)"),
			"method":         strParam("optional: override the HTTP method (GET/POST/…)"),
			"url":            strParam("optional: full replacement URL; must be an in-scope absolute http/https URL"),
			"path":           strParam("optional: replace only the URL path (keeps scheme/host)"),
			"query":          strParam("optional: replace the URL query string (without the leading '?'; empty string clears it)"),
			"set_headers":    map[string]any{"type": "object", "description": "optional: request headers to set/replace (name→value); Host is ignored (driven by the URL)", "additionalProperties": map[string]any{"type": "string"}},
			"remove_headers": map[string]any{"type": "array", "description": "optional: request header names to remove before replay", "items": map[string]any{"type": "string"}},
			"body":           strParam("optional: replacement request body (UTF-8 text unless body_base64 is set)"),
			"body_base64":    map[string]any{"type": "boolean", "description": "optional: decode body as base64 for binary/control-byte payloads"},
			"baseline_id":    strParam("optional: a different captured exchange id whose recorded response is the diff baseline (default: request_id)"),
		}, "request_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				RequestID  string `json:"request_id"`
				BaselineID string `json:"baseline_id"`
				repeaterOverrides
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if strings.TrimSpace(a.RequestID) == "" {
				return actool.Errorf("request_id is required"), nil
			}

			tr := s.m.Traffic()
			if tr == nil {
				return actool.Errorf("traffic capture is disabled; the Repeater replays through the recording proxy"), nil
			}
			src, err := tr.CapturedForReplay(a.RequestID, repeaterMaxReplayBody)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			baseline := src
			if bid := strings.TrimSpace(a.BaselineID); bid != "" && bid != a.RequestID {
				baseline, err = tr.CapturedForReplay(bid, repeaterMaxReplayBody)
				if err != nil {
					return actool.Errorf("baseline_id: " + err.Error()), nil
				}
			}

			// The task's ambient target scope, with the wait bound forced to 0 so an
			// unpinned target is refused at once rather than opening an approval.
			scope, ok := intercept.TargetScopeFromContext(ctx)
			if !ok {
				return actool.Errorf("no target scope on this session; the Repeater must run inside a gated task session"), nil
			}
			scope.WaitBound = 0

			res, err := runRepeater(ctx,
				authzdiff.TargetGate{Interceptor: s.m.interceptor, Scope: scope},
				proxyRepeaterSender{tr: tr},
				src, baseline, a.repeaterOverrides)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(res)
		})
}

// repeaterTools is the host-tool provider for the Repeater. Seeded and bound to
// the executor agents (worker/pentest) like the other active HTTP tools.
func (s *Server) repeaterTools() []actool.CoreTool {
	return []actool.CoreTool{s.toolRepeater()}
}

// seedRepeaterTool seeds http_repeater into the tools table bound to the executor
// agents (worker/pentest) that run app-testing engagements, first-insert only and
// idempotent via a settings flag — so a later operator edit/unbind survives
// restarts and no DB migration is needed.
func (s *Server) seedRepeaterTool() {
	agents := json.RawMessage(`["worker","pentest"]`)
	for _, t := range s.repeaterTools() {
		schema, _ := json.Marshal(t.InputSchema())
		_ = s.m.PG().SeedTool(t.Name(), t.Description(), schema, agents)
	}
	const flag = "repeater_tool_bindings_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	// Backfill the binding on DBs where the row was seeded before (SeedTool is
	// first-insert only, so a re-seed never rebinds an existing row).
	for _, agentKey := range []string{"worker", "pentest"} {
		if err := s.m.pg.AddAgentToToolBinding(agentKey, []string{"http_repeater"}); err != nil {
			log.Printf("[%s] http_repeater default binding failed: %v", agentKey, err)
			return // flag not set; retried on next startup
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
}
