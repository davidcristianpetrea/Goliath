package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/authzdiff"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

// diff_identity wires the I-18 authorization-diff primitive (authzdiff/) into the
// retest flow as an agent tool, the same surface the vulnerability-retest agent
// already uses for get_finding_retest_context / record_finding_retest_result. It
// derives the finding from the server-owned retest conversation (tool arguments
// cannot redirect it to another finding), replays the finding's captured request
// under two task-credential identities through the recording proxy, and appends a
// redacted corroboration note to the finding's verification_note.
//
// The shared runtime deps come straight from the retester's own plumbing: the
// ambient target scope the conversation runs under (intercept.WithTargetScope in
// runConversationTurn), the process-wide recording proxy (Manager.Traffic) and
// the finding store (Manager.pg). diff_identity NEVER opens an approval, NEVER
// dials an unpinned/out-of-scope target, NEVER auto-submits and NEVER upgrades
// verification_status — the authzdiff adapters enforce each of these.

// maxCapturedReplayBody bounds how much of a captured request body diff_identity
// reads back to replay, mirroring the JSON body caps elsewhere in the server.
const maxCapturedReplayBody = 1 << 20 // 1 MiB

func (s *Server) toolDiffIdentity() actool.CoreTool {
	return wrTool("diff_identity",
		"Corroborate an access-control / IDOR (broken object-level authorization) finding by replaying its captured request under TWO identities and comparing what each receives — the proof for this class is intrinsically a comparison, not a single capture. Only usable inside a vulnerability-retest session: the finding is taken from the current retest, not from any argument. identity_a is the credential expected to be authorized for the resource; identity_b is the SECOND identity (another account that should NOT reach it, or \"anonymous\"). Each identity is a task-credential id from this task's sealed vault (see list_task_credentials), applied as HTTP Basic auth; no secondary credential is ever accepted inline, persisted or logged. The finding is CORROBORATED when identity_b obtains the same successful protected resource as identity_a (B reached A's resource — a real IDOR); it is REFUTED (likely false positive) when identity_b is denied or receives a materially different result (access control is working); and INCONCLUSIVE when there is nothing to compare (identity_a itself did not obtain the resource, or a decisive body is empty). Only safe GET/HEAD requests are replayed by default — a state-changing method (POST/PUT/PATCH/DELETE) is refused unless allow_unsafe_method is set, because the request is replayed once per identity. The replay goes through the recording proxy and ONLY after the target gate approves the URL — an out-of-scope or not-yet-pinned target is refused (pin it first, then re-run); nothing is dialed on refusal. The redacted L3 result is appended to the finding's verification_note as corroboration or a refutation/likely-false-positive signal; it NEVER auto-submits and NEVER marks the finding verified.",
		objSchema(map[string]any{
			"identity_a": strParam("task-credential id for the primary (expected-authorized) identity"),
			"identity_b": strParam("task-credential id for the second identity, or \"anonymous\" for the authenticated-vs-anonymous case"),
			"binding_id": strParam("optional: which bound captured exchange to replay (from get_finding_traffic); omit to use the finding's first bound request"),
			"allow_unsafe_method": map[string]any{
				"type":        "boolean",
				"description": "optional operator opt-in: replay a non-safe method (POST/PUT/PATCH/DELETE). diff_identity replays the captured request once per identity, so a state-changing method is refused by default (it would change target state twice); set true ONLY if this request is known to be side-effect free",
			},
		}, "identity_a", "identity_b"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IdentityA         string `json:"identity_a"`
				IdentityB         string `json:"identity_b"`
				BindingID         string `json:"binding_id"`
				AllowUnsafeMethod bool   `json:"allow_unsafe_method"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}

			// Finding comes from the server-owned retest conversation, exactly like
			// get_finding_retest_context — an argument cannot redirect it.
			rt, err := s.m.pg.FindingRetestForConversation(ctx, intercept.ConvIDFromContext(ctx))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if rt == nil {
				return actool.Errorf("the current session is not associated with a retest record; start a retest from the finding details"), nil
			}
			f, err := s.m.pg.GetFinding(rt.FindingID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if f == nil {
				return actool.Errorf("finding not found"), nil
			}
			if f.TaskID == nil {
				return actool.Errorf("this finding has no owning task; diff_identity needs the task's credential vault and target scope"), nil
			}

			// Identities: two records from the sealed task-credential vault, applied as
			// HTTP Basic auth. No raw secondary credential is accepted inline.
			creds, err := s.m.pg.TaskCredentials(*f.TaskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			idA, err := authzdiffIdentity(creds, a.IdentityA, authzdiff.IdentityPrimary)
			if err != nil {
				return actool.Errorf("identity_a: " + err.Error()), nil
			}
			idB, err := authzdiffIdentity(creds, a.IdentityB, authzdiff.IdentitySecondary)
			if err != nil {
				return actool.Errorf("identity_b: " + err.Error()), nil
			}

			// Captured request from the finding's bound evidence.
			captured, err := s.capturedRequestForDiff(ctx, rt.FindingID, strings.TrimSpace(a.BindingID))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}

			// Target gate: the ambient conversation scope the retest agent already runs
			// under, with WaitBound forced to 0 so an unpinned target is refused
			// immediately rather than opening an approval or waiting.
			scope, ok := intercept.TargetScopeFromContext(ctx)
			if !ok {
				return actool.Errorf("no target scope on this session; diff_identity must run inside a gated retest session"), nil
			}
			scope.WaitBound = 0

			art, err := authzdiff.Verify(ctx,
				authzdiff.TargetGate{Interceptor: s.m.interceptor, Scope: scope},
				authzdiff.ProxyReplayer{Traffic: s.m.Traffic()},
				authzdiff.VerificationNoteSink{DB: s.m.pg},
				authzdiff.Request{
					FindingID:         rt.FindingID,
					Captured:          captured,
					IdentityA:         idA,
					IdentityB:         idB,
					AllowUnsafeMethod: a.AllowUnsafeMethod,
				})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			// The artifact is already redacted of every secret; return it as-is plus a
			// reminder that this is corroboration only, not a verified verdict.
			return jsonResult(map[string]any{
				"artifact": art,
				"note":     "corroboration appended to verification_note; verification_status is unchanged — diff_identity never marks a finding verified",
			})
		})
}

// authzdiffIdentity builds one authzdiff.Identity from a credential selector. The
// selector is either "anonymous" (strip the captured auth, carry no credential)
// or a task-credential id (applied as HTTP Basic auth; the captured session is
// stripped so only this identity authenticates). The derived Basic value is a
// sensitive Authorization header, so authzdiff scrubs it from every artifact,
// field diff and trace — it is never persisted or logged.
func authzdiffIdentity(creds []db.TaskCredential, sel string, class authzdiff.IdentityClass) (authzdiff.Identity, error) {
	sel = strings.TrimSpace(sel)
	if sel == "" {
		return authzdiff.Identity{}, errors.New("a task-credential id or \"anonymous\" is required")
	}
	if strings.EqualFold(sel, "anonymous") {
		// Authenticated-vs-anonymous: strip the captured request's own auth so the
		// replay carries no credential at all.
		return authzdiff.Identity{Class: authzdiff.IdentityAnonymous, StripHeaders: []string{"Authorization", "Cookie"}}, nil
	}
	id, err := strconv.ParseInt(sel, 10, 64)
	if err != nil {
		return authzdiff.Identity{}, fmt.Errorf("%q is not a task-credential id or \"anonymous\"", sel)
	}
	for _, c := range creds {
		if c.ID != id {
			continue
		}
		if strings.TrimSpace(c.Password) == "" {
			return authzdiff.Identity{}, fmt.Errorf("credential %d has no password recorded; cannot derive an identity", id)
		}
		basic := "Basic " + base64.StdEncoding.EncodeToString([]byte(c.Username+":"+c.Password))
		// Set this identity's Authorization (replacing the captured one) and strip the
		// captured Cookie, so only these vault credentials authenticate the replay.
		return authzdiff.Identity{
			Class:        class,
			SetHeaders:   []authzdiff.Header{{Name: "Authorization", Value: basic}},
			StripHeaders: []string{"Cookie"},
		}, nil
	}
	return authzdiff.Identity{}, fmt.Errorf("no task credential with id %d in this finding's task vault", id)
}

// capturedRequestForDiff builds the authzdiff.CapturedRequest from a finding's
// bound traffic: the chosen binding (by id, else the first), parsing the stored
// request head for method/URL/headers and reading back the stored request body.
func (s *Server) capturedRequestForDiff(ctx context.Context, findingID int64, bindingID string) (authzdiff.CapturedRequest, error) {
	ft, err := s.m.pg.GetFindingTraffic(ctx, findingID)
	if err != nil {
		return authzdiff.CapturedRequest{}, err
	}
	if ft == nil || len(ft.Bindings) == 0 {
		return authzdiff.CapturedRequest{}, errors.New("this finding has no captured request bound; bind the captured exchange (get_finding_traffic) before running an authz-diff")
	}
	var chosen *db.FindingTrafficBinding
	if bindingID != "" {
		bid, perr := strconv.ParseInt(bindingID, 10, 64)
		if perr != nil {
			return authzdiff.CapturedRequest{}, fmt.Errorf("invalid binding_id %q", bindingID)
		}
		for i := range ft.Bindings {
			if ft.Bindings[i].ID == bid {
				chosen = &ft.Bindings[i]
				break
			}
		}
		if chosen == nil {
			return authzdiff.CapturedRequest{}, fmt.Errorf("binding %d is not bound to this finding", bid)
		}
	} else {
		chosen = &ft.Bindings[0]
	}

	snap := chosen.Snapshot
	method := strings.ToUpper(strings.TrimSpace(snap.Method))
	rawURL := strings.TrimSpace(snap.URL)
	if method == "" || rawURL == "" {
		return authzdiff.CapturedRequest{}, errors.New("the captured exchange has no method/URL to replay (non-HTTP evidence cannot be authz-diffed)")
	}

	var body []byte
	if snap.ReqLen > 0 && snap.ReqHash != "" {
		body, err = readCapturedBody(s.evidenceStore(), snap)
		if err != nil {
			return authzdiff.CapturedRequest{}, err
		}
	}
	return authzdiff.CapturedRequest{
		Method:  method,
		URL:     rawURL,
		Headers: parseStoredReqHeaders(snap.ReqHead),
		Body:    body,
	}, nil
}

// readCapturedBody reads back the stored request body (bounded), without holding
// the evidence lock (OpenBody is safe outside it).
func readCapturedBody(store *evidence.Store, snap db.TrafficEvidenceSnapshot) ([]byte, error) {
	f, length, err := store.OpenBody(snap, "request")
	if err != nil {
		return nil, fmt.Errorf("open captured request body: %w", err)
	}
	defer f.Close()
	if length > maxCapturedReplayBody {
		length = maxCapturedReplayBody
	}
	body, err := io.ReadAll(io.LimitReader(f, length))
	if err != nil {
		return nil, fmt.Errorf("read captured request body: %w", err)
	}
	return body, nil
}

// parseStoredReqHeaders parses the header lines of a stored request head
// ("METHOD path HTTP/x\nName: Value\n…"): the first line is the request line, the
// rest are headers. Order and duplicates are preserved, matching how the proxy
// replays them.
func parseStoredReqHeaders(raw string) []authzdiff.Header {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	if len(lines) <= 1 {
		return nil
	}
	var out []authzdiff.Header
	for _, line := range lines[1:] {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		name := strings.TrimSpace(line[:colon])
		if name == "" {
			continue
		}
		out = append(out, authzdiff.Header{Name: name, Value: strings.TrimSpace(line[colon+1:])})
	}
	return out
}
