package intercept

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"
)

// StatefulTargetGuard enforces two per-(task, host) safety invariants on
// stateful targets, completely independent of the MITM traffic store:
//  1. Pre-mutation baseline gate: any mutating HTTP call is refused until at
//     least one read-only GET/HEAD call to that task+host has completed.
//  2. Mutation lease: only one intent per task may hold the mutation lease for
//     a given host at a time; read-only calls remain parallel.
type StatefulTargetGuard struct {
	mu        sync.Mutex
	leases    map[string]int64 // taskID+"\x00"+host -> holding intentID
	baselines map[string]bool  // taskID+"\x00"+host -> true once read-only GET completed
}

func NewStatefulTargetGuard() *StatefulTargetGuard {
	return &StatefulTargetGuard{
		leases:    map[string]int64{},
		baselines: map[string]bool{},
	}
}

type statefulGuardKey struct{}
type statefulActorKey struct{}

// StatefulActor identifies the task and intent executing a tool call.
type StatefulActor struct {
	TaskID   string
	IntentID int64
}

func WithStatefulGuard(ctx context.Context, g *StatefulTargetGuard) context.Context {
	if g == nil {
		return ctx
	}
	return context.WithValue(ctx, statefulGuardKey{}, g)
}

func StatefulGuardFromContext(ctx context.Context) *StatefulTargetGuard {
	g, _ := ctx.Value(statefulGuardKey{}).(*StatefulTargetGuard)
	return g
}

func WithStatefulActor(ctx context.Context, taskID string, intentID int64) context.Context {
	return context.WithValue(ctx, statefulActorKey{}, StatefulActor{TaskID: taskID, IntentID: intentID})
}

func StatefulActorFromContext(ctx context.Context) (StatefulActor, bool) {
	a, ok := ctx.Value(statefulActorKey{}).(StatefulActor)
	return a, ok && a.TaskID != ""
}

func canonicalGuardKey(taskID, host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimSuffix(h, ".")
	return taskID + "\x00" + h
}

// RecordBaseline records that a read-only baseline request succeeded for host
// in taskID.
func (g *StatefulTargetGuard) RecordBaseline(taskID, host string) {
	if g == nil || taskID == "" || strings.TrimSpace(host) == "" {
		return
	}
	g.mu.Lock()
	g.baselines[canonicalGuardKey(taskID, host)] = true
	g.mu.Unlock()
}

// HasBaseline reports whether a read-only baseline has been recorded for host
// in taskID.
func (g *StatefulTargetGuard) HasBaseline(taskID, host string) bool {
	if g == nil || taskID == "" || strings.TrimSpace(host) == "" {
		return false
	}
	g.mu.Lock()
	ok := g.baselines[canonicalGuardKey(taskID, host)]
	g.mu.Unlock()
	return ok
}

// AcquireMutationLease acquires the per-(taskID, host) mutation lease for
// intentID (re-entrant for the same intentID). Returns false and the holding
// intentID if another intent currently holds the lease.
func (g *StatefulTargetGuard) AcquireMutationLease(taskID, host string, intentID int64) (bool, int64) {
	if g == nil || taskID == "" || strings.TrimSpace(host) == "" || intentID <= 0 {
		return true, 0
	}
	key := canonicalGuardKey(taskID, host)
	g.mu.Lock()
	defer g.mu.Unlock()
	if holder, ok := g.leases[key]; ok && holder != 0 && holder != intentID {
		return false, holder
	}
	g.leases[key] = intentID
	return true, intentID
}

// ReleaseIntent releases all mutation leases held by (taskID, intentID).
func (g *StatefulTargetGuard) ReleaseIntent(taskID string, intentID int64) {
	if g == nil || taskID == "" || intentID <= 0 {
		return
	}
	prefix := taskID + "\x00"
	g.mu.Lock()
	for k, holder := range g.leases {
		if strings.HasPrefix(k, prefix) && holder == intentID {
			delete(g.leases, k)
		}
	}
	g.mu.Unlock()
}

// ClearTask drops every baseline and mutation lease of taskID. Called when the task is
// torn down; a task that comes back (archive restore) must take a new baseline.
func (g *StatefulTargetGuard) ClearTask(taskID string) {
	if g == nil || taskID == "" {
		return
	}
	prefix := taskID + "\x00"
	g.mu.Lock()
	defer g.mu.Unlock()
	for k := range g.baselines {
		if strings.HasPrefix(k, prefix) {
			delete(g.baselines, k)
		}
	}
	for k := range g.leases {
		if strings.HasPrefix(k, prefix) {
			delete(g.leases, k)
		}
	}
}

var (
	mutatingMethodFlagRe = regexp.MustCompile(`(?i)(?:^|\s)(?:-X|--request)\s*=*\s*["']?(POST|PUT|PATCH|DELETE)\b`)
	mutatingBodyFlagRe   = regexp.MustCompile(`(?i)(?:^|\s)(?:-d|--data|--data-raw|--data-binary|--data-urlencode|-F|--form)(?:\s|=)`)
	// wget/wget2 mutation forms, which the curl-only matchers above miss:
	// --method=POST|PUT|PATCH|DELETE (space or '=' separated) and the body flags
	// --post-data/--post-file (wget) and --body-data/--body-file (wget2). A body read
	// from --post-file/--body-file is a source the classifier can't inspect, so the
	// flag's presence alone classifies the call as mutating (fail-closed).
	mutatingWgetMethodRe = regexp.MustCompile(`(?i)(?:^|\s)--method(?:\s*=\s*|\s+)["']?(POST|PUT|PATCH|DELETE)\b`)
	mutatingWgetBodyRe   = regexp.MustCompile(`(?i)(?:^|\s)--(?:post-data|post-file|body-data|body-file)(?:\s|=)`)
	// A raw HTTP request literal (e.g. a request piped to nc / openssl s_client).
	// Anchored loosely — the method line is usually inside a quoted printf/echo
	// argument, not at the true start of the command — and over-matching is the safe
	// side here. The HTTP/ version token keeps it from firing on ordinary prose.
	rawHTTPRequestRe     = regexp.MustCompile(`(?i)(?:^|["'\s])(?:POST|PUT|PATCH|DELETE)\s+\S+\s+HTTP/`)
	mutatingScriptCallRe = regexp.MustCompile(`(?i)(?:\.(?:post|put|patch|delete)\s*\(|http\.Post|method\s*[=:]\s*["'](?:POST|PUT|PATCH|DELETE)["']|urlopen\s*\([^)]*data\s*=)`)
	scriptURLRe          = regexp.MustCompile(`(?i)https?://[^\s"'<>\\)\]]+`)
)

func isMutatingHTTPMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	default:
		return false
	}
}

// ClassifyHTTPAction extracts target hosts and classifies an action across
// WebFetch, Bash/shell tools, and custom tools (including runScriptTool). It
// returns whether the action performs a mutating HTTP request and whether it
// issues an HTTP request at all (a captured GET vs merely naming a URL). The
// request classification is argv-based for command-carrying tools, so combined
// or quoted curl flags, --json, uploads and line continuations are read
// correctly; the raw-text regex matchers remain as a fallback (script bodies,
// raw request literals, and commands that fail to parse).
func ClassifyHTTPAction(toolName string, input json.RawMessage, renderedText string, explicitMethod string) (hosts []string, mutating bool, requested bool) {
	seen := map[string]bool{}
	addHost := func(h string) {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if h == "" || seen[h] {
			return
		}
		seen[h] = true
		hosts = append(hosts, h)
	}

	if len(input) > 0 {
		for _, t := range ExtractTargets(toolName, input) {
			addHost(t.Host)
		}
	}
	if renderedText != "" {
		var l targetList
		l.scan(renderedText)
		for _, t := range l.targets {
			addHost(t.Host)
		}
		for _, raw := range scriptURLRe.FindAllString(renderedText, 16) {
			if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
				addHost(u.Hostname())
			}
		}
	}

	if explicitMethod != "" {
		// An explicit method (a custom HTTP tool declares one) is itself an HTTP
		// request.
		return hosts, isMutatingHTTPMethod(explicitMethod), true
	}

	if toolName == "WebFetch" {
		var in struct {
			Method string `json:"method"`
		}
		_ = json.Unmarshal(input, &in)
		return hosts, isMutatingHTTPMethod(in.Method), true
	}

	command, carries := toolCommand(toolName, input)
	if carries {
		if strings.TrimSpace(command) == "" && renderedText != "" {
			command = renderedText // the command may be supplied as rendered text
		}
		// A command-carrying tool issues a request only when its argv runs an
		// HTTP client; merely naming a URL (echo, grep, a filename) does not.
		argReq, argMut := commandHTTPClass(command)
		requested = argReq
		mutating = argMut
		text := command
		if text == "" {
			text = string(input)
		}
		switch {
		case !argReq:
			// No recognized client in the argv (a script body, a raw request
			// literal, or an unparsable command): fall back to the full raw-text
			// matchers.
			if regexMutating(text) {
				mutating = true
				requested = true
			}
		case !argMut:
			// argv recognized a read-only client (curl -G/-I, a plain GET). Its
			// verdict is authoritative over the coarse curl/wget flag regexes
			// (which would mis-fire on, e.g., "curl -G -d"); only a separate raw
			// request literal or script HTTP call argv cannot see can still bump
			// this to mutating.
			if rawHTTPRequestRe.MatchString(text) || mutatingScriptCallRe.MatchString(text) {
				mutating = true
			}
		}
		return hosts, mutating, requested
	}

	// Non command-carrying tool (custom tool, MCP, script tool): naming a target
	// is the request. Mutation is detected by the raw-text matchers.
	text := renderedText
	if text == "" && len(input) > 0 {
		text = string(input)
	}
	mutating = regexMutating(text)
	requested = len(hosts) > 0 || mutating
	return hosts, mutating, requested
}

// regexMutating reports whether text matches any raw-text mutating-request form
// (curl/wget flags, raw HTTP request literal, or a script HTTP client call).
func regexMutating(text string) bool {
	return mutatingMethodFlagRe.MatchString(text) ||
		mutatingBodyFlagRe.MatchString(text) ||
		mutatingWgetMethodRe.MatchString(text) ||
		mutatingWgetBodyRe.MatchString(text) ||
		rawHTTPRequestRe.MatchString(text) ||
		mutatingScriptCallRe.MatchString(text)
}

// CheckStatefulTool enforces the pre-mutation baseline gate and per-(task, host)
// mutation lease using the StatefulTargetGuard and StatefulActor on ctx.
func CheckStatefulTool(ctx context.Context, toolName string, input json.RawMessage, renderedText string, explicitMethod string) error {
	g := StatefulGuardFromContext(ctx)
	actor, ok := StatefulActorFromContext(ctx)
	if g == nil || !ok {
		return nil
	}
	hosts, mutating, _ := ClassifyHTTPAction(toolName, input, renderedText, explicitMethod)
	if !mutating {
		return nil
	}
	if len(hosts) == 0 {
		// A mutating request whose host could not be extracted is refused rather
		// than allowed by default: the baseline/lease invariants cannot be
		// enforced on an unknown host (H-4, fail-closed).
		return fmt.Errorf("mutating HTTP request with no resolvable host: refuse to mutate an unknown host; name the target host or URL explicitly in the call")
	}
	for _, h := range hosts {
		if !g.HasBaseline(actor.TaskID, h) {
			return fmt.Errorf("pre-mutation baseline required for host %s: perform a read-only GET baseline before mutating state", h)
		}
	}
	for _, h := range hosts {
		if acquired, holder := g.AcquireMutationLease(actor.TaskID, h, actor.IntentID); !acquired {
			return fmt.Errorf("mutation lease for host %s is held by intent #%d; retry after it finishes", h, holder)
		}
	}
	return nil
}

// RecordStatefulReadOnly records a baseline snapshot for each host touched by a
// completed non-mutating HTTP call.
func RecordStatefulReadOnly(ctx context.Context, toolName string, input json.RawMessage, renderedText string, explicitMethod string) {
	g := StatefulGuardFromContext(ctx)
	actor, ok := StatefulActorFromContext(ctx)
	if g == nil || !ok {
		return
	}
	hosts, mutating, requested := ClassifyHTTPAction(toolName, input, renderedText, explicitMethod)
	// Record a baseline only from a captured read-only request (an actual GET),
	// not merely because a URL was named (H-4): a bare mention would otherwise
	// unlock later mutations on that host.
	if mutating || !requested || len(hosts) == 0 {
		return
	}
	for _, h := range hosts {
		g.RecordBaseline(actor.TaskID, h)
	}
}
