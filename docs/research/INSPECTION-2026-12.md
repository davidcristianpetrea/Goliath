# Full-codebase soundness inspection (2026-12-24)

Read-only audit of `main` at `ce79b83`. No source was changed. Issues already tracked
or fixed (I-1..I-23, RDY-1/2, FP-1, OBS-1, PF-1..PF-5) are not repeated; where a new
finding extends one of them, it says so. Hosts are `example.com` only.

Confidence labels:

- **confirmed (test)**: reproduced with a throwaway Go test run through `go test -overlay`; nothing was added to the repo.
- **confirmed (read)**: the full code path was read end to end, but not executed.
- **likely**: the defect is in the code; the trigger was not shown to occur in practice.

## 1. Soundness verdict

**Mostly sound, with one weak layer that needs work before it is relied on.** The core
that decides *where* a gated task may connect (target gate, address pins, exemptions),
the evidence store, migrations, claim fencing, authentication and task deletion are
carefully built and fail closed; no Critical defect, auth bypass or evidence corruption was found
there. The weak layer is the one that decides *what a command may do*: the built-in deny
rules, the argv deny/ask rules and the pre-mutation guard inspect text in ways that
ordinary multi-line scripts slip past by accident, not only by intent (H-1 to H-4).
Treat those three as best-effort until fixed. No finding blocks running gated tasks under
supervision. For unattended runs that count on the deny rules or the mutation guard, H-1
to H-4 are blockers. There are also two real data and lifecycle defects to schedule soon:
archiving a task permanently drops its retest history (M-1), and pausing a task does not
stop its timeout (M-2).

## 2. Findings

Counts: Critical 0 · High 5 · Medium 13 · Low 10 · nit 6.

### High

**H-1 · Built-in and user regex deny rules miss commands after the first line**
- `intercept/intercept.go:829-841`; seeded patterns in `db/db.go:440-720`
- Problem: rules match the raw JSON bytes of the tool input. A newline is the two characters `\n` there, so the letter `n` sits directly before the next command and a leading `\b` no longer matches. Other JSON escapes hide text the same way.
- Impact: in a multi-line script, a destructive command that starts any line after the first (recursive delete, disk format, reboot, SQL drop, HTTP DELETE) triggers no rule. Applies to worker, planner and main agent, since all share `MatchBuiltin`.
- Fix: match against the decoded string values of the input, as well as the raw bytes.
- Confidence: confirmed (test).

**H-2 · argv deny/ask rules fail open when the command does not parse**
- `intercept/argv_compound.go:54-58` (parse error), `:99-101`, `:109-111` (nesting limit)
- Problem: a parse error, or nesting deeper than `argvMaxNestedPayloads`, returns "no match". The comment documents this, but for a deny or ask rule "no match" means "allowed".
- Impact: Bash runs the valid lines before a syntax error, so a command with a broken tail executes without the rule being applied.
- Fix: for deny/ask rules, treat unparsable or over-deep input as a match (or route it to approval).
- Confidence: confirmed (test).

**H-3 · argv deny/ask rules apply only to the `Bash` tool**
- `intercept/argv_compound.go:39`
- Problem: every other tool name returns false. The interactive shell tools, `Monitor`, and calls wrapped by `ExecuteExtraTool` also carry commands.
- Impact: an operator's "deny program X" rule holds in one tool and is silently absent in its siblings.
- Fix: extract the command per tool through one shared helper and apply argv rules to every command-carrying tool.
- Confidence: confirmed (test).

**H-4 · The pre-mutation guard misses common mutating requests and then counts them as the baseline**
- `intercept/stateful_guard.go:123-140` (patterns), `:154-207` (classification), `:219` (no-host return), `:237-250` (baseline); `guard/guard.go:233`, `:333-336`
- Problem: classification is by regular expression over raw input. Common curl spellings (combined or attached flags, quoted methods, JSON and upload options, line continuations) and other clients are classified read-only. A call recognised as mutating but with no extracted host is allowed. Any non-mutating call that merely names a URL records a baseline without a request being made.
- Impact: a state-changing request runs without baseline or lease, and its success then unlocks later mutations on that host. Extends PF-2, which fixed only the `wget` and raw-request forms.
- Fix: classify on parsed argv, refuse a mutating call whose host is unknown, and record a baseline only from a captured GET.
- Confidence: confirmed (test).

**H-5 · `diff_identity` reports the opposite of what an IDOR result means**
- `authzdiff/analyze.go:66-101`; tool contract `server/finding_authzdiff.go:39-45`
- Problem: `identity_a` is the authorized user and `identity_b` the second one. If B is denied, access control works, yet the verdict is `corroborates`. If B receives A's resource, that is the vulnerability, yet the verdict is `likely_false_positive`. The rule fits only a comparison against `anonymous` that tests whether a resource is public.
- Impact: real IDOR findings get a "likely false positive" note and non-issues get a supporting one. Only `verification_note` is written; the status does not change. This follows the I-18 design in `RESEARCH-2026-12.md`, so it is a design error, not a coding slip.
- Fix: decide the semantics per identity pair. For authorized vs. second user, "B gets A's resource" corroborates and "B denied" refutes.
- Confidence: confirmed (read).

### Medium

**M-1 · Archiving a task permanently deletes its retest history**
- `db/schema.sql:1240-1242` (cascade), `db/task_archives_restore.go:84` (delete), `db/task_archives.go:611-632` (saved tables)
- Problem: `finding_retests` is not in the snapshot, but archiving deletes the task's findings and the foreign key cascades to it.
- Impact: after archive and restore, all retest verdicts, evidence and snapshots are gone with no warning. `db/task_outcome.go:89` and `db/lessons.go:185` also read this table.
- Fix: add `finding_retests` to the snapshot and restore; add a test that every table cascading from archived rows is either saved or explicitly exempt.
- Confidence: confirmed (read). Not executed (no PostgreSQL here).

**M-2 · Pausing a task does not stop its timeout**
- `server/engine_timeout.go:88-98` (cached deadline), `:189-218` (coordinator); `server/manager.go:1486-1531` (DB credit)
- Problem: resume adds the paused time to `deadline_at` in the database and task state, but the engine keeps using its cached `e.deadline`. The coordinator also keeps running while the task is paused.
- Impact: a task paused past its original deadline is settled as `timeout` while paused, including a final planner round; a resumed task times out early. The existing test checks only the database row.
- Fix: drop or refresh `e.deadline` on admission and skip settlement while paused.
- Confidence: confirmed (test) for the stale deadline; confirmed (read) for settlement while paused.

**M-3 · A stale worker can cancel the worker that replaced it**
- `server/engine.go:477-505`, `:1341`, `:1408-1409`, `:1499`
- Problem: live runs are keyed by intent id only. If heartbeats fail for longer than the 90 s claim TTL (`db/exploration.go:33`), the intent is reopened and claimed again; the old worker's `detachWork` then removes and cancels the new run, and releases its mutation lease.
- Impact: the new run looks killed by the planner and is settled `stopped`, so that intent never finishes. Database claim fencing itself is correct.
- Fix: detach by run pointer or claim token.
- Confidence: confirmed (test) for the cancellation; the trigger needs a database outage or VM suspend.

**M-4 · Finding verification can pass when the finding cannot be read**
- `server/finding_verification.go:245`, `:277`, `:281`
- Problem: both `GetFinding` calls skip their check on error: the first leaves the false-positive guard without name, class and severity, the second skips the prompt-injection taint check. The function then returns `verified`.
- Impact: a transient database error can turn a should-be-blocked finding into a verified one.
- Fix: return `not_assessed` on a read error.
- Confidence: confirmed (read).

**M-5 · Editing a met goal does not reopen it**
- `server/goals_api.go:123-128`, `db/exploration.go:426-441`, `server/engine.go:1048-1064`
- Problem: the edit changes only the payload; the goal stays `met`. The task is revived "to re-judge", but the planner sees no open goal and settles it as `done` again.
- Impact: when all goals were met, changing a goal's text appears to work and has no effect.
- Fix: set the goal back to `open` when its text changes.
- Confidence: confirmed (read).

**M-6 · The HTTP recording proxy ignores asset block rules**
- `_patches/go-mitmproxy/proxy/proxy.go:122-135`; compare `server/manager.go:515`, `:526`
- Problem: the SOCKS5 and transparent listeners dial through `Interceptor.DialSOCKS5`, which applies global block rules. The default HTTP proxy uses a plain dialer, although comments (`traffic/socks5.go:665`, `traffic/transparent.go:450`) say all three share one path.
- Impact: with the task gate off, a globally blocked host is reachable through the default proxy but not through the opt-in ones. The missing gate-off enforcement is documented (R-SCOPE-3); the inconsistency is not.
- Fix: give the HTTP proxy the same dialer.
- Confidence: confirmed (read).

**M-7 · The finding scope gate treats IP addresses in URLs as domain names**
- `agent/finding_gate.go:79-103`, `:108-128`; same pattern in `server/finding_readiness.go:616-621`
- Problem: a URL whose host is an IP is passed as a domain, so IP and CIDR rules never see it. Bound domains are also left out. `db.Asset.InterceptCandidates` already does this correctly.
- Impact: findings on a blocked IP or range are accepted, and valid ones are rejected under an IP allow-list.
- Fix: use one shared candidate extractor.
- Confidence: confirmed (test).

**M-8 · A range that contains a blocked address is not blocked**
- `intercept/target_gate.go:377-390`
- Problem: for a CIDR target, only the range text and its network address are compared with block rules, not overlap.
- Impact: a scan of a range containing a blocked host goes to human approval with no hint that part of it is out of scope.
- Fix: test prefix overlap against IP and CIDR block rules.
- Confidence: confirmed (test).

**M-9 · The scheduler treats a read error as "never ran"**
- `server/scheduler.go:61-110`, `:157`, `:196`, `:247`, `:271`, `:303`, `:357-375`
- Problem: `mustState` drops the error and returns `""`. In a tick that means watermark 0 or an empty fired set; at startup it means the watermark is reset.
- Impact: one failed read can replay every historical finding, goal, task or tool call as agent runs (cost and noise), or skip events at startup.
- Fix: return the error and skip the tick.
- Confidence: likely (path confirmed by reading; not triggered).

**M-10 · `diff_identity` replays state-changing requests twice**
- `authzdiff/verify.go:102-175`, `server/finding_authzdiff.go:199-213`
- Problem: the captured method is replayed as is, once per identity, without a method check, deny rules or the mutation guard.
- Impact: a captured POST, PUT or DELETE is executed twice against the target during a retest.
- Fix: allow only GET and HEAD unless an operator approves the replay.
- Confidence: confirmed (read).

**M-11 · `diff_identity` compares shortened values**
- `authzdiff/analyze.go:200-203`, `:225-250`
- Problem: two JSON strings that differ only after the summary limit (120 characters) count as equal.
- Impact: different resources can be reported as "the same protected resource".
- Fix: compare the full values and shorten only for display.
- Confidence: confirmed (test).

**M-12 · The `diff_identity` target check can pass with no target**
- `authzdiff/adapters.go:31`, `intercept/target_extract.go:117-121`
- Problem: the URL is encoded with Go's `%q`, which is not always valid JSON. The decode error is ignored, no target is extracted, and "no unapproved targets" is read as approved.
- Impact: a captured URL with unusual bytes skips the target gate in a gated retest.
- Fix: use `json.Marshal` and refuse when no target is extracted.
- Confidence: confirmed (test) for the encoding failure; likely for reachability.

**M-13 · Restarting `egress-guard` in enforce mode opens a gap**
- `egress-guard/entrypoint.sh:182`, `:190-192`
- Problem: stop removes all rules, and startup runs `cleanup_rules` before `bootstrap_deny`.
- Impact: egress is unfiltered from stop until the new deny rule is in place, although the script is described as failing closed.
- Fix: install the bootstrap deny first, and leave it in place on stop in enforce mode.
- Confidence: confirmed (read).

### Low

| ID | Finding | Location | Impact and fix | Confidence |
|----|---------|----------|----------------|------------|
| L-1 | `fuzzy_domain` allow rules are substring matches | `db/asset_intercept_match.go:78-84` | A rule for `.example.com` also accepts any longer name that merely contains it. Affects finding and asset registration, not network access. Fix: match on a label boundary or suffix. | confirmed (test) |
| L-2 | Finding scope gate trusts agent-supplied `asset_ids` | `agent/finding_gate.go:60-72` | Any in-scope id, or ids that no longer exist, skip the check of URLs in the text. Fix: always run the block pass on the text. | confirmed (read) |
| L-3 | Failed activity records containing a NUL character are lost | `db/activity_outbox.go:37-47` | `jsonb` rejects the record, so the fallback queue drops it too. Fix: clean the payload first. | confirmed (read) |
| L-4 | Corroboration note is a read-then-write with no total limit | `authzdiff/adapters.go:125-155` | A concurrent verification can be overwritten, the note grows on every run, and the byte cut can split a character, which PostgreSQL rejects. Fix: one atomic append, cut on a rune boundary. | confirmed (read) |
| L-5 | Secret scrubbing knows only the full `Authorization` value | `authzdiff/authzdiff.go:81-89` | A response that echoes the password or bare token is stored in the diff. Fix: also scrub the token and password. | confirmed (read) |
| L-6 | Default-rule seeding ignores settings read errors | `db/db.go:378`, `:440`, `:635`, `:693`; `db/target_pins.go:536`; `db/intercept_persistence_seed.go:12` | A failed read at startup can re-add rules an operator removed. Fix: return the error. | likely |
| L-7 | Disabling a tool for rules also disables the mutation guard | `guard/guard.go:172-174` | The early return precedes `CheckStatefulTool`. Fix: run that check independently. | confirmed (read) |
| L-8 | Some per-task state is never evicted | `server/engine.go:111`, `:317-370`; `intercept/stateful_guard.go:22` | `goalFP` and mutation baselines outlive the task: a slow leak, and a gap left by PF-4. Fix: clear both in `StopTask`. | confirmed (read) |
| L-9 | A panic in a task goroutine stops the server | `server/engine.go:252-257` | No `recover`, unlike the archive worker and trigger queue. Fix: recover, log and fail that run. | confirmed (read) |
| L-10 | Traffic bodies are written non-atomically | `traffic/traffic.go:961-965` | After a crash a partial file is taken as complete. The evidence store re-checks hashes, so evidence is not affected. Fix: write to a temp file and rename. | confirmed (read) |

### nit

- `agent/tools_insert.go:351`: `insert_assets` documents `ip` for endpoints, but the endpoint branch reads only the undocumented `service_ip`, so the value is dropped.
- `.github/workflows/ci.yml:72-74`: the race job omits `injection`, `egress` and `authzdiff`, which all hold shared state or are new. They pass with `-race` (section 4).
- `server/finding_verification.go:314-328`: reverify ignores a malformed body. An out-of-range `poe_level` is refused only later, as a 500.
- `agent/tools.go:1541` (`prove_goal`): the result of `SetNodeState` is ignored, so the agent can be told "marked met" when the write failed.
- `egress/egress.go:341-371`: a panic inside a shared call leaves later callers waiting until their own timeout.
- `notify/http.go`: a same-host redirect from https to http is followed.

## 3. Coverage map

**Read in depth, no significant defect found:** target gate core, pins and exemptions;
injection scanner and taint registry; egress governor; evidence store; migrations and
enum constraints; claim fencing; task deletion; authentication, CSRF and login limits;
request size limits; workspace and confined file tools; model-URL SSRF guard;
notification delivery and SSRF guard; MCP HTTP client; chat bridge; asset query DSL (parameterised);
findings queries; goal-proof gates; LLM failover; bounty scope mapping.

**Read in depth, findings above:** intercept rules, argv and stateful guards, `guard/`,
`authzdiff/`, finding gate and verification, engine and timeouts, goals API, scheduler,
archive/restore, `egress-guard/`.

**Read lightly:** worker and planner loops, SOCKS5 and transparent listeners, tamper-hook
VM, FP-guard rules, orchestration tools, conversations, `cmd/`, `scripts/backup.sh` and
`scripts/verify.sh`, `metrics/`.

**Not reviewed, or only searched for risky patterns:**

- The patched go-mitmproxy beyond its dial path, HAR import, stream capture and the rewrite engine.
- `archivestore/`, `llmrec/`, `sidequestion/`, scan and BBOT ingestion, lessons, Tool RAG.
- The LLM judge (`intercept/closed_judge.go`, `risk.go`).
- Install and LXC scripts; the Norma SDK dependency.
- `web/`: type-checked, unit-tested and searched for unsafe HTML and links, but pages were not reviewed.

## 4. Build and test results

| Check | Result |
|-------|--------|
| `go build ./...`, `go vet ./...` | pass |
| `go test ./...` without PostgreSQL | pass, except the 6 known sandbox-only `TestIsolationSelfTest*` / `TestPrepareExecPrivilege*` failures |
| `go test -race`: intercept, guard, injection, egress, authzdiff, agent, notify, mcphttp, metrics, evidence | pass, no races |
| `go test -race ./server` (those 6 tests skipped) | pass, no races |
| `web/`: `tsc --noEmit`; polling, replay, upload and traffic-stream tests | pass (run on a copy outside the repo) |

**Not run:** PostgreSQL-backed tests (no database here; they skip themselves), so findings
that depend on SQL behaviour rest on reading. Also not run: `-race` on `db` and `traffic`,
`golangci-lint`, `staticcheck`, `govulncheck`, the web static build, and any live target or container test.

## 5. Suggested order of work

1. H-1 to H-3 together: one decoded view of the command, shared by every rule type and tool.
2. H-4, on top of that parser.
3. M-1 before anyone archives tasks that have retests.
4. M-2, M-4 and M-5: small, local fixes.
5. H-5 with M-10 to M-12, after the owner settles the `diff_identity` semantics.
