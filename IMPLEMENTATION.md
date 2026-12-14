# Scope-Enforcement Hardening — Implementation Notes

Branch: `davidcristianpetrea/ScopeHardening`. Implements IMPROVEMENTS.md **I-3**,
the **F2** in-scope pre-seed follow-up, and **I-1** (R-SCOPE-1/3, R-BOUNTY-1/2).

## The flow I hardened (traced from the real code)

A pasted brief is parsed by `parseBountyBrief` (`server/bounty_parse.go`) into a
`ParsedBounty` (in/out-of-scope assets, each `{value, kind}`). The operator
reviews it in the wizard, which previously mapped assets → rules **client-side**
(`web/src/components/bounty-wizard-sheet.tsx`) and called `POST /api/tasks` plus
per-item `addTaskScope`. That mapping is security-critical, so I moved it
**server-side** behind one endpoint, `POST /api/bounties/create-task`
(`server/createTaskFromBounty`, `server/bounty_task.go`), where it is enforced
deterministically and covered by Go tests. The pure mapping helpers live in
`server/bounty_scope.go`.

## The core constraint I respected

The network target gate (`intercept/target_gate.go`) is default-deny: a host is
reachable only if it is **not** hit by a **block** rule AND is covered by a
human-approved **pin**, a stored/derived **exemption**, or a live human approval.
It **never reads `task_scope`** and **allow rules play no role** in it. So turning
the gate on for a task whose scope lives only in `task_scope`/allow rows makes
every host — in-scope included — raise an approval (the "approval storm"). Pieces
1 + 2 make the gate non-storming before Piece 3 turns it on by default.

## Piece 1 — host/CIDR block rules, not string-fragile URL rules (I-3)

`bountyBlockRules(asset)` derives block rules from each out-of-scope asset:

- wildcard `*.x` → `fuzzy_domain ".x"` (blocks subdomains).
- CIDR → `cidr`; IP (incl. bracketed IPv6) → `exact_ip` (canonicalised via
  `intercept.NormalizeTarget`, which also unmaps/normalises IPv6).
- **URL or host → `exact_domain host` + `fuzzy_domain ".host"`** (the host and its
  subdomains), *instead of* a `fuzzy_url`/`exact_url` rule.

Rationale: URL rules match the URL string once, as written, so they are evaded by
case, `%2F`/`%2e`, a trailing slash, an added query, `/./`, or a URL built at run
time (`db/asset_intercept_match.go:49-53`, `target_gate.go:170-175`). A host rule
is matched on the resolved target name/address and cannot be slipped past that
way. `TestBountyBlockRules_URLBecomesHostRule` proves the derived host rule blocks
every evasion variant that the fragile `fuzzy_url`/`exact_url` rules miss.

**Broadening note (R-BOUNTY-1 risk):** deriving a host rule from a path-scoped URL
(`https://host/only-this-path`) blocks the whole host. That is the correct
conservative reading of "out of scope" for a gate, the operator reviews the
parsed scope before launch, and the original value is kept in each rule's note so
a path-scoped exclusion stays visible and can be narrowed by hand.

## Piece 2 — pre-seed in-scope hosts so the gate does not storm (F2)

**Mechanism chosen: target-gate exemptions, not pins.** I re-read the real code
and the task's hint about exemption wildcards does **not** match it:

- `Interceptor.SetExemptions` (`intercept/target_exempt.go:116`) accepts only an
  **exact host + exact port** — no wildcard, no suffix, no CIDR, port 1-65535
  required. So an exemption can pre-seed a concrete in-scope host, but not a
  wildcard or a range.
- Pins (`db/target_pins.go writeTargetPin`) are the human-approval path's sole
  writer; a pin row **requires ≥1 resolved IP** (`ErrTargetPinEmpty`) and is
  per-host. Pre-seeding via pins would mean adding a system/auto writer, a schema
  origin column, and resolving every host at creation (the DNS work and wildcard
  gap we want to avoid) — and it would blur the human-approval semantics the pin
  model deliberately keeps. **So pins do not fit; I did not add a system pin
  writer.**

`bountyInScopeExemptions(assets)` therefore emits exact `(host, port)` entries for
each **concrete** in-scope host/IP on the standard web ports **80 and 443** (plus
any explicit in-scope URL port). Wildcards, CIDRs and mobile IDs are **skipped**
and left to raise an approval — the correct conservative behaviour for an
unbounded scope. The endpoint persists these **per-task** (see SH-1 below), not
into the global list; `AddTaskExemptions` validates and drops anything unsafe.

Safety properties I relied on:
- A stored name exemption is **voided at check time** if the host resolves to a
  private/loopback/link-local/metadata address (`exemptionHolds`/`voidsExemption`),
  so pre-seeding an in-scope name can never open a path to internal infra.
- Block rules are matched **before** exemptions in the gate, so a global in-scope
  exemption can never override another task's out-of-scope block.

Residual gaps (left to approval by design, documented as recommendations below):
non-standard ports, in-scope wildcards, and in-scope CIDRs.

## Piece 3 — default the gate ON for brief-created tasks (I-1)

`TaskCreateOptions.FromBounty` + `resolveTargetGate(opt, fromBounty)` in
`db/tasks.go`: an explicit operator choice (`target_gate:true|false`) always
wins; absent one, a brief-created task defaults the gate **on** and every other
task (manual/orchestration/API) keeps the old default **off**. This extends — not
duplicates — the existing F2 switch at `db/tasks.go` (the `target_gate` INSERT
column); the only change is how the default is resolved. The wizard now defaults
its gate toggle on too. `createTaskFromBounty` passes `FromBounty:true` and
pre-seeds exemptions whenever the resolved gate is on.

## Tests

- `server/bounty_scope_test.go` — Piece 1 (host rule emitted + blocks evasion
  variants a URL rule misses; kinds; IPv6 brackets), Piece 2 (concrete-only
  exemptions, explicit port, merge preserves operator entries), task_scope map.
- `db/tasks_gate_test.go` — `resolveTargetGate` truth table (Piece 3), no DB.

All pure/unit tests pass with `go test ./server/ ./db/ ./intercept/`. The full
`server` package has 6 pre-existing failures in `isolation_root_linux_test.go`
(`TestIsolation*AsRoot`, `TestPrepareExecPrivilege*AsRoot`) — privilege
self-tests that fail in this sandbox because the Go test binary cannot be executed
through the Bash shim ("cannot execute: Permission denied"); they fail identically
on the base commit `e138713` and touch none of my code. No Postgres was available,
so the full `CreateTaskWithOptions` DB round-trip for Piece 3 was exercised only
through the pure `resolveTargetGate` helper, not an integration test.

## Recommendations / residual gaps

1. **Non-standard in-scope ports** still raise an approval (exemptions are
   port-exact; I seed 80/443). If programs commonly use 8080/8443, widen
   `bountyPreSeedPorts` or make it operator-configurable.
2. **In-scope wildcards/CIDRs** are intentionally left to approval. A future
   task-scoped, system-origin pin (with an added origin column + auto writer) could
   pre-seed these without weakening human-approval semantics — a larger change.
3. ~~Exemptions are **global**~~ — **fixed, see SH-1 below.**
4. Frontend typecheck/build was not run (no `node_modules`, offline); the TS
   changes reuse existing types and remove the now-dead client-side mapping.

---

## SH-1 fix — per-task exemptions (follow-up)

**Problem.** The first cut pre-seeded in-scope hosts into the single **global**
exemption row (`SettingTargetExemptHosts`) via `SetExemptions`. A host made
approval-exempt for program A then bypassed the gate in *every* other gated task,
and the list grew unbounded — a cross-task weakening of a gate whose whole point
is to be trustworthy per task.

**Mechanism chosen: task-scope the exemptions (the preferred option).** The gate
already resolves the dialing task (`targetCheck.ref`, `TargetScopeRef.TaskID`) and
reads pins per-scope, so exemptions can be scoped the same way with no gate
redesign:

- New additive table **`task_target_exempt_hosts`** (`task_id` FK
  `ON DELETE CASCADE`, `host`, `port`, `origin`, unique on
  `(task_id, host, port)`) + migration `0016_…`. `origin='system'` marks an auto
  pre-seed, distinct from a manual entry.
- `db.AddTaskTargetExemptions` / `TaskTargetExemptions` / `DeleteTaskTargetExemptions`.
- The gate's `targetStore` gains `TaskExemptions(scope)`; `loadExemptions(scope)`
  now merges the global list **and only the current task's rows** into the stored
  set. `Interceptor.AddTaskExemptions/TaskExemptions/RemoveTaskExemptions` validate
  (reusing the factored `normalizeExemption`) and persist; invalid/unsafe entries
  are dropped (best-effort seed) rather than failing task creation.
- `createTaskFromBounty` now calls `AddTaskExemptions(taskID, seeded, "system")`
  instead of writing the global list. The global/manual `SetExemptions` path and
  the built-in package-source seeds are unchanged.

**Why not revoke-on-completion.** That was the fallback for when task-scoping
needs a large gate redesign; it does not here, and it leaves a cross-task window
while tasks overlap. Task-scoping removes the window entirely.

**No residual cross-task window.** A seeded exemption is consulted only for its
own `task_id`; another task never sees it. Teardown is automatic (FK cascade on
task deletion) and the per-task unique index bounds growth to one task's in-scope
list. The manual/global exemption path is untouched, so a genuinely global
operator exemption still works everywhere by design.

**Tests.** `intercept/TestTaskScopedExemptionIsPerTask` (fake store, no DB) proves
a seed for task 7 exempts the host for task 7 but task 8 still raises an approval
for the same host — the exact SH-1 property. `db/TestTaskTargetExemptions`
(Postgres, skipped here) covers add/dedup/list/isolation/explicit-delete and the
FK cascade.

## Post-merge note (for the coordinator)

QuickWins' `docs/SECURITY-POSTURE.md` line "target gate defaults OFF for briefs"
becomes stale once this branch merges (brief-created tasks now default the gate
ON). That file is on the other branch — not edited here — and needs a one-line
update post-merge.
