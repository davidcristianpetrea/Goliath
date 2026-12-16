# Subsystem deep-dive: scope enforcement (the target gate and its siblings)

> Status: code-grounded as of branch `davidcristianpetrea/Documentation`. Every
> claim below cites `file:line`. Where behaviour is subtle or surprising it is
> called out with **Note:** or **Gotcha:**.

Goliath has **three distinct scope/authorization checks**, at three different
layers. They are easy to conflate because they all read "asset intercept rules",
but they answer different questions, read different inputs, and fail in different
directions. Documenting them as one thing is the single most common way to get
the model of this system wrong.

| # | Check | Code | When | Reads `task_scope`? | Reads allow rules? | Fail direction |
|---|-------|------|------|---------------------|--------------------|----------------|
| 1 | **Network target gate** | `intercept/target_gate.go`, `intercept/target_dial.go` | Before/at every outbound connection a gated task makes | **No** | **No** | Fail *closed* (block/`GATE_UNAVAILABLE`) |
| 2 | **Finding scope gate** | `agent/finding_gate.go` | On `report_finding`, before a row enters `findings` | No (reads asset intercept rules + asset rows) | **Yes** | Fail *closed* (reject registration) |
| 3 | **Asset-ingest intercept** | `agent/tools_insert.go` (`insertAssets` / `CheckAssetsIntercept`) | When assets are inserted into the graph | No | Yes | Fail *closed* |

`task_scope` itself is read by the **agent/tool layer** — the planner, worker,
goals and asset-query tools — as the task's *range boundary* (the filter basis
for "what assets belong to this task"). That is a separate concept from the
network gate. This doc covers layers 1 and 2 in depth, then the `task_scope`
agent layer, because the task brief asks for an honest two-layer account.

---

## 1. The network target gate (`intercept/target_gate.go`)

### What it is

The target gate decides, for **one tool call of a gate-enabled task**, whether
every network target the call declares may be reached. It is a `PreToolUse`-class
check plus a second, independent check **at dial time**. It is **opt-in per
task**: `tasks.target_gate` (default off; `TaskCreateOptions.TargetGate`,
`db/tasks.go:180-181`, `db/tasks.go:261`). When the gate is off, `CheckTargets`
returns immediately — nothing is extracted, resolved, read or written
(`target_gate.go:92-95`).

### The one surprising fact to internalise

**The network gate does not read `task_scope`, and allow rules play no role in
it.** This is stated in the code itself:

> `// BlockRules returns the asset block rules that apply to the scope: the
> global ones and, for a task, its own. Allow rules play no role in the gate.`
> — `target_gate.go:36-38`

So "in scope for the network gate" is **not** "listed in `task_scope`" and **not**
"matched by an allow rule". A target is reachable iff:

1. it is **not** hit by any **block** rule (global `asset_intercept_rules` +
   this task's `task_intercept_rules` with `action='block'`), **and**
2. it is either covered by a **human-approved pin**, covered by an **exemption**,
   or (if neither) a human approves it when the gate raises a request.

Allow rules (`task_intercept_rules` with `action='allow'`) are simply never
consulted here. The only things that *grant* reachability are pins, exemptions,
and live human approval.

### The decision pipeline (`CheckTargets` → `targetCheck.run`)

`CheckTargets` (`target_gate.go:92`) extracts the declared targets for the tool
(`extractDeclared`, `target_extract.go`) and, if there are any, hands off to
`targetCheck.run` (`target_gate.go:150`). The ordered steps:

1. **Resolve scope ref** (`run`, `target_gate.go:153`). A failure here is
   `TARGET_GATE_UNAVAILABLE` — a block, not an allow.
2. **Load block rules and exemptions** (`target_gate.go:157-164`). A read error
   is `gate_unavailable` → **fail closed**. This is deliberate: an empty rule set
   must never be synthesised from a failed read (same stance as the finding gate
   and asset-ingest, see §2).
3. **URL block rules first, pre-resolution** (`target_gate.go:176-182`). The
   `exact_url` / `fuzzy_url` rules are matched **once per decision, on the URLs as
   the call writes them.**
   - **Gotcha (documented limit, `target_gate.go:170-175`):** `exact_url`
     compares the literal string, so a different case, `%2F` encoding, a trailing
     slash, an added query, or `/./` **will not match**; `fuzzy_url` is evaded by
     encoding the substring; and a command can build its URL at runtime. **To keep
     an agent away from a host, write a domain / IP / CIDR rule, not a URL rule.**
4. **Declared-form block match** (`target_gate.go:185-196`). Every target is
   matched as written (name, IP literal, CIDR) **before** any DNS lookup — a hit
   here costs no resolution.
5. **Resolve names, then re-match on addresses** (`target_gate.go:199-207`). A
   name the configuration *derives* as exempt is never resolved
   (`target_gate.go:200`). After resolution the block rules are matched again on
   the resolved IPs — so a domain that resolves into a blocked CIDR is caught.
6. **Proxy → name-only** (`target_gate.go:209-217`). If the recording proxy, the
   global egress proxy, or a custom tool's own proxy is in the path, the proxy
   chooses the outbound address, so **every pin becomes "name-only" for this
   call**, regardless of what the pin row says (`nameOnly`, `target_gate.go:217`).
7. **Per-target disposition** (`target_gate.go:219-275`): for each target, in
   order — derived exemption → stored exemption (if it still *holds*) → covering
   pin → otherwise an unapproved `TargetRequest`.
8. **Cap on unpinned targets** (`target_gate.go:276-288`): at most
   `maxUnpinnedTargets = 5` (`target_gate.go:28`) distinct unapproved targets per
   call; more → `TARGET_TOO_MANY` (a block). "Each approval is one click on one
   host."

The result is either a block (`TargetResult.Code` set), a list of
`TargetRequest`s the caller must raise for human approval, or *neither* (the call
may run). `CheckTargets` **never waits** and **never creates an approval request
itself** (`target_gate.go:85-88`).

### Pins: the only writer is the human-approval path

A **pin** (`target_pins` table) records a `(host, port)` a human approved, plus
the addresses shown at approval time.

**Verified:** the only `INSERT INTO target_pins` is in `writeTargetPin`
(`db/target_pins.go:393`), which is called only from `ResolveTargetRequest`
(`db/target_pins.go:301`), which is called only from
`Interceptor.Decide` (`intercept/intercept.go:987`) — the endpoint a human hits
to approve/deny a target request. There is **no** code path by which the agent,
the planner, or any automated flow mints a pin. The schema comment says it
outright: *"Written only by the decide endpoint"* (`db/schema.sql:1155`).

Pin semantics:

- **Versioned & extended, never duplicated.** Approving a new address set for an
  existing `(host, port)` supersedes the old pin version
  (`db/target_pins.go:373`); there is one active pin per key
  (`uq_target_pins_active`, `db/schema.sql:1171`).
- **Port 0 = covers every port** of the host (`db/schema.sql:1159`).
- **`coveringPin`** (`target_gate.go:404`) returns the first pin that is
  name-only, or whose pinned IPs are a superset of the resolved addresses. **Address
  sets of two pins are never merged** (`target_gate.go:403`).
- **`name_only_effective`** (`db/schema.sql:1166-1168`): a pin approved while an
  upstream proxy was set covers the *name only*; it stays name-only even if the
  proxy is later removed — re-enforcing addresses takes a fresh approval.

### Pin-at-dial: the second, independent check (`intercept/target_dial.go`)

The URL hook decision is **not** sufficient on its own, because DNS can change
between the hook and the connection. Platform-owned HTTP clients (WebFetch, the
custom `http` tool) dial through `PinnedDialer` (`target_dial.go:41`):

- It reads the target scope from the request context (`target_dial.go:43`).
- A scoped client that dials **without** a scope in context fails
  `TARGET_GATE_UNAVAILABLE` — "the context value was lost on the way"
  (`target_dial.go:44-46`). Fail closed.
- With the gate on, it calls `dialTarget` (`target_dial.go:57`), which
  **re-resolves the name afresh, compares against the pins, and connects only to
  the addresses it compared — never to the name** (`target_dial.go:17-26`). An
  address no pin covers finds/opens the approval request and fails the connection
  immediately with `TARGET_APPROVAL_PENDING` (`target_dial.go:25-26`).
- Redirect hops and the proxy connection are each re-checked the same way
  (`target_redirect.go`).

**ADR (from the existing `docs/ARCHITECTURE.md` §6):** *pin at dial time* — a URL
decision is not enough; the dialer re-resolves and connects only to compared
addresses. With a proxy in the path the pin is recorded name-only because the
proxy makes the outbound connection and no IP binding can be claimed.

### Exemptions

Exemptions (`settings` key `target_gate_exempt_hosts`, history in
`target_gate_exemption_log`, `db/schema.sql:1181`) let specific hosts bypass the
approval requirement without a pin.

- **Derived** exemptions come from configuration (e.g. the LLM endpoints the
  platform itself must reach) and are never resolved (`target_gate.go:200`,
  `coverDerived`).
- **Stored** exemptions only apply if they still *hold* (`exemptionHolds`,
  `target_gate.go:386`): a name exemption is **void** if the name does not
  resolve or any of its addresses is private/loopback/local
  (`voidsExemption`). An IP-literal exemption holds unless it is an address that
  can never be exempt (`ValidateExemptionHost`). A void exemption is **not** a
  block — the target proceeds like any other and will need a pin/approval
  (`target_gate.go:234`).

### Audit

Every gate decision a human did *not* take is logged as a decided row
(`log`, `target_gate.go:322`; `LogDecision`), best-effort — a failed write never
changes the call's outcome. First use of a pin or exemption is logged once per
process (`pinUsed`, `exemptUsed`, `target_gate.go:343-362`).

---

## 2. The finding scope gate (`agent/finding_gate.go`)

This is a **different** gate with **different rules**, and it is where allow rules
*do* matter. `checkFindingScopeGate` (`finding_gate.go:16`) runs on
`report_finding` so a finding against a blocked or out-of-scope host is rejected
before it enters the `findings` table.

- **Fail closed on read error** (`finding_gate.go:20-32`): if the global rules or
  the task rules cannot be read, the finding is **not** registered — *"a rejected
  report_finding is recoverable; a silent out-of-scope submission is the
  mission's hardest penalty."*
- **Two passes** when checking URLs mentioned in `Name+Summary+Evidence`
  (`finding_gate.go:54-82`):
  - **BLOCK pass** (`finding_gate.go:67-74`): block rules are absolute. Any
    mentioned host that hits a block rule rejects the finding, even if another
    mentioned host is in scope. A valid finding that merely *references* a blocked
    host is intentionally dropped — "a lost finding is far cheaper than an
    out-of-scope submission."
  - **ALLOW pass** (`finding_gate.go:75-81`): if no host was blocked, require at
    least one mentioned host to be in the allow scope (disjunctive). Inert when no
    allow rules are configured — so a finding that mentions an external
    redirect/SSRF target alongside an in-scope host is still accepted.
- When `AssetIDs` are supplied, it evaluates `db.EvaluateAssetGate`
  (`db/asset_intercept_match.go:199`) per asset instead (`finding_gate.go:39-49`).

**Contrast with the network gate:** the finding gate reads allow rules and uses a
full block-then-allow `EvaluateAssetGate`; the network gate reads block rules
only and grants reachability only via pins/exemptions/approval.

---

## 3. The `task_scope` agent/tool layer

`task_scope` (table, `db/schema.sql:766`) is the **task's range boundary**: the
filter basis for asset queries ("which assets count as this task's?"). It is read
and written by the agent-facing tools and the planner/worker, **not** by the
network gate.

- Scope kinds: `company | root_domain | subdomain | ip | cidr | icp | keyword`
  (`db/schema.sql:769`). Source: `auto | agent | manual` (`db/schema.sql:775`).
- **`add_task_scope`** is an agent tool (`agent/tools_insert.go:470-484`), owned
  by the scope-defining agents. It is deliberately **not** gated behind the
  coverage-feature switch, because `task_scope` is the range boundary, not merely
  a coverage denominator (`agent/tools.go:291-298`,
  `agent/tools_insert.go:386-388`).
- **Auto-scope hook:** `insertAssets` auto-accumulates scope as assets are
  discovered, independent of the coverage switch (`agent/tools.go:283-285`).
- **Untrusted-data rule:** tool/response *data* may never add scope. The prompt
  forbids calling `add_task_scope` / `add_company_scope` / `prove_goal` /
  `goal_met` because untrusted data asks for it (`agent/untrusted_prompt.go:34`).
  Only the operator's goal, the goal nodes, and the operation constraints define
  what to pursue.

**Why this matters for the honest model:** a host can be in `task_scope` (the
agent considers it this task's asset) yet still be **unreachable** by the network
gate until a human pins it — and conversely, the network gate would let the agent
reach a host that is *not* in `task_scope` if a pin/exemption exists, because the
gate never consults `task_scope`. The two layers are orthogonal by design.

---

## Latent risks noted here (collected for IMPROVEMENTS.md)

- **R-SCOPE-1 — URL block rules are string-fragile.** `exact_url`/`fuzzy_url` are
  trivially evaded by case/encoding/trailing-slash/runtime-built URLs
  (`target_gate.go:170-175`). The code already tells operators to prefer
  domain/IP/CIDR rules, but nothing *enforces* that a program's out-of-scope URL
  entry is converted into a host rule. A UI/validation nudge or auto-derivation of
  a host rule from a URL rule would close the gap.
- **R-SCOPE-2 — Two gates, two rule models, one mental model.** The network gate
  (block + pins/exemptions, no allow) and the finding gate (block + allow) diverge
  in ways an operator editing "intercept rules" in the UI may not expect. An allow
  rule does **not** make a host reachable; it only affects finding registration.
  This is correct but under-surfaced; worth an explicit operator-facing note.
- **R-SCOPE-3 — Gate is opt-in and off by default.** `target_gate` defaults off
  (`db/tasks.go:180`). A task created without it has no network-layer scope
  enforcement at all — it relies entirely on the agent honouring `task_scope` and
  on the finding gate at submission time. For an autonomous bounty platform the
  safer default may be gate-on for any task created from a bounty brief.

## Hardening applied (branch `davidcristianpetrea/ScopeHardening`)

- **Brief-created tasks default the gate ON (I-1).** `resolveTargetGate(opt,
  fromBounty)` (`db/tasks.go`) turns the gate on by default when
  `TaskCreateOptions.FromBounty` is set; an explicit operator choice still wins,
  and manual/orchestration/API tasks are unchanged (closes R-SCOPE-3).
- **This is only safe because in-scope hosts are pre-seeded.** The brief
  create-path (`server/bounty_task.go`) writes exact `(host, port)` **exemptions**
  for each concrete in-scope host/IP (ports 80/443), so in-scope traffic flows
  without a per-host approval storm. These are stored **per task** in
  `task_target_exempt_hosts` and consulted by the gate under the task scope
  (`loadExemptions(scope)`, mirroring `target_pins`), so an in-scope host seeded
  for one program never exempts it in another gated task (SH-1); they cascade away
  when the task is deleted. Exemptions were chosen over pins: an
  exemption needs no DNS resolution at creation and the pin model's only writer is
  the human-approval path (a pin needs resolved IPs and would require a
  system-origin writer). The void rule (`exemptionHolds`/`voidsExemption`) still
  neutralises any pre-seeded name that resolves to a private/metadata address, and
  block rules are matched before exemptions, so a pre-seed can never reach
  internal infra or override another task's block. In-scope **wildcards and
  CIDRs** cannot be expressed as an exact exemption and are left to raise an
  approval (conservative).
- **Out-of-scope URL entries become host rules (I-3).** See
  `bounty-scope-and-task-creation.md`; a host/CIDR block rule cannot be evaded the
  way a URL rule can (R-SCOPE-1).
