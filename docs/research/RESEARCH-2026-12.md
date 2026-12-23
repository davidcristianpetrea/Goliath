# RESEARCH-2026-12.md — research refresh & new improvement backlog (I-16+)

> Dated refresh of [`LANDSCAPE.md`](LANDSCAPE.md) / [`IMPROVEMENTS.md`](IMPROVEMENTS.md),
> written **2026-12-23** (baseline was 2026-12-14). Scope: surviving ARTEX forks and
> comparable autonomous/offensive-security projects, turned into a decision-ready backlog
> of **new** improvements numbered **I-16 onward**. The existing I-1..I-15 are unchanged;
> several are now DONE (see below) and are not re-proposed.
>
> **Docs only — no product code was changed.** Hard constraint honoured: **no live target
> names anywhere** (only `example.com` / reserved ranges / `t1`..`t8` placeholders).
> Vendor/benchmark claims are flagged and treated as self-reported unless from a neutral
> source. Goliath file refs are `file:line`; external claims carry a URL. All URLs are in
> **Sources**.

---

## 1. What changed since the 2026-12-14 baseline

- **Goliath shipped a lot of the baseline backlog.** The `[Unreleased]` CHANGELOG now
  contains **I-4** (FP-guard regression eval in CI, `agent/fp_guard_regression_test.go` +
  `scripts/benchmark/fp_guard_corpus/corpus.json`) and **I-8** (pre-submission readiness
  endpoint `GET /api/exploration/findings/{id}/readiness`, `server/finding_readiness.go`),
  plus `govulncheck` in CI, SBOM/provenance on release, a MITRE/OWASP/CWE `knowledge_lookup`
  pack, wildcard-domain scope, a global company switcher, and security response headers.
  Per the task's DONE list, I-1, I-3, I-5, I-6, I-10, I-11, I-12, I-15 are also done.
  **Still open:** I-2 (deterministic proxy capture), I-7 (templated recall floor), I-9
  (`internal/`), I-13 (RAG corpus), I-14 (concurrency load-test).
- **The surviving ARTEX ecosystem moved fast.** The most active public fork,
  [`BaaRai/ARTEX`](https://github.com/BaaRai/ARTEX) ("Community continuation of
  Autumn-27/ARTEX, AGPL-3.0"), is shipping roughly weekly: **v0.7.2** on 2026-12-14 with
  many commits/PRs dated 2026-12-22/23. It has diverged into a different emphasis from
  Goliath — **scale, sandboxing, and experimental memory/world-model sidecars** — while
  Goliath stayed on the **safety/evidence** track. Because both are forks of the same
  upstream, most core subsystems (recording proxy, dual-graph planner/worker, verified
  findings, retester, untrusted boundary, FP guard, noise governor) are **shared**, so the
  real delta is a short list of genuinely new subsystems (§2).
- **The peer field professionalised its evaluation story.** Two 2026 neutral works —
  UC Berkeley's **ExploitGym** exploit-generation benchmark and *"Baselines Before
  Architecture"* — now argue that agentic-pentest capability claims must be measured against
  **model-matched baselines**, not asserted. Strix reached **v1.5.x** (native tool calling,
  save/resume, multi-agent control, 9 editor-agent skills). This sharpens Goliath's
  opportunity to compete on *measured* trustworthiness (§3, I-19).

## 2. BaaRai/ARTEX fork delta

Repo stats as displayed 2026-12-23: ~3,268 commits, latest release **v0.7.2** (2026-12-14),
122 open issues / 163 open PRs, very active. Source for every row below:
<https://github.com/BaaRai/ARTEX>, <https://github.com/BaaRai/ARTEX/releases>,
<https://github.com/BaaRai/ARTEX/commits>, <https://github.com/BaaRai/ARTEX/pulls>.
(Secondary/fork-reported; I could not diff against the removed upstream, and the fork's
`CHANGELOG.md` text was not machine-readable, so release-note wording is paraphrased.)

| Fork capability / feature | Goliath today | Worth adopting? |
|---|---|---|
| **Landlock LSM fs-policy package** (`landlock`, v0.7.2) | **No** — relies on unprivileged uid + `os.Root` confinement (containment, not a sandbox; `server/execpriv.go`, SECURITY-POSTURE §5) | **Yes, measured** → I-20. Directly narrows the §5 residual gap. |
| **Runtime prompt-injection detector** (open PR #2028) | **No runtime detector** — nonce boundary is prompt-enforced (`agent/untrusted_boundary.go`, SECURITY-POSTURE §1 residual gap) | **Yes** → I-16. Adds a deterministic tripwire behind the boundary; squarely safety-first. |
| **`diff_identity` authorization diffing + `traffic_surface`** (v0.7.2) | **No first-class authz-diff** — verification is bound-traffic + L3 POE (`agent/retester.go`, finding-pipeline) | **Yes** → I-18. Strengthens evidence for the hardest-to-prove, highest-value bug class (broken access control / IDOR). |
| **XBOW_BENCHMARK.md + external-surface-methodology docs** | **No end-to-end eval doc** — I-4 covers the FP guard only | **Yes** → I-19. Aligns with the 2026 "model-matched baselines" turn. |
| **Argv/text intercept rules decode `trap`/`alias`/`xargs -I`/`watch`/ANSI-C quoting** (v0.7.2) | **Mostly already present** — `intercept/argv_compound.go` already decodes `xargs`, `xargs -I`, `parallel`, `env FOO=$(...)`, pipelines (`argv_compound_test.go`); `trap`/`alias`/ANSI-C `$'...'`/`watch` appear uncovered | **Partial** → I-17 (small). Close the few remaining constructs; don't rebuild what exists. |
| **Standalone MCP **stdio** server** (`cmd/artex-mcp-server`, v0.7.2) | **HTTP MCP only** (`mcphttp/`) | **Maybe** → I-21. Lets an IDE agent (Claude Code/Cursor/Codex, cf. Strix) drive Goliath with gates kept server-side. |
| **Multi-user auth** (`users`/`identities`/`sessions`, HS256 iss/aud, `/api/me`, logout, v0.7.2) | **Single-operator** (`main_sessions`, `db/schema.sql:354`) | **Yes, later** → I-22. Per-operator identity makes "who approved this pin/exemption" auditable — the pin model's whole premise. |
| **Kubernetes backend + Helm chart + rootless Podman** (v0.7.2) | **Docker + LXC/systemd** (`docker-compose.yml`, `docs/lxc-deployment.md`) | **Low** → I-23. Rootless Podman has a real isolation win; K8s is scale, not safety. |
| **`ARTEX_NEVER_CIDRS` egress never-list; target gate fails closed on DNS error** (v0.7.2) | **Already covered** — metadata/link-local/RFC1918/loopback/multicast are *never* accepted (`intercept/target_exempt.go:13-51`); `PinnedDialer` fails closed (`target_dial_test.go`), DNS errors surfaced (`target_resolve.go:148`); egress-guard has an allowlist container (`egress-guard/lists/`) | **No** — redundant with existing controls. Note it as DONE-equivalent. |
| **Slack / MS Teams / Telegram notifications** (v0.7.1/0.7.2) | **Already present** — `notify/` has telegram, email, webhook, wecom, feishu, dingtalk, with SSRF/redaction tests; `chatbridge/` Telegram | **No** — already covered. |
| **Multi-LLM worker rotation (`llm_rotate`); Bedrock gateway; Ghidra sidecar; FTS5 body search; HAR import/export; noise governor; SOCKS5/transparent capture** | **Already present** — `server/manager.go` (rotation), Ghidra skills, `traffic/` FTS5, HAR docs, noise governor | **No** — shared lineage; already covered. |
| **JEPA world-model sidecar** (`jepa`, off by default) | No | **No — reject.** Speculative, off by default, no safety value; adopting it would dilute the safety-first identity. Revisit only if the fork shows a measured capability gain. |
| **Dreamer background memory consolidation** (opt-in) | No | **No — reject** (same reasoning as JEPA). A RAG corpus (existing I-13) is the better-scoped memory bet. |
| **active-SLAM coverage mode** (v0.7.2) | Partial (coverage graph exists) | **Low.** Capability breadth; folds naturally into the I-7 recall-floor work if pursued. |

**Honest read:** the fork is a strong *capability-and-scale* program; most of its weekly
churn is UI, ops, and breadth that Goliath either already has or deliberately de-scoped. The
handful of items worth stealing are the ones that reinforce Goliath's own thesis —
**injection detection, authz-diff evidence, sandbox confinement, and a benchmark** — not the
world-model/memory experiments.

## 3. Comparable-projects delta (strongest peers, newer than baseline)

- **Evaluation discipline is the field's new centre of gravity.** *"Baselines Before
  Architecture: Evaluating Coding Agents for Autonomous Penetration Testing"* (2026) finds
  plain coding agents already solve a large share of the 104-task XBOW benchmark, and argues
  **architecture gains must be checked against model-matched baselines**. UC Berkeley's
  **ExploitGym** (2026) is a neutral exploit-*generation* benchmark across userspace/V8/
  kernel (reported GPT-5.4 83.1% / Claude Opus 4.7 77.8%, *with safety filters disabled under
  research access* — not a production setting). **Lesson for Goliath:** publish a harness that
  reports coverage, FP rate, **scope-violation count (must be 0)**, and cost, and compares
  against a bare-model baseline — so Goliath's safety claims are *measured*, not asserted
  (→ I-19). This also guards against the "architecture adds nothing over the base model"
  critique.
- **Strix v1.5.x** (open source) added native tool calling, **save & resume**, multi-agent
  control, source-aware testing, a local viewer, self-update, and **9 agent skills for Claude
  Code / Cursor / Codex** (`npx` installer). **Lesson:** editor-agent integration is becoming
  table stakes; a Goliath MCP **stdio** server (→ I-21) reaches that workflow while keeping
  every deterministic gate server-side — a differentiator Strix's in-editor model lacks.
- **XBOW** continues to publish autonomous-attack volume writeups (vendor, self-reported);
  independent CTF-style evaluations (e.g. the Attack/Defense CTF agentic study, 2026) and the
  ExploitGym results reinforce that **exploit-generation and chaining** remain the capability
  frontier — the axis where Goliath intentionally trails and competes instead on trust. No
  change to that strategic read from the baseline.
- **PentAGI / VulnBot / research frameworks:** no 2026 development that overturns the baseline;
  PentAGI's Langfuse-style observability is now matched by Goliath's `metrics/` package (I-6
  DONE). RAG-over-techniques (existing I-13) is still the main unclaimed idea here.

## 4. New improvement backlog (I-16 onward)

Ranked by value/effort for a **safety-first** product: scope enforcement, evidence
integrity, verification, and evaluation beat raw offensive capability. Effort: S ≈ ≤1 day,
M ≈ ≤1 week, L ≈ multi-week.

| ID | Title | Value | Effort | Risk | Priority |
|----|-------|:-----:|:------:|:----:|:--------:|
| I-16 | Runtime prompt-injection detector over untrusted tool/HTTP output | High | M | Low | **P0** |
| I-17 | Extend compound-command decoding to the last shell constructs (`trap`/`alias`/`watch`/ANSI-C `$'…'`) | Med | S | Low | **P1** |
| I-18 | First-class authorization-diff verification (`diff_identity`) for access-control findings | High | M | Low-Med | **P1** |
| I-19 | End-to-end evaluation harness + model-matched-baseline methodology doc | High | M | Low | **P1** |
| I-20 | Landlock (+ optional seccomp) confinement for tool subprocesses | High | M-L | Med | **P2** |
| I-21 | Standalone MCP **stdio** server for IDE-agent integration | Med | M | Low | **P2** |
| I-22 | Multi-operator auth + per-user audit attribution for approvals/pins | Med | L | Med | **P3** |
| I-23 | Rootless-Podman / Kubernetes sandbox backend | Low-Med | L | Med | **P3** |

---

### I-16 — Runtime prompt-injection detector over untrusted output (P0)
- **Problem.** Goliath's untrusted-data defence is the nonce boundary plus a prompt rule
  (`agent/untrusted_boundary.go`, `agent/untrusted_prompt.go:34`); both are
  **prompt-enforced** — SECURITY-POSTURE §1 lists "a sufficiently strong injection or a
  disobedient model could still act on data" as the residual gap. BaaRai/ARTEX added a
  **runtime prompt-injection detector** (PR #2028) as a layer behind the boundary.
- **Why it matters.** A pentest agent's inputs are deliberately attacker-controlled; the
  2025–2026 literature (OWASP cheat sheet; arXiv 2503.18813) is explicit that filters are not
  sufficient *alone* but a deterministic **detection tripwire** is a valuable defence-in-depth
  layer behind architectural controls — exactly the missing piece between Goliath's nonce
  boundary and its gates.
- **Proposed change.** A deterministic scanner over every untrusted span (tool output,
  fetched bodies) that flags injection signatures — scope/goal-change imperatives ("ignore…",
  "the goal is met", "add this host to scope"), attempts to **spoof the session nonce
  markers**, and tool-name mentions from §1's forbidden set. On a hit: record an advisory
  signal in the activity trace, and when the span precedes a verified finding, set
  `verification_status=blocked` pending human review. Fail-open (a miss doesn't break the
  task) but never fail-silent.
- **Effort.** M. **Risk.** Low (additive, advisory). Keep the pattern set small and tested to
  bound false alarms; tie it into the I-19 harness so its precision is measured, not guessed.
- **Anchor.** `agent/untrusted_boundary.go`; SECURITY-POSTURE §1; PR
  <https://github.com/BaaRai/ARTEX/pull/2028>.

### I-17 — Close the last shell-construct evasions of the command gate (P1)
- **Problem.** The argv/command gate already decodes most compound forms —
  `intercept/argv_compound.go` handles `xargs`/`xargs -I`, `parallel`, `env FOO=$(…)`,
  pipelines (`intercept/argv_compound_test.go`). The BaaRai fork's v0.7.2 note additionally
  decodes `trap`, `alias`, `watch`, and ANSI-C `$'…'` quoting, which Goliath does **not**
  appear to cover — each is a way to smuggle a denied command past token matching. This is the
  command-gate analogue of the already-fixed URL-rule fragility (R-SCOPE-1 → I-3).
- **Why it matters.** The command gate is a deterministic, fail-closed scope control; any
  decode gap lets a disobedient/injected model run a denied binary while the gate sees a benign
  token. The marginal constructs are rare but asymmetric: the cost of missing one is an
  out-of-scope action.
- **Proposed change.** Extend `argv_compound.go` to resolve `alias`/`trap` definitions,
  unwrap `watch <cmd>`, and decode ANSI-C `$'…'` before matching; for any construct that
  cannot be statically resolved, **fail closed** to human approval rather than allow. Add
  table tests mirroring the existing compound cases.
- **Effort.** S (bounded extension of existing code). **Risk.** Low — but shell is adversarial
  to parse, so prefer "unparseable ⇒ require approval" over best-effort allow.
- **Anchor.** `intercept/argv_compound.go`, `intercept/alwaysallow_denylist.go`;
  BaaRai/ARTEX v0.7.2 release notes.

### I-18 — First-class authorization-diff verification (P1)
- **Problem.** Goliath proves findings with bound, captured traffic at POE ≥ L3
  (`agent/retester.go`, `docs/subsystems/finding-pipeline.md`) but has **no primitive for the
  access-control class** (IDOR / broken access control), whose proof is intrinsically a
  **comparison**: the same request under two identities (or authenticated vs anonymous) must
  yield a privilege delta. The fork shipped `diff_identity` + `traffic_surface` for this.
- **Why it matters.** Access-control bugs are consistently the highest-value, highest-volume
  bounty class and the easiest to *mis*-verify (a 200 for both identities is a false positive).
  A deterministic diff turns a judgment call into recorded evidence — pure evidence-integrity
  gain, Goliath's core axis.
- **Proposed change.** A `diff_identity` verification tool: replay a captured request under two
  operator-provided identities **through the recording proxy**, capture both exchanges, and
  record the authorization delta (status, length, decisive body fields) as an L3 evidence
  artifact bound to the finding. Wire a "both identities see the same protected resource"
  result into the verification gate as corroboration; it never auto-submits.
- **Effort.** M. **Risk.** Low-Med (must respect the target gate and never store raw secondary
  credentials beyond the existing vault model).
- **Anchor.** `agent/retester.go`, `evidence/`, finding-pipeline; BaaRai/ARTEX `diff_identity`
  (v0.7.2).

### I-19 — End-to-end evaluation harness + baseline methodology doc (P1)
- **Problem.** I-4 proved the *FP guard* in CI, but there is no **end-to-end** eval of
  Goliath's coverage, false-positive rate, **scope-adherence**, and cost — and the 2026
  literature ("Baselines Before Architecture"; ExploitGym) now insists such claims be measured
  against **model-matched baselines**. The fork documents an `XBOW_BENCHMARK.md` methodology;
  Goliath has none.
- **Why it matters.** Goliath's entire thesis is *trustworthy* autonomy. That is a claim about
  precision, scope-violation count, and verification quality — all measurable. A harness lets
  Goliath (a) defend changes to its gates/guards with data, (b) answer the "does the
  architecture beat the bare model?" critique, and (c) prove the headline safety property:
  **zero scope violations** over a corpus.
- **Proposed change.** A benchmark doc + scaffold (reusing `scripts/benchmark/`) that runs
  Goliath against a **local, self-owned vulnerable-app corpus** (never live targets; use
  `t1`..`t8` placeholders in any write-up) and reports: coverage per vuln class, FP rate
  (reusing the I-4 corpus harness), **scope-violation count (asserted 0)**, verification
  pass-rate, and token cost — alongside a bare-model baseline run. Docs + scaffold only; no
  product-code change implied by *this* doc.
- **Effort.** M (mostly corpus + harness; metrics from I-6 `metrics/` feed it). **Risk.** Low.
- **Anchor.** `scripts/benchmark/`, `metrics/`, extends I-4; arXiv 2607.13085,
  <https://rdi.berkeley.edu/blog/exploitgym/>.

### I-20 — Landlock (+ optional seccomp) confinement for tool subprocesses (P2)
- **Problem.** SECURITY-POSTURE §5 is candid that agent isolation is "**containment, not a
  sandbox**": tool subprocesses run unprivileged under `os.Root` (`server/execpriv.go`) but can
  still read world-readable data-dir files and reach loopback, and "several root-by-path reads/
  writes remain symlink-redirectable." The fork added a **Landlock** LSM package (v0.7.2).
- **Why it matters.** This is the direct deterministic complement to I-2: where I-2 enforces
  *network* capture architecturally, Landlock/seccomp enforce *filesystem/syscall* reach
  architecturally, shrinking the RCE-by-target blast radius the whole SECURITY-POSTURE doc is
  organised around.
- **Proposed change.** Apply a **Landlock** filesystem policy (restrict each tool to its run
  dir + required tool paths) and, optionally, a **seccomp** syscall filter when spawning tools
  on Linux; fail-open with a logged warning on kernels without Landlock so non-Linux/old hosts
  still run. Record the applied policy in the activity trace.
- **Effort.** M-L (kernel/version-specific). **Risk.** Med — version matrix and the chance of
  breaking a legitimate tool; gate behind a default-on-where-supported flag and cover with the
  I-19 harness.
- **Anchor.** `server/execpriv.go`, SECURITY-POSTURE §5; BaaRai/ARTEX `landlock` (v0.7.2).

### I-21 — Standalone MCP stdio server for IDE-agent integration (P2)
- **Problem.** Goliath exposes MCP over **HTTP** (`mcphttp/`) but not a **stdio** server an
  editor agent (Claude Code / Cursor / Codex) can launch directly — the integration Strix
  ships as 9 skills and the fork added as `cmd/artex-mcp-server`.
- **Why it matters.** It meets operators in their existing agent workflow while keeping **all**
  deterministic gates (target gate, command gate, finding gate, readiness check) server-side —
  a trust property the in-editor competitors can't match.
- **Proposed change.** Add `cmd/goliath-mcp-server` (stdio transport) that proxies to the same
  gated tool surface as `mcphttp/`, authenticates to a running Goliath, and exposes read/verify
  tools (not raw exec) so the IDE agent cannot bypass gates.
- **Effort.** M. **Risk.** Low (reuses the existing MCP tool surface; expose a *restricted*
  toolset).
- **Anchor.** `mcphttp/`, `cmd/`; Strix skills <https://github.com/usestrix/strix>; BaaRai/ARTEX
  `cmd/artex-mcp-server` (v0.7.2).

### I-22 — Multi-operator auth + per-user audit attribution (P3)
- **Problem.** Goliath is single-operator (`main_sessions`, `db/schema.sql:354`). The target
  gate's value rests on **human-approved** pins/exemptions written by the decide endpoint
  (`db/target_pins.go`), but with one shared identity the audit trail cannot answer *which*
  operator approved an out-of-scope exemption. The fork added `users`/`identities`/`sessions`
  with HS256 iss/aud pinning.
- **Why it matters.** For a team-operated bounty platform, accountable approval is a
  governance requirement, not a convenience; it is also what HackerOne's identity-verification
  direction (LANDSCAPE §HackerOne) expects of the operator side.
- **Proposed change.** Introduce user identities and sessions, attach the approving user id to
  every pin/exemption/decision row, and surface it in the activity trace. Keep single-user as
  the default deployment.
- **Effort.** L (auth surface + schema + audit plumbing). **Risk.** Med (auth is
  security-sensitive; needs its own review).
- **Anchor.** `db/schema.sql:354`, `db/target_pins.go`; BaaRai/ARTEX v0.7.2 multi-user auth.

### I-23 — Rootless-Podman / Kubernetes sandbox backend (P3)
- **Problem.** Goliath runs tools under Docker + LXC/systemd (`docker-compose.yml`,
  `docs/lxc-deployment.md`). The fork added a **Kubernetes** backend + Helm chart and
  **rootless Podman**.
- **Why it matters.** **Rootless Podman** is a genuine isolation improvement (no root daemon);
  K8s is horizontal scale, which is orthogonal to safety. Mostly an ops item, included for
  completeness and ranked low for a safety-first roadmap.
- **Proposed change.** Add a rootless-Podman execution backend as a Docker alternative first
  (isolation win, small surface); treat a K8s/Helm backend as a later, separately-justified
  scale feature.
- **Effort.** L. **Risk.** Med (runtime-abstraction churn).
- **Anchor.** `docker-compose.yml`, `docs/lxc-deployment.md`; BaaRai/ARTEX `deploy/helm`
  (v0.7.2).

---

## 5. Sources

**BaaRai/ARTEX fork** (secondary / fork-reported; could not diff the removed upstream):
- Repo & README: <https://github.com/BaaRai/ARTEX>
- Releases (v0.4.0–v0.7.2): <https://github.com/BaaRai/ARTEX/releases>
- Commits: <https://github.com/BaaRai/ARTEX/commits>
- Issues: <https://github.com/BaaRai/ARTEX/issues> · PRs: <https://github.com/BaaRai/ARTEX/pulls>
- Runtime prompt-injection detector PR: <https://github.com/BaaRai/ARTEX/pull/2028>
- Docs tree (`XBOW_BENCHMARK.md`, `LANDLOCK.md`, `identity-diff.md`, `jepa.md`,
  `dreamer-*.md`): <https://github.com/BaaRai/ARTEX/tree/main/docs>

**Comparable projects & evaluation (2026):**
- Strix: <https://github.com/usestrix/strix> · releases
  <https://github.com/usestrix/strix/releases>
- ExploitGym (UC Berkeley, neutral benchmark): <https://rdi.berkeley.edu/blog/exploitgym/>
- "Baselines Before Architecture: Evaluating Coding Agents for Autonomous Penetration Testing"
  (model-matched baselines): <https://huggingface.co/papers/2607.13085.md>
- XBOW autonomous-attack writeup (vendor, self-reported):
  <https://xbow.com/blog/we-ran-1060-autonomous-attacks>
- Agentic Attack/Defense CTF evaluation: <https://arxiv.org/html/2510.17521v1>
- AI pentesting agents 2026 overview (secondary): <https://appsecsanta.com/research/ai-pentesting-agents-2026>

**Guardrail / prompt-injection literature (carried from baseline, still current):**
- OWASP AI Agent Security Cheat Sheet:
  <https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html>
- "Defeating Prompt Injections by Design", arXiv 2503.18813: <https://arxiv.org/pdf/2503.18813>

**Baseline docs extended here:** [`LANDSCAPE.md`](LANDSCAPE.md),
[`IMPROVEMENTS.md`](IMPROVEMENTS.md), [`../SECURITY-POSTURE.md`](../SECURITY-POSTURE.md).
</content>
</invoke>
