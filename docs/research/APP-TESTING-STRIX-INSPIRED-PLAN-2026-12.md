# App-testing capability: audit + Strix-inspired integration plan (2026-12)

Status: research + design. **No product-code change is proposed here as built** — this
is the plan we review before any build. Every phase below is additive and preserves
all third-party-protecting safety gates.

Scope note: this repo is public. No live bug-bounty target is named anywhere in this
doc; where an example target is unavoidable it is written `t1`..`t8` or
`example.com`.

---

## 1. Capability audit — what Goliath does today

Verdict up front: Goliath is **not** missing basic app access. It already drives a
real browser, autonomously maps a modern SPA/MPA's API surface, carries a structured
API-layer attack playbook, reverse-engineers mobile/binary app packages, and gates
findings behind a server-verified proof model that is, on the validation axis,
**stronger than most of the open peers surveyed**. The genuine gap is narrow and
specific (see §3): there is no structured, browser-rendered **web-vuln** playbook
corpus (XSS/CSRF/SSTI/SSRF-via-app/clickjacking/CORS/upload/path-traversal/proto-
pollution), and no single "web-app engagement" preset that chains the pieces.

### 1.1 How the agent drives the browser

- A built-in MCP server named `browser` runs the `playwright-mcp` binary (headless
  chromium): `db/browser_mcp.go:11-21`. It is seeded with `["--headless","--browser",
  "chromium"]` and the row is normalised from the stock `npx @playwright/mcp` form to
  the image's global binary (`db/browser_mcp.go:49-131`, rationale `db/db.go:325-340`).
  The agent calls its tools (navigate/click/fill/snapshot/screenshot/eval/network) over
  the MCP HTTP client (`mcphttp/client.go`).
- Crucially, the recording MITM proxy + CA are **injected onto the browser MCP** at
  runtime, on and off with the global capture switch: `server/manager.go:592,613`
  (`syncBrowserMCPProxy`). So every page load and XHR the agent drives becomes
  recorded, searchable traffic evidence — the browser is wired into the same
  capture/evidence spine as everything else, not a side channel.
- A second, richer browser surface ships as the `playwright-cli` skill
  (`skills/playwright-cli/SKILL.md`): full navigation, forms, DOM `eval`, cookies /
  localStorage / sessionStorage, `state-save`/`state-load` auth reuse, request
  **routing/mocking**, console/request inspection, tracing and video. It is seeded
  **invisible by default** (`db/db.go:431` comment; `builtinSkillVisibility`), i.e.
  the operator turns it on per-agent.

Takeaway: click/fill/navigate/screenshot/eval + storage + network interception are all
already exposed and already evidence-bound. Nothing in Phase 1 needs to rebuild this.

### 1.2 Crawl / spider coverage

Goliath does **autonomous** attack-surface mapping, not only single-page actions — via
the `api-recon` skill (`skills/api-recon/SKILL.md`), which is seeded visible to the
`pentest` and `worker` agents (`db/db.go` `builtinSkillVisibility`):

- MPA path: a stdlib BFS same-origin spider (`skills/api-recon/scripts/spider_mpa.py`:
  bounded `--max/--depth`, authed via `--cookie`, excludes destructive links).
- SPA path: static bundle harvest (webpack/Vite manifest → lazy chunks → `api_static.txt`
  / `routes.txt`) plus a Puppeteer **runtime harvester** with document-start preload
  hooks (`runtime_harvest.js`, `preload.js`) that stub bootstrap endpoints to pry the
  SPA into its post-login shell and record every outbound XHR/fetch/WS/SSE, a
  parameter-trigger matrix, and a **permission-tree restoration** phase for
  role-gated routes.
- Output is written to the asset store via `insert_assets` (services + endpoints).

This is a genuinely sophisticated discovery pipeline. The one structured boundary it
deliberately enforces: `api-recon` is **recon only** — it mock-stubs client-side auth
and records outbound requests, and explicitly refuses injection/exploitation
(`skills/api-recon/SKILL.md` "Boundaries and prohibitions").

### 1.3 Auth / session handling

Three complementary routes, all already present:

- **Operator-authenticated capture**: the `extension/` MV3 "Goliath Traffic Capture"
  — a human browses authenticated and the traffic becomes agent-visible evidence.
- **Browser state reuse**: `playwright-cli` `state-save`/`state-load` and the
  cookie/localStorage commands let an agent persist and reload an authenticated
  context (`skills/playwright-cli/SKILL.md` "Storage").
- **Sealed task credentials**: a per-task credential vault (`task_credentials`) applied
  server-side as HTTP Basic for identity-scoped replay; a secondary credential is never
  accepted inline, persisted or logged (`server/finding_authzdiff.go:41`).

### 1.4 Vuln detection — structured playbooks vs free-form

Mixed, and this is where the gap lives:

- **API layer — structured.** `skills/api-security/SKILL.md` is a real 10-phase
  playbook: auth (JWT alg-none/key-confusion/kid, OAuth redirect/state/PKCE),
  authorization (BOLA/IDOR/BFLA with two-session replay), GraphQL abuse, REST input
  validation (NoSQLi, SSRF via URL params, HPP, mass assignment, Content-Type/XXE),
  business-logic & TOCTOU, WebSocket (incl. CSWH), rate-limit trust confusion, data
  exposure, regression handoff. Adapted from `zhaoxuya520/reverse-skill` (MIT) — clean
  license. It enforces the house rules inline (access-control finding needs a second
  account; no DoS; no real-data exfil).
- **Source / binary / mobile — structured.** `codeaudit` (white-box source → sink),
  `rea` (RE of ELF/PE/Mach-O/**APK/IPA/HAP**/WASM/JS bundles via a host MCP —
  Goliath's real **mobile** app foundation), `patch-diff`, `php2shell` (one concrete
  LFI→RCE chain), `bbot-recon`, `scopesentry`, `third-party-code-review`.
- **Knowledge pack — IDs, not playbooks.** `knowledge/` embeds OWASP WSTG (133), CWE
  (956), MITRE ATT&CK (706) behind a read-only `knowledge_lookup` tool
  (`knowledge/README.md`): stable identifiers to plan against and cite, not attack
  procedures.
- **Browser-rendered web-vuln layer — free-form.** There is **no** structured
  playbook for the classes whose proof lives in a rendered page / the DOM / the
  browser: reflected/stored/**DOM XSS**, CSRF (as a browser flow), clickjacking,
  **SSTI**, SSRF reached through an app feature, open redirect, CORS misconfig,
  file-upload, path traversal, prototype pollution, web-cache deception. Today the
  agent handles these with free-form LLM reasoning over the playwright surface + WSTG
  IDs. That works but is uneven and un-auditable per class.

So: structured where the surface is HTTP/API/source/binary; free-form exactly where
Strix's 30-file vuln corpus is strongest (the browser-rendered classes).

### 1.5 Validation / PoC loop — the strong part

Before a finding is trusted, Goliath runs a multi-stage, **code-owned** gate that is
hard to fool and does not rely on the model's self-report:

- **Proof-of-exploitation levels + verbatim quote check.** The reporter declares
  `poe_level` 0-4 and `evidence_quotes`; **L3 (data actually extracted) is the minimum
  for a verified finding**, and the server checks each quote **verbatim against the
  bound captured-traffic body** — a quote the model cannot produce from real captured
  traffic fails, and the finding stays unverified (`agent/finding_workflow.go:257-260`).
  "Do not raise poe_level to get a verified status" is enforced, not just asked.
- **Finding scope gate.** `report_finding` is rejected before it enters the table if it
  targets a blocked/out-of-scope host, and the gate **fails closed** on any rule-load
  error (`agent/finding_gate.go:28-98`).
- **Access-control corroboration (authzdiff).** For IDOR/BOLA, a captured request is
  replayed under two sealed identities through the recording proxy and only after the
  target gate approves the URL; same-success → corroborated, denied/different →
  likely-false-positive, nothing-to-compare → inconclusive. It **never auto-submits**
  and **never** upgrades status on its own (`server/finding_authzdiff.go:41`, exposed to
  the retest agent as `diff_identity`).
- **Retest sessions.** A dedicated retest agent re-verifies a filed finding with an
  adversarial five-axis argue-the-opposite step and records
  reproduced/fixed/inconclusive (`agent/retester.go`, `db/finding_retests.go`).
- **Prove-goal binding.** A finding only closes an HTTP goal once it has a
  server-verified bound `traffic_ref` matching its asset host (`finding_workflow.go`).

Comparison that matters: Strix/XBOW validate by **generating and running a PoC
exploit** and (XBOW) a separate reproducibility validator. Goliath instead **binds the
claim to independently-captured traffic and verifies quotes against it** — a different,
and in the bounty context arguably safer, basis for "real". These are complementary,
not redundant.

### 1.6 App-tuned reporting

`report/report.go` renders a Markdown pen-test report: findings sorted by severity with
vuln-class, summary, PoC/evidence block, and — grafted from the standalone findings row
— **honest proof-strength bullets incl. their gaps** and a stale-evidence notice
(`report/report.go:41-134`, `report/quality.go`). Reporting is finding-centric and
proof-aware; it is not web-app-class-structured (no per-class remediation templates,
no SARIF), but it is sound.

### 1.7 Safety gates inventory (MUST be preserved by every proposal)

| Gate | Where | What it guarantees |
|---|---|---|
| Command approval (closed-judge) | `intercept/closed_judge.go:14-45` | Code owns the decision from a fixed yes/no/unknown question set; the model cannot talk its way past |
| Tool intercept (allow/deny/ask) | `intercept/intercept.go:1-29`, `guard/guard.go:1-8` | User-configurable PreToolUse gate; destructive/exfil via seeded DB rules |
| Target / scope gate | `intercept/target_gate.go`, `guard/` | Out-of-scope / unpinned target refused; nothing dialed on refusal |
| Finding scope gate | `agent/finding_gate.go` | Out-of-scope findings rejected pre-insert, fail-closed |
| Proof gate (poe + verbatim quotes) | `agent/finding_workflow.go:257-260` | No verified finding without L3 evidence quoted from captured traffic |
| authzdiff corroboration | `server/finding_authzdiff.go` | IDOR proof without auto-submit / auto-verify |
| Prompt-injection detector | `injection/` (CHANGELOG I-16) | Untrusted output can't flip scope/goal/verify |
| never-auto-submit / never-disclose | pipeline-wide | Human submits; agent never files to the program |

---

## 2. Peer survey

Sources are the projects' own READMEs / LICENSE files / platform pages, read
2026-12-28. Licensing is called out because this repo is **public and AGPL-3.0**:
reimplementing an *idea* is fine; copying copyleft (or non-commercial) source text
verbatim into this repo is not.

### 2.1 Strix — `usestrix/strix` (Apache-2.0)

The reference target. Python 3.12, a "graph of agents" (a root agent spawns
specialists; each loads **up to 5 skills** injected into its prompt). Tooling:
`agent_browser` (Playwright), a Caido HTTP interception proxy, shell, scanners
(nmap/nuclei/httpx/ffuf/katana/sqlmap), MCP, notes, `threat_model`, coverage,
reporting. Everything runs in a **Docker sandbox** (`strix/runtime`, `containers/`).
Inputs include URL, repo, and **OpenAPI/Swagger/Postman** (it tests declared endpoints
instead of only crawling).

The crown jewel for us is the **vuln-skill corpus**: `strix/skills/vulnerabilities/`
has **30 markdown playbooks** — xss, sql_injection, nosql_injection,
query_language_injection, ssrf, ssti, xxe, rce, idor,
broken_function_level_authorization, csrf, authentication_jwt, path_traversal_lfi_rfi,
open_redirect, prototype_pollution, race_conditions, business_logic, mass_assignment,
http_request_smuggling, header_injection, insecure_deserialization,
insecure_file_uploads, information_disclosure, subdomain_takeover, browser_security,
weak_password_detection, argument_injection, semantic_confusion,
agentic_system_security, llm_prompt_injection — plus framework/technology/protocol
skill packs. Each skill is required to carry advanced techniques, payload examples and
**validation methods**. Validation overall is a "custom exploit runtime" (Python
sandbox for writing + running PoC exploits); reporting emits `penetration_test_report.md`,
per-finding markdown, `vulnerabilities.json` and **SARIF 2.1.0**, with CVSS + OWASP
classification.

License: **Apache-2.0** — permissive, so even verbatim reuse is legally possible *with
attribution/NOTICE*, but we will still **reimplement** the playbook content in Goliath's
own voice and bind it to Goliath's gates rather than copy prose (cleaner provenance in
a public AGPL repo, and the payloads must be rewritten to our house safety rules
anyway). Cloud/Enterprise are separate proprietary products — out of scope.

### 2.2 PentAGI — `vxcontrol/pentagi` (MIT)

Go backend + React, Postgres/pgvector memory, optional Neo4j knowledge graph. Runs
20+ CLI tools (nmap/metasploit/sqlmap) inside per-flow **Docker sandboxes**, with a
mentor/adviser that intervenes on repetitive tool-call loops. Deliberately **free-form**
— "not a CALDERA-style BAS with predefined campaigns"; no vuln-class modules, no
built-in validation step. Reports: web view / Markdown / PDF. License **MIT**. Useful
idea to borrow: the **loop-stagnation adviser** (Goliath has analogues in
`agent/stagnation_test.go` / antipoll). Not a source of app-vuln structure.

### 2.3 Nebula — `berylliumsec/nebula` (BSD-2-Clause)

A supervised **harness** that wraps coding-agent backends (Codex/Claude/…) rather than
shipping attack modules — "ships no attack playbooks." Execution modes Host / Docker
(Kali) / SSH; a native intercepting proxy; per-command **receipts** (hash, policy,
network access, exit, full output); signed PDF reports with evidence hashes; an
optional **independent reviewer** in a fresh session whose open must-dos block
completion. License **BSD-2-Clause**. Borrow-worthy ideas: per-command receipts
(Goliath's audit log is close) and the independent-reviewer-blocks-completion pattern
(close to Goliath's retest + proof gate). Not a vuln-corpus source.

### 2.4 Vulnhuntr — `protectai/vulnhuntr` (**AGPL-3.0**)

LLM + static analysis over **Python** source: builds the call chain from remote input
to sink, does a vuln-class-specific second pass, requests more code context until the
chain is whole, then emits reasoning + a text PoC + a **confidence score** (≥7
investigate, ≥8 likely). Covers LFI/AFO/RCE/XSS/SQLi/SSRF/IDOR. No sandbox; the PoC is
**not executed** (confidence is the only validation signal). License **AGPL-3.0** —
same copyleft as Goliath, so code reuse is *compatible* but still better reimplemented;
its real lesson is the **context-expanding call-chain loop**, which maps onto
`codeaudit`. Complementary to, not overlapping with, the browser gap.

### 2.5 hackingBuddyGPT — `ipa-lab/hackingBuddyGPT` (MIT)

Academic framework; privesc-focused, plus web/API use-cases. Its durable idea is
**ground-truth success checks** (`check_command_success` with a uid check) rather than
trusting the model — the same philosophy as Goliath's poe/quote gate. MIT. Not a
vuln-corpus source.

### 2.6 CAI — `aliasrobotics/cai` (split license — **non-commercial research-only**)

Archived (Aug 2026). Built on `openai-agents-python`. **License trap**: only
`src/cai/agents` is MIT; the rest is "non-commercial research and academic purposes"
with commercial use prohibited. **Do not copy CAI source** into this repo. Treat as
read-only inspiration (multi-agent handoffs, guardrails) and nothing more.

### 2.7 XBOW (commercial — platform pages only)

Persistent **coordinator** + short-lived, single-objective **attack agents** retired
after each mission; a six-stage loop Learn→Map→Coordinate→Attack→**Prove**→Verify.
Documented safety controls worth mirroring: a **safety judge reviews every action
before execution**, a command checker blocks destructive behavior, production-safe
checks "prove exploitability without modifying data," scope allowlists, rate limits, a
testing window, and **independent validators confirm each exploit is reproducible
before a finding surfaces**. Goliath already has close analogues of all of these
(closed-judge, intercept rules, target gate, poe/quote gate, authzdiff). Commercial —
ideas only.

### Peer scorecard (relative to Goliath)

| Capability | Strix | PentAGI | Nebula | Vulnhuntr | XBOW | **Goliath today** |
|---|---|---|---|---|---|---|
| Agent-driven browser | yes | scraper | yes | n/a | yes | **yes + evidence-bound** |
| Autonomous crawl/API map | agent-driven | partial | agent | n/a (src) | yes | **yes (api-recon)** |
| Structured API-vuln playbook | yes | no | no | no | yes | **yes (api-security)** |
| Browser-rendered web-vuln playbooks | **30 skills** | no | no | partial (src) | yes | **gap** |
| Mobile/binary app RE | no | no | no | no | no | **yes (rea)** |
| Validation basis | run PoC | none | reviewer | confidence | run PoC + validator | **captured-traffic quote gate + authzdiff** |
| Sandbox isolation | Docker | Docker | Docker/Kali | none | yes | container + proxy/egress gates |
| Reporting | md+SARIF | md/PDF | signed PDF | text | verified+trace | md, proof-aware (no SARIF) |
| License | Apache-2.0 | MIT | BSD-2 | AGPL-3.0 | commercial | AGPL-3.0 |

---

## 3. Gap analysis

Honest reading: Goliath matches or beats the open peers on browser access, crawl,
API-vuln structure, mobile/binary RE, validation rigor, and safety. It should **not**
rebuild any of that. The gaps worth closing, in value order:

1. **No structured browser-rendered web-vuln playbook corpus.** The single clearest
   gap vs Strix. XSS (reflected/stored/DOM), CSRF, clickjacking, SSTI, SSRF-via-app,
   open redirect, CORS, file-upload, path traversal, prototype pollution, web-cache
   deception are handled free-form. These are the highest-frequency bug-bounty web
   classes. **High value, low-moderate effort** (knowledge content, not new engine).

2. **No one-shot "web-app engagement" preset.** `db/task_templates.go` carries no
   seeded app-pentest template; recon→hunt→validate→report must be assembled by hand
   each time. A seeded template (plus per-class visibility wiring) makes the capability
   discoverable and repeatable. **High value, low effort.**

3. **No per-vuln-class skill routing / coverage.** Strix picks ≤5 skills per sub-agent
   and tracks coverage; Goliath has a coverage ledger and per-agent skill visibility
   but no vuln-class-indexed routing so the agent reliably loads the right web-vuln
   playbook for the surface in front of it. **Moderate value, moderate effort.**

4. **No structured DOM/XSS proof helper.** XSS proof today is free-form `eval`. A thin,
   evidence-bound helper that confirms a DOM sink fired (reusing playwright `eval` +
   the existing evidence path, no auto-submit) would raise XSS-class proof quality to
   match the poe gate's bar. **Moderate value, moderate effort.**

5. **Reporting: no SARIF / per-class remediation.** Nice-to-have for CI/tooling
   interop; low urgency for a human-submitted bounty workflow. **Low value, low effort.**

Explicit non-goals (do not build): a second browser stack, a new crawler, a new
traffic/evidence store, a PoC-exploit auto-runner that could weaken never-auto-submit,
or any sandbox change. Copying copyleft/non-commercial source (Vulnhuntr AGPL text,
CAI proprietary) verbatim.

---

## 4. Phased integration plan

Each phase is independently reviewable and approvable, ordered by value/effort. Every
phase reuses the existing browser MCP, traffic/evidence spine, knowledge pack and
finding/poe gates, and **adds no new safety surface** — findings still flow through the
same scope gate, closed-judge, proof gate, authzdiff and never-auto-submit controls.

### Phase 1 (smallest useful foundation) — Web-vuln skill pack + engagement preset

**What we add.** A new shipped skill — `skills/web-vuln/` (SKILL.md + per-class
reference pages) — covering the browser-rendered classes missing from §1.4:
reflected/stored/DOM XSS, CSRF, clickjacking, SSTI, SSRF-via-app-feature, open redirect,
CORS misconfig, file-upload, path traversal, prototype pollution. Content is
**reimplemented in Goliath's voice** (inspired by Strix's Apache-2.0 corpus and OWASP
WSTG; no verbatim copyleft/non-commercial text), each class citing its WSTG/CWE id via
the existing `knowledge_lookup`, and each carrying Goliath's house rules inline exactly
as `api-security` does (no DoS, no real-data exfil, access-control needs a second
identity, every finding needs a replayable artifact). Plus **one seeded task template**
in `db/task_templates.go` — "Authorized web-app pen test" — chaining api-recon →
web-vuln hunt → validate → report.

**Which packages it plugs into.**
- `skills/web-vuln/` alongside the existing skills; made visible to `pentest`/`worker`
  via `builtinSkillVisibility` (`db/db.go`), same mechanism as `api-recon`.
- Drives the existing `browser` MCP + `playwright-cli` surface (§1.1) — no new tools.
- Cites `knowledge/` WSTG/CWE ids (§1.4); evidence flows through the recording proxy
  (`server/manager.go:592`) to the traffic/evidence store.
- Findings go through `report_finding` → the unchanged scope gate
  (`agent/finding_gate.go`) and poe/quote gate (`agent/finding_workflow.go:257-260`).

**How every safety gate stays intact.** Pure knowledge + a visibility row + a template
row. No change to any gate, tool schema, or auto-submit path. The playbooks *instruct
toward* the existing gates (declare poe honestly, corroborate access-control with
`diff_identity`, never submit). A seeded template row follows the existing
insert-if-absent seed policy so an operator's later edits are never overwritten.

**Effort / risk.** Low. Docs-grade content + two small seed additions. Fully reviewable.
No migration (task_templates table already exists), but if the seed is implemented as a
migration it must add its row to `db/migrate_test.go` `assertEmbeddedApplied` and bump
N; a settings-gated seed (like `builtinSkillVisibility`) avoids even that.

**Why first.** Closes the single clearest gap, is the lowest-risk change in the repo
(no engine, no gate, no new failure mode), and makes the capability David asked about
immediately visible and repeatable.

### Phase 2 — Per-vuln-class skill routing + coverage surfacing

**What we add.** A lightweight mapping from detected surface/asset type (SPA route,
API endpoint, upload form, redirect param, template-rendered field) to the web-vuln
sub-playbook that should load, and a per-class entry in the existing coverage ledger so
"which web-vuln classes were actually exercised" appears in the report's coverage
section.

**Plugs into.** `agent/toolrag.go` / `agent/skill_index*.go` (skill selection),
`agent/coverage_ledger.go` and `report/report.go:117-131` (coverage rendering). No new
store.

**Safety.** Routing only changes which *knowledge* loads; the gates are untouched.
Coverage is descriptive.

**Effort.** Moderate. Touches agent orchestration, so more review than Phase 1.

### Phase 3 — Evidence-bound DOM/XSS proof helper

**What we add.** A thin helper that, for a candidate XSS, uses the existing playwright
`eval` surface to confirm a controlled DOM sink actually executed (e.g. a unique
marker reaching `document`/sink), and records the confirmation as structured evidence
on the finding — raising XSS-class proof to the poe gate's L3 bar without any
auto-submit.

**Plugs into.** `browser` MCP / `playwright-cli` for execution; the finding evidence
path and `poe_level`/quote gate (`agent/finding_workflow.go`) for recording. Mirrors
the pattern of `authzdiff` (`server/finding_authzdiff.go`): a class-specific
corroborator that feeds the gate and **never** auto-verifies or auto-submits.

**Safety.** Same contract as authzdiff — result is advisory evidence; the existing gate
still decides; no new scope-affecting tool; executes only against an in-scope,
target-gate-approved origin.

**Effort.** Moderate. New helper + tests; bounded by the authzdiff precedent.

### Phase 4 (optional) — Reporting interop

**What we add.** SARIF 2.1.0 export and per-class remediation templates in `report/`.
Low urgency (human-submitted bounty flow), sequenced last.

---

## 5. Licensing summary (public AGPL-3.0 repo)

| Project | License | Reuse stance |
|---|---|---|
| Strix | Apache-2.0 | Ideas + reimplemented playbooks (own voice, our safety rules); no verbatim prose |
| PentAGI | MIT | Ideas only |
| Nebula | BSD-2-Clause | Ideas only |
| Vulnhuntr | **AGPL-3.0** | Compatible but reimplement; borrow the call-chain loop idea |
| hackingBuddyGPT | MIT | Idea (ground-truth checks) |
| CAI | **non-commercial research-only** (most of tree) | **Do not copy source**; read-only inspiration |
| XBOW | commercial | Ideas only |

Rule for every phase: no verbatim copy of copyleft or non-commercial source into this
public repo; payload/technique text is rewritten to Goliath's house safety rules and
cited to WSTG/CWE ids via the existing knowledge pack.
