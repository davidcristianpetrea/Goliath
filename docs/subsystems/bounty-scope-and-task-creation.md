# Subsystem deep-dive: bounty scope parsing & task creation

> Code-grounded with `file:line`. Covers how a pasted bug-bounty program brief
> becomes a `ParsedBounty`, and how that becomes a task with `task_scope` rows and
> `task_intercept_rules`.

## Stage 1 — Parse a brief (`server/bounty_parse.go`)

The endpoint `parseBountyBrief` (`bounty_parse.go:78`) accepts raw program text
(≤ 256 KiB, `maxBountyParseBytes`, `bounty_parse.go:48`) and a format hint, and
returns a structured `ParsedBounty` (`bounty_parse.go:31`).

### Format detection and deterministic parse

`detectBountyFormat` (`bounty_parse.go:117`) recognises three input shapes and
routes to the matching parser (`parseBountyDeterministic`, `bounty_parse.go:133`):

- **`burp_json`** — a Burp Suite scope export. `parseBurpScopeJSON`
  (`bounty_parse.go:201`) reads `target.scope.include/exclude`, unescaping the
  host regexes (`unescapeBurpHost`, `bounty_parse.go:247`) into
  domain/wildcard/ip kinds.
- **`h1_csv`** — a HackerOne structured-scope CSV. `parseHackerOneCSV`
  (`bounty_parse.go:271`) keys off the `identifier` / `asset_type` /
  `eligible_for_submission` columns; `eligible=false` → out-of-scope.
- **`text`** (default) — free-text policy pages. `parseBountyFreeText`
  (`bounty_parse.go:341`) section-tracks "in scope" vs "out of scope" headings and
  extracts wildcards, CIDRs, mobile app IDs and domains with dedicated regexes
  (`bounty_parse.go:51-58`).

### What it extracts

`ParsedBounty` (`bounty_parse.go:31-46`) carries: program name/platform/URL,
bounty range, description, a generated testing **goal**, `in_scope` /
`out_of_scope` assets (each `{value, kind, note}` where kind ∈
`domain|wildcard|url|mobile|ip|cidr`), **deny/allow constraints**, **credentials**,
and an `ai_used` flag.

- **Deny constraints are policy-derived** (`bounty_parse.go:467-486`): phrases
  like "denial-of-service", "social engineering", "missing security header",
  "rate-limiting", "SPF" in the brief generate crisp "Do NOT ..." rules. These
  encode the program's rules of engagement into machine-usable constraints.
- **Credentials** (test accounts, OTPs, member phone numbers) are extracted when
  the brief provides them (`bounty_parse.go:441-464`). These feed
  `task_credentials` (`db/schema.sql:1419`), stored local-only and UI-masked.
- **Platform boilerplate is filtered** (`isPlatformBoilerplate`,
  `bounty_parse.go:489`; `platformBoilerplateHosts`, `bounty_parse.go:61`): the
  parser never lets `hackerone.com`, `bugcrowd.com`, doc/CVE hosts etc. leak into
  in-scope assets.

### Optional LLM pass

If a global provider is configured and `use_ai` is not disabled, `parseBountyWithLLM`
(`bounty_parse.go:525`) asks the model to extract the same structure from up to
24 000 chars, with an explicit instruction set that re-states the boilerplate
exclusions. Results are merged over the deterministic parse (`mergeBountyResults`,
`bounty_parse.go:578`), which **preserves deterministic CSV/Burp entries** and
re-filters boilerplate on the AI output. Any LLM failure degrades gracefully to the
deterministic result with an `AIWarning` (`bounty_parse.go:106-112`).

**Design note:** deterministic-first with LLM-as-enrichment is the right default —
scope extraction is safety-critical, and the deterministic parser is the floor the
LLM can only improve on, never silently replace.

## Stage 2 — Create the task (`server/manager.go` → `db/tasks.go`)

The UI presents the parsed scope for operator review, then creates a task.
`CreateTaskWithOptions` (`db/tasks.go:186`) commits, in **one transaction**:

1. An `explorations` row and an **origin fact node** (`exploration_nodes` with
   `state='origin'`) holding the original description + goal
   (`db/tasks.go:201-218`). Goals, intents and findings descend from it.
2. The `tasks` row (`db/tasks.go:262-266`) with its options:
   `coverage_enabled`, `plan_quiet_mode`, `llm_rotate`, and **`target_gate`**
   (default off, `db/tasks.go:261`).
3. Task relations, companies, LLM profile chain, and **`task_intercept_rules`**
   (`insertTaskInterceptRules`, `db/tasks.go:277`). These are the task-level
   block/allow rules — the parsed **out_of_scope** assets become `action='block'`
   rules; allow rules can whitelist.

`task_scope` rows (the range boundary) are seeded from the in-scope assets and
then auto-accumulated by the agent's `insertAssets` hook as discovery proceeds
(see `scope-enforcement.md` §3; `agent/tools.go:283-285`).

### The mapping, summarised

| Parsed brief field | Becomes | Table |
|--------------------|---------|-------|
| `in_scope[]` | seed assets + range boundary | `assets`, `task_scope` |
| `out_of_scope[]` | block rules | `task_intercept_rules (action='block')` |
| allow/whitelist | allow rules | `task_intercept_rules (action='allow')` |
| `deny_constraints[]` | operation constraints | `task_constraints` |
| `goal` | task goal | `tasks.goal`, origin fact |
| `credentials[]` | test accounts | `task_credentials` |

## Hardening applied (branch `davidcristianpetrea/ScopeHardening`)

The brief→task mapping now runs **server-side** behind one endpoint,
`POST /api/bounties/create-task` (`server/createTaskFromBounty`,
`server/bounty_task.go`), instead of in the review UI, so scope enforcement
cannot be weakened by a client bug and is covered by Go tests
(`server/bounty_scope.go`, `server/bounty_scope_test.go`):

- **Out-of-scope → host/CIDR block rules (I-3).** `bountyBlockRules` derives
  `exact_domain`+`fuzzy_domain` (host and subdomains), `cidr`, or `exact_ip`
  rules from each out-of-scope asset — including the hostname of a URL asset —
  instead of a string-fragile `exact_url`/`fuzzy_url` rule (closes R-BOUNTY-1).
- **In-scope pre-seed (F2, SH-1).** `bountyInScopeExemptions` writes exact
  `(host, port)` target-gate exemptions for each concrete in-scope host/IP on
  ports 80/443 so a gated brief-task reaches its own in-scope hosts without a
  per-host approval storm. They are stored **per task** (`task_target_exempt_hosts`,
  consulted under the task scope like `target_pins`), so they never leak to another
  task. Wildcards and CIDRs are left to raise approval.
- **Gate default-on (I-1).** `TaskCreateOptions.FromBounty` makes a brief-created
  task default `target_gate` on (operator may opt out); see
  `scope-enforcement.md` and `db/tasks.go resolveTargetGate` (closes R-BOUNTY-2).

## Latent risks (for IMPROVEMENTS.md)

- **R-BOUNTY-1 — Out-of-scope → block rule kind choice.** If an out-of-scope
  entry is captured as a URL rather than a host, the resulting `exact_url`/
  `fuzzy_url` block rule is string-fragile at the network gate (see
  `scope-enforcement.md` R-SCOPE-1). The parser knows each entry's `kind`; it
  should prefer emitting domain/CIDR block rules over URL block rules wherever the
  asset is a host.
- **R-BOUNTY-2 — Target gate not auto-enabled from a brief.** A task created from
  a parsed bounty does not turn on `target_gate` by default (`db/tasks.go:261`
  needs an explicit opt-in). For the autonomous-bounty use case, defaulting the
  gate **on** for brief-created tasks would make the out-of-scope list enforced at
  the network layer, not only at finding time.
- **R-BOUNTY-3 — Free-text domain TLD allow-list is finite.** `reBountyDomain`
  (`bounty_parse.go:53`) enumerates a fixed TLD set; a program on an unusual TLD
  (e.g. a country code not listed) is silently missed by the deterministic path and
  relies on the LLM pass. Widen or make data-driven.
