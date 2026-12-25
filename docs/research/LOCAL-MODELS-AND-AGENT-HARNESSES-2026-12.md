# Cost-efficient model backends and coding-assistant integration (2026-12)

> **Scope.** A software-engineering cost-and-operability design. It proposes **no
> product-code change** (this commit adds only this doc) and **weakens no
> safeguard.** Goliath's hard rails — the default-deny **scope/target gate**, the
> **human-approval** step on sensitive actions, and **never auto-submitting** to
> any program — are preserved by every proposal here, and each proposal says *how*.
> Author: engineering design worker. Date: 2026-12-24.

---

## 1. Executive summary & headline recommendation

Goliath already has most of the machinery to run cheaply: the provider layer
speaks Anthropic / OpenAI-compatible / OpenAI-Responses / **Ollama** / a Bedrock
gateway and treats loopback/LAN OpenAI-compatible endpoints as keyless
(`agent/provider.go:149`, `:182`, `:215`); profiles carry per-1M **prices** and a
**failover pool** (`llmpool/pool.go`); and models are already selectable **per
agent role** (`server/task_resolution.go:55`). So "point it at a cheaper model"
is largely a *configuration and reliability* exercise, not a build.

The research turned up one hard, decision-shaping fact: **the mainstream coding
assistants will not host Goliath's own agents on a cheap custom backend, but they
*are* built to drive external tools over MCP.** Claude Code routes **only to
Anthropic-format endpoints** and "doesn't support routing Claude Code to non-Claude
models through any gateway" ([code.claude.com, llm-gateway](https://code.claude.com/docs/en/llm-gateway),
accessed 2026-12-24); Codex's custom-provider path accepts essentially only
`wire_api = "responses"` ([learn.chatgpt.com config reference](https://learn.chatgpt.com/codex/config-file/config-reference),
accessed 2026-12-24); **both are MCP _clients_, not swappable brains**. So the
cheap-compute win from a subscription-backed CLI does **not** come from bending the
assistant onto a cheap model — it comes from **running the assistant's own CLI on a
subscription and pointing it at Goliath over MCP.**

**That is exactly what Orca already does, and this design uses Orca as its
reference.** Orca is a headless host daemon (`orca serve`) that manages **multiple
agent accounts** on a host (`orca account add|list|select|rm` across `claude`,
`codex`, `opencode`, `devin`, `antigravity`), **launches those CLIs as server-side
sessions** (`orca agent launch`), is **reachable remotely** via pairing codes
(`orca environment add`), and **publishes a machine-readable command schema**
(`orca agent-context`, 455 commands). Multiple subscription accounts selected per
launch **multiply effective quota at flat subscription cost** — the cheap-compute
lever, solved. (This very multi-worker run is Orca launching `claude` CLIs on the
server.) Goliath should **not rebuild** that; it should be a **great gated MCP
tool-provider + a pentest-tailored ops layer** that an Orca-style harness drives.

> **⚠️ Owner correction (2026-12-25) — recommendation revised.** This doc first
> led with the MCP "drive Goliath" direction as primary. The owner corrected the
> steer: **add** subscription/local backends *under* Goliath (do not replace the
> API, do not make MCP the primary path), with a **nice, seamless Orca-style
> account-switcher** as the UX. The headline below is rewritten to match; the
> research in Parts A–E is unchanged and still supports it. The MCP server (I-21)
> is retained as an **optional, secondary** "let an assistant drive Goliath"
> capability, not the lead.

**Headline recommendation — additive backends under Goliath, with an Orca-style
account-switcher.** Keep the existing API path and *add* subscription-backed and
local model backends as selectable profiles; make choosing/adding/rotating accounts
feel like Orca's account switcher. Pursue three layers:

- **Primary — cheap Claude + Gemini backends under Goliath, via API keys (sturdy),
  with the keyless `subscription` bridge format as an optional extra.** The follow-up
  research ([SUBSCRIPTION-BRIDGE-SETUP-2026-12.md](./SUBSCRIPTION-BRIDGE-SETUP-2026-12.md))
  found there is **no sturdy subscription→Anthropic bridge today**, so the sturdy cheap
  path is: **Claude** via an API key funded by the **monthly API credits bundled with
  Max/Ultra/Team plans** (existing `anthropic` format, no bridge); **Gemini** via a
  **Gemini API key** (existing `openai` format, no bridge). The shipped keyless
  `subscription` format still provides the bridge path (e.g. Meridian) for when the
  owner wants it, but treat community bridges as a fragile, supervised extra. Do
  **not** bridge Antigravity (Google ToS). Caveat: consumer tiers may have cyber
  safeguards that block authorized-pentest work — the covered tier is Enterprise/API.
  *(Foundation shipped in the `ProviderBackends` branch / PR; see
  [PROVIDER-BACKENDS-PLAN-2026-12.md](./PROVIDER-BACKENDS-PLAN-2026-12.md).)*
- **Primary UX — an Orca-style account switcher.** Orca's `account add|list|select|
  rm` (and "several accounts of one kind multiply quota") maps almost 1:1 onto
  Goliath's existing profile primitives: a backend account **is** a profile; "active"
  is `IsDefault`; per-role select is the existing role→profile binding; rotation is
  N equal-priority profiles the pool already round-robins. The only gap is *framing*
  — an optional `account_group` label so the UI can render N accounts of one kind as
  one "backend" card with a combined quota/health badge and one-click "add another
  account." This is the seamless, modify-it-yourself UX the owner asked for.
- **Secondary — self-hosted open-weight models under Goliath (per-role tiering),
  for lights-out autonomous runs.** Route *routine* roles (worker recon turns, the
  closed-question judge, the FP reviewer) to a local OpenAI-compatible endpoint
  (vLLM / Ollama / llama.cpp) and keep a strong model for the planner and hard
  exploitation. Already works via per-role profile bindings; needs a **reliability
  pack** and an **eval gate** (Part D) so a weaker model doesn't silently degrade
  precision or scope safety. Refine/test once the owner has GPUs.

**Optional bonus (not the lead) — expose Goliath as a gated read/verify stdio MCP
server (I-21)** so an Orca-launched assistant can *drive* Goliath while its
subscription pays for the reasoning. Every deterministic gate stays server-side
(target gate, command gate, finding gate, readiness, closed-question judge,
never-auto-submit, never-disclose) — the client never holds the exec surface. Built
and held unmerged; land it only if the owner wants the drive-by capability.

**Build this first:** the **additive `subscription` backend + account-switcher
foundation** (above) — the cheap-compute win the owner actually asked for, additive
and safeguard-neutral. See §7.

> **Note on subscription-backed CLIs.** Running a coding-agent CLI on the owner's
> own subscription accounts (and rotating across several to multiply quota) is a
> **first-class, recommended** path here, not a caveated one — the owner runs his
> own accounts. The honest trade-offs are **operational** (per-account rate/usage
> limits, account management and rotation, auth-flow reliability), covered in §3.5
> and §8 — not a reason to avoid the approach. Goliath's **own** controls (scope/
> target gate, human approval, never auto-submit, never disclose target data
> externally, never leak target names into artifacts) stay in every design: those
> are what keep the engagement authorized, and they are untouched.

---

## 2. Part A — how the LLM & tool plumbing works today (file:line)

### 2.1 Provider layer — backends and how a new one plugs in

`Config` (`agent/provider.go:39`) is the single backend descriptor: `Format`,
`BaseURL`, `APIKey`, `Model`, proxy, rate caps, `ContextWindowK`, decoupled
`ThinkingType` / `ReasoningEffort`, `Stream` (SSE vs one-shot `Complete`),
`MaxTokens` + `MaxTokensField`, a session-id header for cache-sticky gateways,
custom User-Agent, and a `RetryConfig`. Backends resolved today
(`FromEnv` `agent/provider.go:275`, `ConfigFrom` `:350`):

| Provider string | `llm.Format` | Notes |
|---|---|---|
| `anthropic` (default) | `FormatAnthropic` | default model `claude-opus-4-8` |
| `openai` | `FormatOpenAI` | OpenAI Chat Completions; base-URL normalised (`:201`) |
| `openai-responses` | `FormatOpenAIResponses` | Responses API (GPT-5-class) |
| `ollama` | `FormatOllama` (`:149`) | **keyless local**; wire = OpenAI Chat Completions, base `http://127.0.0.1:11434/v1` (`:155`), placeholder bearer so a cloud key never leaks (`:157`, `:440`) |
| `bedrock-gateway` | `FormatBedrockGateway` (`:150`) | wraps an Anthropic-format Bedrock gateway (`agent/bedrock_gateway.go`) |

The **plug-in point for a different backend is `NewProvider` (`agent/provider.go:427`)**:
it maps `Config` onto `llm.Config` and hands off to Norma's `llm.NewProvider`. A
**local vLLM / LM Studio / llama.cpp / NVIDIA-NIM** endpoint needs no new code — it
is an `openai` (or `openai-responses`) profile whose `BaseURL` is loopback/RFC-1918;
`isLocalEndpoint` (`:182`) + `NeedsAPIKey` (`:215`) make it **keyless**, and
`NewProvider` injects a placeholder bearer (`:448`) so an empty key can't fall back
to OpenAI's public endpoint with a real key. So the abstraction already covers the
whole "self-hosted OpenAI-compatible" surface.

**Ollama support is real and tested.** `server/llm_ollama_test.go` proves the full
lifecycle end-to-end: `ConfigFrom("ollama", …)` normalises to the keyless sentinel
with our defaults (`TestOllamaConfigFromKeylessDefaults`); the provider speaks
`/v1/chat/completions` with `Authorization: Bearer ollama` and does **not** inherit
`OPENAI_API_KEY` (`TestOllamaProviderWiresOpenAIProtocol`,
`TestOllamaFromEnvDoesNotInheritOpenAIKey`); a keyless profile round-trips through
storage, `loadProfileConfig`, task-chain validation, the failover pool and the
connection test (`TestOllamaKeylessProfileLifecycle`); and model listing works
keyless (`TestOllamaListModels`). **Assessment: local serving is a solved,
production-wired capability — not a gap.** What is *untested here* is whether a
given small model is reliable *enough* for the agents; that is Part D's problem,
not a plumbing problem.

**Tool calls / streaming / structured output / context window.** Tool-calling and
streaming are Norma SDK concerns surfaced through `llm.Provider.Stream` /
`.Complete`. Structured output is **not** a provider feature Goliath leans on
generically; instead the safety-critical structured path is **hand-rolled and
strict** (the closed-question judge, §2.4). `TestConnection`
(`agent/provider.go:737`) even rejects a model that answers a text probe with a
tool call (`:795`) or emits nothing (`:804`) — i.e. the platform already screens
for the two most common small-model failure modes. Context window is user-set
(`ContextWindowK`) and resolved two ways: `CompactionWindow` (`:228`, 32K floor)
for compaction math and `ContextWindowTokens` (`:247`, no floor) for pool
pre-filtering and side-question budgets.

### 2.2 Pooling / failover / cost

`llmpool.Pool` (`llmpool/pool.go:49`) is an `llm.Provider` that fails over across an
ordered chain. `order()` (`:168`) skips breaker-open members and — important for
mixed model sizes — **skips any member whose context window can't hold the request**
(`:175`, via `estimateTokens` `:278`), then round-robins within an equal-priority
group. `shouldFailover` (`:231`) rotates on 401/402/403/404/408/429/5xx and
transport errors but **never on 400** (a too-long/malformed request fails
identically everywhere) and **never on context-cancel**. The one hard rule (`:76`):
a member is abandoned only *before* it has emitted anything, so failover never
duplicates streamed output. `health.go` is the circuit breaker; hard failures
(401/402/403/404) trip on first occurrence (`:254`).

**Cost ledger & profiles.** Each `llm_profiles` row carries four EUR-per-1M prices
— `price_input_per_m`, `price_output_per_m`, `price_cache_read_per_m`,
`price_cache_write_per_m` (`db/config.go:98`, settings dialog per CHANGELOG) — so
usage is costed per profile (`db/llm_usage.go:133`, `CostEur` nil when unpriced).
This is exactly the instrumentation a tiering decision needs: you can *measure*
what each role costs before and after a swap.

**Per-role model selection already exists.** `resolveTaskRoleLLM`
(`server/task_resolution.go:55`) resolves a role in precedence order: **(1) the
role Agent's own `LLMProfileID` binding** → (2) the task's explicit profile chain →
(3) the active/global profile. Roles keyed as `mainagent` / `planner` / `worker`
(`:118`); workers can additionally **rotate** across a chain per intent
(`server/manager.go` `nextRotatedProfile`). The **closed-question judge has its own
profile** via `judgeProvider` (`server/intercept.go:72`), and the **vulnerability
retester** is its own agent (`server/finding_retests.go:91`,
`db.FindingRetestAgentKey`). **Conclusion: "a cheap local model for routine roles,
a strong model for the planner/judge" is configurable today** — no new routing code
is required for the mechanism, only presets and a reliability gate.

### 2.3 Prompts / tools — how strong a model they assume

Prompts are **large, free-text, and judgement-heavy**, which is the central risk for
a weaker backend:

- The solo-pentest prompt (`agent/promptcatalog.go`, `pentestDefaultTmpl`) is a long
  natural-language *doctrine* — "breadth first then focus", "adversarially
  self-check your own conclusions", "falsification is as valuable as confirmation".
  This asks for genuine strategic reasoning and self-skepticism, not pattern
  completion.
- `agent/planner.go` (737 lines) and `agent/worker.go` (756 lines) assemble
  multi-segment system prompts, run long-context sessions with **compaction**
  (`compactionConfig`, cold-node digests), and expose a large tool surface
  (`agent/tools.go` is 2726 lines). Long context + reliable multi-tool calling +
  free-text judgement are precisely where ~35B–120B open models are weakest.
- Prompts are **editable per agent** via DB templates with a fixed variable catalog
  (`agent/prompt.go:58` `renderSystem`, `PromptOverride`; `agent/promptcatalog.go`).
  Code-owned tails (traffic tool, artifact rules) are appended *after* the editable
  body so they can't be edited away. **This is the lever for Part D's
  shorter/role-focused prompts** — it needs no new mechanism, just better presets.

### 2.4 Safety-critical structured output is already code-owned (key safeguard fact)

The closed-question judge (`intercept/closed_judge.go`) is the model that gates
sensitive actions, and it is **built the way Part D recommends every risky path be
built**:

- The model answers a **fixed, code-owned question set** (`closedQuestions` `:33`)
  with `yes|no|unknown` + a one-line evidence string, in **one call**.
- The **decision is taken in code** (`decideClosed` `:162`) from the answers — any
  destructive-signal `yes` → deny; any relevant `unknown` → **ask a human**. The
  model never emits the verdict.
- Parsing is **strict** (`parseClosedAnswers` `:206`, `strictObject` `:245`):
  exactly the right keys, each once, enum-checked, evidence-length-checked. **Any**
  deviation (fence, prose, missing/extra key) is rejected.
- **Every failure fails closed to `ask`** (human): args over cap, judge not wired,
  bad output, call error (`judgeClosed` `:126`–`:147`). A weaker, sloppier model
  therefore **cannot** make the judge *less* safe — at worst it routes more calls to
  a human.

This is the single most important finding for safeguard preservation: **the gate's
safety does not depend on model strength.** A cheaper judge model degrades toward
*more human approvals*, never toward *silent allows*. The deterministic FP guard
(`agent/fp_guard.go:45` `AssessFalsePositiveRisk`) is likewise pure-code heuristics
with no model dependency, and the runtime injection detector (I-16) and target gate
(`db/asset_intercept_match.go:207` `EvaluateAssetGate`) are deterministic too.

### 2.5 MCP — Goliath is a client only (confirms I-21)

`mcphttp/client.go` adapts a remote **HTTP/JSON-RPC MCP server** to Norma's
`CoreTool` shape under the `mcp__server__tool` name scheme (`ToolName` `:39`); it
treats the remote server as untrusted and pins the endpoint so it can't retarget
auth. `server/mcpdiscover.go` and `db/browser_mcp.go` are discovery/config. There is
**no MCP *server*** exposing Goliath's own tools: `cmd/` holds only `artex` and
`artex-archive-check`, and a repo-wide search for a stdio/JSON-RPC serve handler
finds none. This is exactly backlog item **I-21** (`docs/research/RESEARCH-2026-12.md:224`).

Separately, Goliath already ships an **in-platform operator agent, "Auto"**
(`agent/promptcatalog.go:19`, bound at `:151`; orchestration tools default-bind to
`"auto"` at `server/server_mgmt.go:937`). Auto "NEVER performs reconnaissance …
has no shell, file, or HTTP execution tools" and drives the platform through
orchestration tools only (spawn/hint/goals/constraints + read graph/findings/
traces). **Auto is a working prototype of the Part E "primary ops agent"** — the
design below extends that idea outward to a coding assistant, it does not invent it.

---

## 3. Part B — integration-option research (cited, dated)

> Verified = stated in the cited page. Inference = my engineering read. Blog
> sources are flagged; treat them as leads, not authority. Access date 2026-12-24.

### 3.1 Claude Code

**Verified (official, [code.claude.com/llm-gateway](https://code.claude.com/docs/en/llm-gateway)
+ [/llm-gateway-connect](https://code.claude.com/docs/en/llm-gateway-connect)):**

- `ANTHROPIC_BASE_URL` points Claude Code at a gateway; credential via
  `ANTHROPIC_AUTH_TOKEN` (Bearer) or `ANTHROPIC_API_KEY` (`x-api-key`), or an
  `apiKeyHelper` command (output cached ~5 min). Cloud routes exist:
  `CLAUDE_CODE_USE_BEDROCK` + `ANTHROPIC_BEDROCK_BASE_URL`,
  `CLAUDE_CODE_USE_VERTEX` + `ANTHROPIC_VERTEX_BASE_URL`, Foundry, Claude-on-AWS,
  each with a `CLAUDE_CODE_SKIP_*_AUTH` option when the gateway holds the creds.
- **It routes only to Anthropic-format endpoints.** The page states Anthropic
  "doesn't support routing Claude Code to non-Claude models through any gateway",
  and the verification call posts to `$ANTHROPIC_BASE_URL/v1/messages` with
  `anthropic-version: 2023-06-01`. An OpenAI-compatible endpoint is **not** a
  documented path.
- **Billing:** with a gateway credential/`apiKeyHelper` active, requests carry that
  credential "in place of a developer's claude.ai subscription login, and the
  subscription's usage limits don't apply" — billed per token to the credential
  owner. Setting only `ANTHROPIC_BASE_URL` without a gateway credential leaves the
  **subscription login active** (its limits/billing apply).

**Verified (official, [/headless](https://code.claude.com/docs/en/headless) +
[/cli-reference](https://code.claude.com/docs/en/cli-reference)):** `-p`/`--print`
for non-interactive runs; `--output-format text|json|stream-json`; **`--json-schema`
with `--output-format json`** yields a validated `structured_output` field (absent
if the run produced none — scripts must check); `--max-turns`, `--max-budget-usd`
(print mode), `--permission-mode`, `--permission-prompts none` for unattended runs,
`--allowedTools`, `--mcp-config`, `--bare` (skip host config for scripted/SDK use).
Exit 0 on success, non-zero on failure, but check `is_error` in the JSON (an API
failure can still carry `subtype:"success"`). The **Agent SDK** (CLI/Python/TS)
exposes the same agent loop; it "has no gateway-specific options; it passes
environment variables to the Claude Code process it spawns"
(`ClaudeAgentOptions(env=…)`).

**Verified:** Claude Code is an **MCP client** (`claude mcp add/list/get/remove/
login/logout`; stdio, HTTP, SSE-deprecated, WebSocket transports). **Running Claude
Code *as* an MCP server is not documented** in the current CLI reference or MCP page
(the older `claude mcp serve` does not appear). *Community blogs still describe
`claude mcp serve`* ([builder.io](https://www.builder.io/blog/claude-code-mcp-servers),
[oodle.ai](https://www.oodle.ai/guides/mcp/claude-code)) — **unverified against
official docs; do not depend on it.**

### 3.2 Google Antigravity (Gemini)

**Mixed (official Gemini API page + community, flagged):** Antigravity is an
agent-first product with a desktop app, an `agy` CLI, and a (now
enterprise-unsupported) VS Code-based IDE
([Wikipedia](https://en.wikipedia.org/wiki/Google_Antigravity)). It **supports MCP**
across surfaces (local stdio + remote Streamable HTTP; config in an
`mcp_config.json` whose path varies by version —
[fastero blog](https://fastero.com/blog/google-antigravity), flagged). Headless/API:
the CLI exposes an **Agent Client Protocol server (`agy acp`)**, and a **Gemini API
"Antigravity agent"** can be called from your own code with an API key and supports
remote MCP over Streamable HTTP
([aistudio.google.com/docs/antigravity-agent](https://aistudio.google.com/docs/antigravity-agent)).
**Model backends are constrained:** consumer surfaces don't let you change the model
and local LLMs aren't documented ([dev.to](https://dev.to/epifive/google-antigravity-use-your-own-gemini-api-key-models-and-local-llms-what-works-1033),
flagged). **Engineering read:** Antigravity fits the **same MCP-client role** as
Claude Code/Codex — connect it to Goliath's MCP server; it is **not** a backend for
Goliath's own agents.

### 3.3 OpenAI Codex CLI

**Verified (official, [learn.chatgpt.com config reference](https://learn.chatgpt.com/codex/config-file/config-reference)
+ [developer commands](https://learn.chatgpt.com/docs/developer-commands?surface=cli)):**

- Headless: **`codex exec`** (alias `codex e`); `--json` (a.k.a.
  `--experimental-json`) emits JSON-Lines events (`thread.started`, `turn.*`,
  `item.*`). **`codex exec` runs read-only by default**; `--full-auto` is removed;
  `--approve-for-me` routes approvals to automatic review with a `workspace-write`
  sandbox; `--sandbox read-only|workspace-write|danger-full-access`;
  `--dangerously-bypass-approvals-and-sandbox`/`--yolo` skips both.
- Custom/local models: `[model_providers.<id>]` with `name`, `base_url`, `wire_api`,
  `env_key`, `requires_openai_auth`. **`wire_api` documents only `responses`**
  (default) — a *Chat-Completions-only* server is **not** a documented fit.
  `--oss` uses a local provider; `oss_provider`/`--local-provider` select
  `lmstudio|ollama` (reserved built-in ids).
- MCP: Codex is an **MCP client** (`codex mcp add/list/login/logout/get/remove`;
  `[mcp_servers.<name>]`, stdio `command`/HTTP `url`). **Codex-as-MCP-server was
  removed** — "`codex mcp-server` and the standalone `codex-mcp-server` binary have
  been removed."
- Auth: `codex login` (ChatGPT subscription) **or** `OPENAI_API_KEY`/
  `CODEX_ACCESS_TOKEN` (usage-based). With an API key, "Codex uses standard API
  pricing instead of included ChatGPT plan credits"; "API keys are the right
  default for automation." A ChatGPT-account CI workflow exists for teams needing
  Codex rate limits, **with the official warning: "Do not use this workflow for
  public or open-source repositories."**

### 3.4 Local serving + credible open-weight models

**Verified (plumbing):** Goliath's own tests prove the local OpenAI-compatible +
Ollama path (§2.1). vLLM / llama.cpp / LM Studio all expose an OpenAI-compatible
`/v1` endpoint and slot in as an `openai` profile.

**Model landscape — treat as directional (sources are roundups, dated 2026-12,
flagged).** For **~30B–120B open-weight, agentic tool-use + JSON/function-calling**:

- **`gpt-oss-120b`** (117B total / ~5.1B active MoE, ~131K context, native tool
  calling) is repeatedly cited as the strongest open option for complex planning in
  this band ([ampere.sh](https://www.ampere.sh/blog/best-free-ai-models-for-ai-agents)).
- **Qwen3 family** leads open tool-calling benchmarks: `Qwen3-Coder-30B-A3B-Instruct`
  tops BFCL for coding-shaped tasks; `Qwen3-32B`-class scores >80% on BFCL
  ([benchlm.ai tool-use](https://benchlm.ai/best/tool-use),
  [huggingface roundup](https://huggingface.co/blog/daya-shankar/open-source-llms)).
- Larger-than-band but relevant as a "strong-tier local" if hardware allows:
  GLM-5.1 / Kimi-class (200K context, function-calling, structured output, MCP per
  vendor docs — same HF roundup).

**Engineering read (inference):** for Goliath's split, a **~30B Qwen3-class
instruct model** is a credible *routine-role* backend (judge, FP review, recon
turns) **once the Part D reliability pack is in place and the I-19 harness clears
it**; `gpt-oss-120b` is the credible *strong-local* planner if you have the VRAM.
**None of these should be trusted on numbers alone** — the whole point of gating on
I-19 is to replace vendor benchmarks with Goliath-specific, measured pass/fail.
Context length (≥128K) and tool-call reliability, not raw MMLU, are the deciding
axes. Throughput for a multi-agent workload is a vLLM batching/VRAM-sizing exercise;
quantify it per candidate during the eval, don't assume it.

### 3.5 Subscription-backed CLIs (first-class) vs token bridges

There are two different things here; keep them apart.

**(i) Driving/serving a vendor's *own* CLI on a subscription — the recommended
path.** This is what Orca does: sign in to Claude Code / Codex / Antigravity on the
host (`orca account add --agent …`) and launch the CLI as a session
(`orca agent launch --agent …`). The subscription pays for the reasoning, and
**multiple accounts multiply effective quota at flat subscription cost** — select
which one a launch uses with `orca account select`. This is the vendor's intended
usage of its own client, the auth is the vendor's own login flow, and it is the
**cheap-compute lever** for operator-driven and semi-autonomous work. The owner runs
his own accounts; treat this as **first-class**, not caveated.

*Practical trade-offs to manage (operational, not blockers):*
- **Per-account rate/usage limits.** A single subscription has a throughput
  ceiling not designed for multi-agent bursts. **Mitigation:** multi-account
  rotation (Orca's `account select`); keep heavy fan-out on the self-hosted backend
  (Direction 1) and use the subscription CLI for the operator-driven and hard-reasoning
  slices.
- **Account management & rotation.** More accounts = more sign-ins to keep live;
  an expired login silently drops capacity. **Mitigation:** Orca already models this
  (`account list` shows state); a Goliath ops view should surface which account a
  run is using and its remaining headroom.
- **Auth-flow reliability.** Subscription auth can change and a login can lapse;
  CLIs occasionally need re-auth. **Mitigation:** health-check the session before a
  run; fail over to another account or to the self-hosted backend. This is why the
  autonomous engine should **not** depend solely on a subscription CLI.
- **One vendor note, for context not caution:** OpenAI's docs say the ChatGPT-account
  CI workflow is "for teams that need Codex rate limits" and advise against it "for
  public or open-source repositories" (§3.3). The practical read: run that mode as an
  **operator-driven or private-host** session (which is the Orca model — the host and
  accounts are the owner's), not as unattended CI *on* the public repo. The Goliath
  repo being public is irrelevant to where the owner runs his own signed-in CLI.

**(ii) Subscription-to-API *bridges* (e.g. LiteLLM forwarding a subscription OAuth
token to fake an API endpoint, [discussion #20072](https://github.com/BerriAI/litellm/discussions/20072)).**
Different mechanism: a proxy impersonates an API using subscription credentials.
It is **more fragile** — "breaks without warning whenever the vendor changes its
auth system" ([aizolo](https://aizolo.com/blog/how-to-use-chatgpt-in-claude-code/),
flagged) — and Anthropic "doesn't endorse, maintain, or audit LiteLLM"
([Anthropic llm-gateway](https://docs.anthropic.com/en/docs/claude-code/llm-gateway)).
**Engineering read:** prefer path (i) — drive the vendor's real CLI — because it is
sturdier and is exactly what the Orca-style harness already does. A bridge is only
worth it if you specifically need subscription economics *inside Goliath's own
provider layer* for a role that must run in-engine; even then, the self-hosted
open-weight backend (Direction 1) is the more robust way to get cheap in-engine
tokens.

---

## 4. Part C — the two directions, analysed; one primary recommended

### Direction 1 — cheaper backend *under* Goliath

**Mechanism (works today):** add an `openai`/`ollama` profile pointing at a local
vLLM/Ollama endpoint (§2.1) and bind it to the routine roles via the role Agent's
`LLMProfileID` (§2.2). Put a strong cloud model at the **head of the failover
chain** for the planner, with the local model as a priced, lower-priority member, or
bind roles explicitly.

**Cost/perf:** routine roles (judge calls, FP review, breadth recon) are the
*volume* of tokens; moving them to a self-hosted model that costs electricity rather
than per-token API is where the savings are. The planner and hard exploitation are
*lower volume but higher stakes* — keep them strong. The cost ledger (§2.2) lets you
measure the split precisely.

**What a smaller model breaks (feeds Part D):** long-context planning coherence;
reliable multi-tool turns; strict free-text judgement. **What it cannot break:**
the deterministic gates (§2.4) — a weaker judge model degrades to *more human
approvals*, never silent allows; the target/command/finding gates don't use it at
all. **Safeguard preservation:** unchanged — the gates are model-independent; the
only new rule is **"never put the final verification or the sensitive-action judge
on an unvetted model without an I-19 pass"** (policy, enforced by the eval gate).

**Honest limit — and what actually resolves it (updated 2026-12-25):** you cannot
host Goliath's *own* agents *inside* Claude Code/Antigravity (§3.1–3.2, verified) —
those won't run non-native models. The follow-up research pass
([SUBSCRIPTION-BRIDGE-SETUP-2026-12.md](./SUBSCRIPTION-BRIDGE-SETUP-2026-12.md))
found that a **subscription→Anthropic bridge is NOT a sturdy option today** (no
vendor-endorsed one; community bridges like Meridian are fragile and carry ban
risk). The sturdy way to get cheap Claude tokens *inside* Goliath is instead an
**API key funded by the monthly API credits now bundled with Max / Ultra / Team
plans**, used via the existing `anthropic` format — **no bridge**. So Direction 1's
cheap Claude backend is best served by **API-credits-via-key** (sturdy) or a
self-hosted open-weight model; the fragile bridge is an optional, supervised extra.
Gemini needs no bridge either — plain `openai`-format profile with a **Gemini API
key** (do **not** bridge Antigravity: Google ToS forbids proxying it to an external
agent loop). Also note consumer tiers may have cyber safeguards that block
authorized-pentest work; the covered tier is **Enterprise or the API**. See
[PROVIDER-BACKENDS-PLAN-2026-12.md](./PROVIDER-BACKENDS-PLAN-2026-12.md) and the
setup guide for specifics.

### Direction 2 — a coding assistant operates Goliath via a gated MCP server (I-21) — **optional bonus** (not the lead; see owner correction in §1)

**Mechanism:** build `cmd/goliath-mcp-server` (stdio) that proxies to the **same
gated tool surface** as `mcphttp/`, authenticates to a running Goliath, and exposes
a **restricted read/verify toolset** (not raw exec). A coding assistant connects as
an MCP client; **its subscription pays for the reasoning.** This is the vendors'
intended usage (both are MCP clients by design, §3.1/§3.3) — the vendor's own CLI on
the vendor's own login — so it is **sturdy** and needs no token-forwarding bridge.

**Safeguard preservation — per capability (the safeguards must not depend on which
client drives):** the gates live **server-side in Goliath**; the MCP server is a
thin, authenticated proxy that can call only the tools Goliath binds to it, so an
external assistant inherits every rail automatically:

| Goliath capability exposed as an MCP tool | How the scope gate + human-approval + never-submit still apply |
|---|---|
| **Start/seed a task, add hints/goals/constraints** (like Auto's orchestration surface, §2.5) | Scope is a *server-side* property of the task/company; the client passes intent, not scope authority. `add_company_scope`/`insert_assets` are **never** exposed to the external client, and the injection detector (I-16) already treats those tool names as tripwires. |
| **Read graph / findings / traffic / traces** | Read-only; nothing to gate beyond auth. This is the bulk of what an assistant needs. |
| **Run a bounded recon/verify probe** | Routed through the **command gate + closed-question judge** (`intercept`, §2.4) exactly as an internal worker call is — the judge/gate don't know or care that an MCP client originated it. Destructive/unknown → human `ask`; out-of-scope target → refused by `EvaluateAssetGate` before anything is dialed. |
| **Authorization-diff / retest a finding** (I-18 `diff_identity`) | Already target-gated and credential-sealed server-side; it "never auto-submits" and "never upgrades verification_status on its own" (CHANGELOG I-18). Unchanged when an MCP client triggers it. |
| **Pre-submission readiness** (I-8) | Advisory only; "never submits, discloses, or modifies." Safe to expose read-only. |
| **Submit to a program** | **Not exposed. Never-auto-submit is absolute** — there is no submit tool to bind, for any client. |

**Why keep it (as an optional bonus, not the lead):** it is low cost (subscription
covers reasoning), low build risk (reuses the existing gated tool surface — I-21 is
rated Med/Low-risk in `RESEARCH-2026-12.md:234`), and has a strong trust story (gates
server-side). It is genuinely useful for *operator-driven* "let an assistant drive
Goliath" sessions. But per the owner's correction (§1) it is **not** the primary
path — the primary ask is the additive backend + account-switcher (Direction 1).
This server is already built and held unmerged; land it only if/when the owner wants
the drive-by capability. The two still **layer** cleanly if he does: Direction 1 for
the backend an owner-run or autonomous Goliath uses, Direction 2 for an external
assistant driving Goliath.

### Orca as the reference harness — (a) drive-by vs (b) build-own vs (c) hybrid

The owner's steer: use **Orca** (which Goliath already runs inside) as the concrete
template, because it already solves the multi-account + server-side-CLI problem well.
Orca's model, inspected first-hand:

| Orca capability | Command | What it gives Goliath for free |
|---|---|---|
| Headless host daemon | `orca serve` / `orca status` | a server that runs agent CLIs, no desktop needed |
| Multi-account sign-in | `orca account add/list/select/rm` (`claude`, `codex`, `opencode`, `devin`, `antigravity`) | **quota multiplication at subscription cost**; pick the account per launch |
| Launch CLI as a session | `orca agent launch --agent … --model … --prompt … --worktree …` | server-side agent sessions as chat or terminal |
| Inspect / drive sessions | `orca agent list/show/read/send/wait`, `orca agent installed/models` | read and steer running agents programmatically |
| Remote reach | `orca environment add/list` (pairing codes), `--environment`/`--pairing-code` | operate the host from elsewhere |
| Machine-readable schema | `orca agent-context [--json]` (455 cmds, schema v1) | agents can discover and call Orca itself |

**Option (a) — Goliath is *driven by* an Orca-style harness (recommended).** Goliath
builds only the **I-21 gated MCP server + a pentest-tailored ops layer**; the harness
(Orca, or any MCP-client host) owns account management, CLI launching, rotation and
remote reach. **Build cost: low** (reuse everything Orca does). **Fit: high** — the
multi-account/cheap-compute problem is already solved and maintained outside Goliath.
**Risk: low** — Goliath's surface is just the gated tools it already has.

**Option (b) — Goliath grows its own "run coding-agent CLIs + rotate accounts"
subsystem.** Goliath would reimplement account storage, per-provider login flows
(`claude login` / `codex login` device-auth / `opencode`/`devin` variants), session
lifecycle, rotation and remote pairing. **Build cost: high and ongoing** (every
vendor auth change is Goliath's maintenance burden now). **Fit: duplicative** — it
rebuilds Orca inside a security tool whose value is its gates, not its process
management. **Risk: medium-high** — a new credential/subprocess surface inside the
pentest platform, for capability that already exists. **Recommend against.**

**Option (c) — hybrid.** Goliath stays MCP-provider-first (option a), but adds a
*thin, optional* "launch a local agent session" convenience **only** for the
single-operator, no-Orca deployment — ideally by shelling out to an installed CLI,
**not** by reimplementing account management. Reasonable as a later convenience; not
the main path.

**Recommendation: don't rebuild the harness — but do add a thin profile-based
account-switcher inside Goliath (Orca as template).** The MCP-provider framing of
option (a) is now the *optional* Direction-2 bonus. For the owner's primary ask, the
account-switcher is a **thin UX over Goliath's existing profile primitives** modeled
on Orca's `account add|list|select|rm` (a backend account = a profile; see §1 and the
plan doc) — **not** a reimplementation of CLI-launching or vendor login flows. The
actual running-of-the-CLI stays external: the subscription **bridge** runs the
owner's signed-in Claude Code (exactly as Orca runs CLIs server-side), and Goliath
merely consumes its endpoint and offers the switcher. So this is option (b)'s *UX
convenience* without option (b)'s *maintenance burden* — the win the owner wanted.

**Where a Goliath-tailored layer beats raw Orca** (the owner noted Orca's UX "could
use some improving"): Orca is a *generic* agent host — it knows nothing about scope,
findings, or approvals. Goliath's value-add on top is **pentest-specific**: a
one-command "start a scoped run" that resolves scope server-side; a live
**findings/traffic/graph** view; and a first-class **approval queue** surfaced where
the operator works (the closed-question judge's `ask` events, §2.4). That concierge
layer (I-26) is the Goliath-shaped improvement over driving raw CLIs by hand.

### Recommendation

**Lead with Direction 1 (additive backend + Orca-style account-switcher); keep
Direction 2 (I-21 MCP) as an optional bonus.** Build the additive `subscription`
backend + account-switcher foundation first (the owner's primary ask — additive,
safeguard-neutral, ships the cheap-compute win via the subscription bridge), then land
the per-role tiering + reliability pack behind the I-19 gate for autonomous runs.
Add the I-21 MCP drive-by server only if/when the owner wants an external assistant to
operate Goliath. Expected cost picture: a subscription bridge shifts the owner's
backend reasoning to flat subscription cost (and multiplies with several accounts);
autonomous work's bulk (routine roles) shifts to electricity-cost self-hosting, with
strong models reserved for the ~10–20% of calls that measurably need them.

---

## 5. Part D — reliability on smaller models (concrete, measurable, tied to I-19)

Every item below is a change that makes the agents robust on a weaker backend, and
every item is **measured by the I-19 eval harness** (`scripts/benchmark/eval_harness.py`,
`docs/research/EVAL-HARNESS-2026-12.md`) so it is proven, not asserted. I-19 already
reports coverage per vuln class, FP rate, **scope-violation count (asserted 0)**,
verification pass-rate and token cost, against a model-matched baseline — so each
change is an A/B on the same corpus.

1. **Schema-constrained outputs with repair-retry, everywhere a decision is
   parsed.** The closed-question judge already does strict parse + fail-closed
   (§2.4). Generalise that pattern: for any role that must emit structured data, use
   a **strict schema + one bounded repair-retry** ("your last reply was not valid
   JSON for schema X; re-emit only the object"), then **fail closed** (judge → ask;
   others → deterministic fallback). **Measure:** schema-adherence rate and
   repair-success rate per model in the harness; a model below a floor is not
   eligible for that role.
2. **Shorter, role-focused prompts.** The doctrine prompts (§2.3) assume strong
   reasoning. Author **slim role variants** via the existing `PromptOverride`
   templates (`agent/prompt.go`) — one job, explicit steps, fewer rhetorical asks —
   selected when a profile is flagged "small". **Measure:** coverage + FP rate with
   slim vs full prompt on the same model; keep the slim prompt only where it doesn't
   lose coverage.
3. **Reduce dependence on free-text judgement.** Lean harder on the **deterministic**
   layers that already exist: the FP guard (`agent/fp_guard.go:45`), the injection
   detector (I-16), `EvaluateAssetGate`. Where a small model's free-text verdict is
   weak, let the deterministic signal lead and the model only *corroborate*.
   **Measure:** FP rate and verification pass-rate with model-verdict vs
   deterministic-lead.
4. **Deterministic fallbacks.** On model failure/timeout/invalid output, every path
   must have a non-model default — the judge's is `ask` (human). Extend: a worker
   that can't get a valid tool call falls back to a scripted recon step or yields.
   **Measure:** run-completion rate and scope-violations (must stay 0) under injected
   model faults.
5. **Tool-call reliability: fewer tools per turn, clearer schemas.** Small models
   degrade as the tool count grows (`agent/tools.go` is large). Offer **role-scoped
   tool subsets** (the binding system already scopes tools per agent) and
   **deferred-tool** loading so a turn sees a short menu. **Measure:** tool-call
   validity rate and wrong-tool rate per model.
6. **Context budgeting.** Use `ContextWindowTokens` (`agent/provider.go:247`) and the
   pool's window pre-filter (`llmpool/pool.go:175`) honestly: set each small-model
   profile's real window, lean on compaction (§2.3) sooner, and keep per-turn input
   under budget so the model never 400s (which, by design, does **not** fail over).
   **Measure:** 400-rate and compaction frequency per model.
7. **Per-role model tiering — spend where it pays.** Bind cheap local models to
   routine roles (judge, FP review, breadth recon) and a strong model to the
   planner/hard-exploitation, using the **existing** role-binding + failover-chain
   mechanism (§2.2). **Measure:** cost-per-finding and coverage at each tier split;
   promote a role to the strong tier only when the harness shows it **measurably**
   pays. This is the core "spend wisely" lever and needs config + presets, not new
   routing code.

**Acceptance gate (the safeguard):** a profile/role combination ships for
autonomous use only when an I-19 run shows **zero scope violations** and FP /
coverage / verification within an agreed delta of the strong-model baseline. The
judge and final-verification roles have a stricter bar (or stay on the strong tier).

---

## 6. Part E — operator experience ("primary ops agent"), transparent & controllable

**Goal:** make the normal workflow one-command-easy while keeping everything
**visible and modifiable** — the operator likes watching runs and tweaking them.

**What the ops agent is.** A thin **"concierge" layer**, assembled from pieces that
already exist plus the I-21 server:

- **The existing in-platform "Auto" agent** (`agent/promptcatalog.go:19`) as the
  *inside* concierge: it already turns "here's a target and an objective" into
  `spawn_task(seed_first_intent=true)`, and steers via hints/goals/constraints —
  with **no exec tools of its own**. Keep it; it's the safe orchestration brain.
- **A coding-assistant session (Claude Code / Codex / Antigravity), launched and
  account-rotated by an Orca-style host** (`orca agent launch`, `orca account
  select`), wired to the I-21 MCP server as the *outside* concierge, for operators
  who live in an editor: a small set of **Goliath slash-commands / a skill** ("start
  a scoped run", "show live findings", "approve the pending step", "run readiness")
  that are thin wrappers over the gated MCP tools. The **subscription pays for the
  chat reasoning**, and multiple signed-in accounts multiply quota (§3.5). Goliath
  does **not** manage those accounts or sessions — the harness does (option a, §4.3).
- **The existing web console** as the always-on **visibility and override surface** —
  the graph, findings, traffic, traces, and the **approval queue** are already there.
  This is the Goliath-shaped value-add over a raw harness: scope-aware run starting,
  findings/traffic views, and a first-class approval queue the generic host lacks.

**How a run is started.** One command/line: operator gives target + objective to the
concierge (Auto in-app, or the assistant's "start a scoped run" command) →
`spawn_task` with scope resolved **server-side** from the company/task scope the
operator is authorized for. The operator never hand-assembles scope in the client.

**How the operator sees progress & intervenes/approves.** Live via the console
(graph/findings/traces update as the run goes) and via the concierge's read tools
(`list_task_worker_traces`, `list_task_findings`, …). **Approval is the existing
human-approval step:** when the closed-question judge returns `ask` (§2.4), the
action **pauses for a human** — the operator approves/denies in the console (or a
future "approve pending step" MCP tool that simply *reads and acts on the same
server-side queue*, never a bypass). Manual override lives in the console: pause a
task, add a hint, edit scope (a human-only, audited action), stop a worker.

**How it reuses the safeguards without bypassing them.** The concierge is a
**driver, not a gate**: every sensitive action it initiates flows through the
*same* server-side target gate, command gate, closed-question judge and finding gate
as an internal run — because those gates sit at the tool/intercept layer the MCP
server proxies into, **not** in any client. The concierge **cannot** widen scope
(`add_company_scope`/`insert_assets` are not in its toolset, and the injection
detector flags those names), **cannot** auto-submit (no submit tool exists for any
client), and **cannot** approve its own sensitive step (approval is a human action
on a server-owned queue).

**Hard rails, explicit:** never auto-submit; never leave scope; a human approves
sensitive steps. All three are enforced server-side and are identical whether the
driver is Auto, a worker, or an external assistant.

---

## 7. Phased implementation plan

> New backlog items use the I-NN scheme; **I-19..I-23 are taken**, so these are
> **I-24..I-27**. Per the owner correction (§1) the **additive backend +
> account-switcher** leads; I-21 (stdio MCP server) is retained as an **optional
> bonus**, not the spine.

### ⭐ Build this first — additive `subscription` backend + Orca-style account-switcher (the owner's primary ask)

The foundation is **shipped** in the `ProviderBackends` branch / PR: a keyless
`subscription` LLM profile format that consumes the owner's Claude Code subscription
through a local Anthropic-compatible bridge (and Gemini as a plain `openai` profile),
additive to the existing API path, with safeguards untouched (proven by test). Then
build the **full account-switcher UX** on top (plan doc §8): an owned thin bridge
with a health/auth-refresh endpoint; an optional `account_group` label so N accounts
of one kind render as one "backend" card with combined quota/health and one-click
"add another account"; a per-role backend picker in the agent editor; and
quota-aware rotation. *Risk: low (additive). Safeguard impact: none (a backend only
changes which `llm.Provider` is built; every gate is provider-agnostic).*

### Optional bonus — I-21 read/verify MCP slice (only if the owner wants drive-by)

A minimal, safeguard-preserving increment (already built, held unmerged):
`cmd/goliath-mcp-server` (stdio), authenticating to a running Goliath, exposing
**only** read + advisory + already-gated-verify tools — graph/findings/traffic/traces
(read), readiness (I-8, advisory), and the already-gated retest/`diff_identity`
(I-18). **No exec, no scope mutation, no submit.** Reuses the existing gated tool
surface, so it adds **no new authority** and changes **no gate**. Lets an external
assistant *drive* Goliath on the operator's own subscription. Land only if/when the
owner wants that capability. *Risk: low. Safeguard impact: none (strictly a
read/verify subset of existing gated tools).*

### Phase 1 — operator concierge (I-26) + tiering presets (I-24)

- **I-24 — per-role model-tier presets + cost view.** Ship curated profile presets
  ("strong planner + local routine roles") and surface per-role cost from the
  existing ledger (§2.2). Config/UI only; mechanism already exists.
- **I-26 — concierge layer (driven by, not rebuilding, the harness).** A Goliath
  skill + slash-commands over the I-21 slice (start scoped run, show findings, run
  readiness, surface the approval queue). Account management, CLI launching and
  rotation are left to the Orca-style host (option a, §4.3) — Goliath explicitly does
  **not** build its own account/session subsystem (option b, rejected). Approval
  remains the existing human step. *Optional, deferred:* a thin "launch a local agent
  session" convenience for the no-harness single-operator case (option c) that shells
  out to an installed CLI rather than reimplementing accounts.

### Phase 2 — reliability pack (I-25), gated by I-19

- **I-25 — smaller-model reliability pack.** Items in §5: generalised
  schema+repair-retry, slim role prompts, role-scoped tool subsets, context
  budgeting, deterministic-lead verification. Each lands behind an **I-19 A/B** vs
  the strong baseline; nothing ships for autonomous use without **zero scope
  violations** and acceptable FP/coverage.

### Phase 3 — local-serving reference + write-side MCP (I-27), carefully gated

- **I-27 — local-serving reference configs + optional gated write tools.**
  Documented vLLM/Ollama profiles and a candidate-model matrix (validated by I-19,
  not vendor benchmarks). *Optionally* extend the MCP server with **bounded,
  judge-gated** probe tools — only after the read/verify slice is proven and only
  through the same closed-question judge + command gate, with human `ask` on any
  destructive/unknown call. Submit stays permanently unexposed.

---

## 8. Risks, trade-offs, and open questions (honest)

**Subscription-backed CLIs — operational trade-offs (not blockers).** Running the
owner's own signed-in CLIs is the recommended path (§3.5). Manage, don't avoid:
- **Rate/usage limits** per account cap throughput; mitigate with multi-account
  rotation (Orca `account select`) and by keeping heavy fan-out on the self-hosted
  backend. Surface remaining per-account headroom in the ops view.
- **Account & auth lifecycle:** a lapsed login silently drops capacity; health-check
  a session before a run and fail over to another account or the self-hosted backend.
  Don't let the **autonomous** engine depend solely on a subscription CLI.
- **Subscription-to-API *bridges* (LiteLLM-style)** are the fragile option — they
  break on vendor auth changes (§3.5). Prefer driving the vendor's real CLI, or the
  self-hosted backend, over a token-forwarding bridge.
- **Claude Code cannot host non-Claude models** (verified §3.1) — don't plan around a
  workaround the docs say isn't supported; this is why the cheap-compute win comes
  from the CLI-over-MCP pattern, not from bending the assistant onto a cheap model.

**Goliath's own safety controls (unchanged, and the point of the platform).** Every
design here preserves, server-side and client-independent: the **scope/target gate**,
**human approval** on sensitive actions, **never auto-submit**, **never disclose
target data externally**, and **never leak target/program names** into docs or
artifacts (this doc uses `example.com` / `t1..t8` placeholders accordingly). These
keep the engagement authorized; they are not relaxed by any proposal above.

**Reliability / safety.**
- A weaker backend's real risk is **coverage and precision loss**, not a safety
  bypass — the gates are model-independent (§2.4). Still, the judge/final-verify
  roles should stay on a vetted model (stricter I-19 bar).
- **Degrade-to-ask load:** a sloppy small judge model routes *more* calls to humans
  (safe, but can be noisy). Measure approval-queue volume in I-19 and keep the judge
  on a tier that passes.
- The MCP server is a **new authenticated surface**: it must authenticate to
  Goliath, expose only bound tools, and never accept scope/credential material
  inline (mirror I-18's sealed-credential discipline). Treat it like the HTTP MCP
  client's "remote server is untrusted" stance in reverse.

**Open questions (for the owner).**
1. **Hardware budget for self-hosting?** Decides whether the routine-role model is
   ~30B (one GPU) or `gpt-oss-120b`-class (more VRAM), and the Direction-1 ceiling.
2. **Primary external assistant?** Claude Code, Codex, or Antigravity as the
   Direction-2 driver — affects the slash-command/skill packaging (all three are MCP
   clients, so the server is the same).
3. **Autonomous vs operator-driven mix?** If mostly operator-driven, Direction 2
   alone may suffice and Direction 1's reliability pack can wait.
4. **Acceptable I-19 deltas** for coverage/FP before a cheaper tier is allowed into
   autonomous runs — this is a trust-vs-cost call that is the owner's to set.

---

## 9. Sources (accessed 2026-12-24)

**Code (this repo).** `agent/provider.go`, `agent/providerstop.go`,
`server/llm_ollama_test.go`, `llmpool/pool.go`, `llmpool/health.go`,
`server/task_resolution.go`, `server/manager.go`, `server/intercept.go`,
`intercept/closed_judge.go`, `agent/fp_guard.go`, `agent/prompt.go`,
`agent/promptcatalog.go`, `agent/planner.go`, `agent/worker.go`, `agent/tools.go`,
`mcphttp/client.go`, `db/asset_intercept_match.go`, `db/config.go`,
`docs/research/RESEARCH-2026-12.md` (I-19..I-23), `docs/research/EVAL-HARNESS-2026-12.md`,
`CHANGELOG.md` (I-4/I-8/I-16/I-18/I-19).

**Harness reference (inspected first-hand in this environment, 2026-12-24).**
Orca CLI: `orca --help`, `orca account --help` (`add`/`list`/`select`/`rm`),
`orca agent launch --help`, `orca agent installed`, `orca environment add --help`,
`orca agent-context` (455 commands, schema v1). This design doc was produced by a
worker running inside Orca.

**External (verified — official).**
- Claude Code LLM gateway: <https://code.claude.com/docs/en/llm-gateway>,
  <https://code.claude.com/docs/en/llm-gateway-connect>
- Claude Code headless & CLI: <https://code.claude.com/docs/en/headless>,
  <https://code.claude.com/docs/en/cli-reference>, <https://code.claude.com/docs/en/mcp>
- Anthropic (LiteLLM not endorsed): <https://docs.anthropic.com/en/docs/claude-code/llm-gateway>
- Codex config/providers: <https://learn.chatgpt.com/codex/config-file/config-reference>
- Codex developer commands / exec / MCP: <https://learn.chatgpt.com/docs/developer-commands?surface=cli>
- Antigravity (Gemini API agent): <https://aistudio.google.com/docs/antigravity-agent>

**External (secondary / community — flagged, treat as leads).**
- <https://en.wikipedia.org/wiki/Google_Antigravity>,
  <https://fastero.com/blog/google-antigravity>,
  <https://dev.to/epifive/google-antigravity-use-your-own-gemini-api-key-models-and-local-llms-what-works-1033>
- Open-weight model roundups: <https://huggingface.co/blog/daya-shankar/open-source-llms>,
  <https://www.ampere.sh/blog/best-free-ai-models-for-ai-agents>,
  <https://benchlm.ai/best/tool-use>
- Subscription-bridge discussion: <https://github.com/BerriAI/litellm/discussions/20072>,
  <https://github.com/agentydragon/ducktape/issues/4997>,
  <https://aizolo.com/blog/how-to-use-chatgpt-in-claude-code/>
