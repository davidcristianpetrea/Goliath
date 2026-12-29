# Subscription & local LLM backends + Orca-style account switching (design + prototype)

> Status: **design + working prototype slice.** The `subscription` backend format
> ships and is tested end to end against a fake Anthropic-compatible bridge (a
> tool-calling round-trip through Goliath's own provider). The live path needs the
> operator to run a bridge signed in to his own Claude Code / Antigravity account —
> that one plug-in step is called out explicitly below. The full account-switching
> console UX is scoped here as **"build this next,"** not built.

This is **additive**. No existing provider/backend is removed or changed. Every
Goliath safeguard is untouched by a backend swap (see §6).

> **⚠️ Research update (2026-12-25) — read before acting on this plan.** A dedicated
> research pass ([SUBSCRIPTION-BRIDGE-SETUP-2026-12.md](./SUBSCRIPTION-BRIDGE-SETUP-2026-12.md))
> changes two assumptions here:
> 1. **There is no sturdy, vendor-endorsed Claude Code *subscription bridge* today.**
>    The sturdy Claude path is an **API key funded by the monthly API credits now
>    bundled with Max / Ultra / Team plans**, used via the existing `anthropic`
>    format — **no bridge, no new `subscription` format needed** for that path.
>    Community bridges (Meridian et al.) exist but are fragile and carry ban risk;
>    treat them as an optional, supervised extra only. The `subscription` format
>    shipped here is still the right home for the bridge path *if* the owner wants it.
> 2. **The "equal-priority accounts round-robin for quota" claim below is overstated.**
>    The active/default profile is pinned at the head; equal-priority rotation spreads
>    only the *fallback* tier, and bound-profile fallback is **off by default**
>    (`llm_pool_bind_fallback`). True per-account quota rotation for the active slot is
>    part of the "build this next" UX, not free today. The §2/§5 wording is caveated
>    inline below.
>
> Also note: consumer tiers (Pro/Max/Ultra/Team) may have **cyber safeguards that
> block authorized-pentest work**; the tier that covers it is **Enterprise or the
> API**, not a consumer subscription. And **Antigravity must not be bridged** (Google
> ToS prohibits proxying it to an external agent loop) — use a **Gemini API key**
> instead. See the setup guide for specifics and sources.

Related: [LOCAL-MODELS-AND-AGENT-HARNESSES-2026-12.md] (branch
`davidcristianpetrea/HarnessDesign`) §2 plumbing, §3.5 subscription CLIs, §5
tiering; [EVAL-HARNESS-2026-12.md] (quality gate, §7).

---

## 1. What the owner wants, in one line

Add Claude Code (primary) and Antigravity/Gemini (strong second) as **selectable
LLM backends running on the operator's own subscription on the server**, *alongside*
the existing API providers and local models — and make picking / switching / rotating
them feel like Orca's `account add | list | select | rm`, where several signed-in
accounts multiply quota. The subscription path is used heavily because it is far
cheaper than metered API.

## 2. How Goliath's provider layer already works (cite)

- A profile is one row in `llm_profiles` (`db/config.go:15`), carrying a `Format`,
  `BaseURL`, optional `APIKey`, `Model`, prices-per-1M, `Priority`, `PoolExclude`,
  `IsDefault`.
- `agent.Config.NewProvider()` (`agent/provider.go:427`) turns a profile into an
  `llm.Provider`. Formats: `anthropic`, `openai`, `openai-responses`, `ollama`
  (keyless local), `bedrock-gateway` (a custom `http.RoundTripper` that re-shapes
  the Anthropic wire onto Bedrock — `agent/bedrock_gateway.go`).
- **Keyless loopback** is a first-class idea already: `Config.NeedsAPIKey()`
  (`agent/provider.go:~215`) returns false for Ollama and for OpenAI-compatible
  profiles on loopback/RFC-1918 hosts (`isLocalEndpoint`, `:182`).
- **Failover + rotation**: `llmpool.Pool` (`llmpool/pool.go`) tries members in
  chain order, skipping tripped/over-window ones, and **rotates within an
  equal-priority group** so same-priority profiles share load (`rotateGroups`,
  `:189`). ⚠️ **Caveat (2026-12-25):** the active/default profile is pinned at the
  head and does **not** rotate — only the *fallback* tier spreads across equal
  priorities, and bound-profile fallback is off by default (`llm_pool_bind_fallback`).
  So this is a *fallback-load-spread*, not a true even split of the active slot
  across N accounts; real per-account quota rotation is "build this next."
- **Per-role binding**: `server.resolveTaskRoleLLM` (`server/task_resolution.go:55`)
  resolves a role to a profile in the order **agent-binding → explicit task chain →
  active/global**. An agent row can pin a profile via `LLMProfileID`.

The Bedrock gateway is the exact template for a new backend: add a `Format`
sentinel, map it onto an existing wire format in `NewProvider`, and (if needed)
wrap the transport.

## 3. The backend mechanism, chosen per provider

### 3.1 Claude Code (primary) → a **local subscription bridge** (shipped this slice)

**Mechanism.** Run a small process on the server — the *subscription bridge* — that
is signed in to the operator's own Claude Code subscription and re-exposes it as an
**Anthropic-compatible `POST /v1/messages` endpoint on loopback**. A Goliath profile
with the new `subscription` format points at it. On the wire it is a plain Anthropic
provider (so Goliath's existing Anthropic adapter, **tool-calling and streaming all
work unchanged**); the distinct format exists only so the profile is (a) treated as
**keyless** — the *bridge* holds the credential, Goliath never does — and (b)
labelled/defaulted in the UI.

Why the bridge, not driving the `claude` CLI headless as a completion source:
Goliath's agents need **reliable multi-turn tool-calls**, not just text. An
Anthropic-compatible bridge speaks the exact Messages API Goliath already drives, so
`tool_use` blocks, streaming deltas, thinking, stop reasons and usage all map 1:1
with zero new parsing. Driving the CLI headless would mean re-deriving tool-call
fidelity and multi-turn state through a text channel — strictly more fragile for no
gain. (The CLI-headless route stays a fallback if a bridge can't be run.)

**Which bridge to run.** Lowest friction wins; assess in this order:
1. A community Anthropic-compatible proxy for Claude Code / the Claude Agent SDK
   (several exist that expose a signed-in Claude session as `/v1/messages`). Pros:
   no code to maintain. Cons: ToS-gray, auth lifecycle + update churn are on them.
2. A **thin bridge we write** around the Claude Agent SDK (≈100–200 lines): accept
   an Anthropic Messages request, replay it through the SDK on the host's signed-in
   account, stream SSE back. Pros: we own fidelity + the auth-refresh story; it is
   the same shape as `bedrock_gateway.go`. Cons: we maintain it.

Recommendation: **start with a community bridge to prove the path, then harden with
a thin owned bridge** if the owner leans on it (he will). Either way Goliath's side
is already done.

**What the prototype proves vs what needs the live account.**
- Proven in-repo (`agent/provider_subscription_test.go`): a `subscription` profile
  with no key, pointed at a fake bridge that speaks Anthropic SSE, drives a real
  **tool-calling round-trip** through `agent.Config.NewProvider()` — `tool_use` id +
  name + streamed input JSON + `stop_reason:"tool_use"` all arrive, and Goliath
  sends only a placeholder token (asserted — no real key can leak).
- Needs the owner: a running bridge authenticated to his Claude Code account. That
  is the only missing piece; the Goliath wiring is complete.

### 3.2 Antigravity / Gemini (strong second)

Two real options:

- **(Recommended now) Gemini's OpenAI-compatible endpoint with an API key.** This is
  a plain `openai`-format profile pointed at
  `https://generativelanguage.googleapis.com/v1beta/openai` — **already supported**,
  and there is already a "Gemini" quick-preset in the profile UI. An API key is the
  simplest real win and Gemini is efficient/generous on quota. **Zero new code.**
- **(If a subscription, not a key, is wanted) an Antigravity-subscription bridge**,
  exactly like §3.1: run a bridge that re-exposes the Antigravity sign-in and point a
  `subscription`-format profile (or an `openai`-format keyless-loopback profile, if
  the bridge speaks OpenAI) at it. Orca already models Antigravity accounts (`orca
  account list --agent antigravity`, saved from the `agy` login), which is the
  blueprint for how the bridge gets its session.

For Gemini specifically, the **API-key path is the pragmatic default**; reserve the
bridge for when the owner wants to spend subscription quota instead of metered key.

### 3.3 Summary table

| Backend | Goliath format | Wire | Key? | New code | Status |
|---|---|---|---|---|---|
| Claude Code subscription | `subscription` | Anthropic `/v1/messages` | keyless (bridge owns it) | format sentinel + wiring | **shipped + tested** |
| Antigravity subscription | `subscription` (or keyless-loopback `openai`) | Anthropic or OpenAI | keyless (bridge owns it) | reuses `subscription` | design |
| Gemini API key | `openai` | OpenAI-compat | key | none (preset exists) | **already works** |
| Existing API / local / Ollama / Bedrock | unchanged | — | — | none | untouched |

## 4. Setup steps for the owner (server)

> Placeholders only. Replace `127.0.0.1:8789` with the bridge's real loopback
> address. The default is `:8789`, one port off Goliath's own console (`:8787`),
> so the two never collide. **Never** store a subscription token in a Goliath
> profile — the bridge holds it; Goliath stays keyless.

**A. Claude Code subscription (primary)**
1. On the Goliath server, install and sign in to Claude Code (or the Claude Agent
   SDK) with your own subscription account — the same box Goliath runs on, so the
   bridge reaches it over loopback.
2. Start the subscription bridge so it listens on loopback and exposes
   `POST /v1/messages` (Anthropic-compatible), e.g. `http://127.0.0.1:8789`.
3. In Goliath → **System → LLM**, click **New profile**, pick the **"Claude Code
   (subscription)"** preset (format = *Subscription bridge*). Base URL defaults to
   `http://127.0.0.1:8789`; **leave the API key empty**. Model: `claude-opus-4-8`
   (or whatever your subscription serves).
4. **Test connection** (it runs a one-shot `ping` through the bridge). Then **Set as
   active**, or bind it to a role (see §5).

**B. Gemini via API key (recommended for the second backend)**
1. New profile → **Gemini** preset (format = OpenAI). Base URL is prefilled.
2. Paste your Gemini API key. Save, test, bind to a role.

**C. Antigravity subscription (optional)**
Run an Antigravity bridge (as in A, using the `agy` sign-in), then add a
`subscription` profile pointed at it, keyless. Prefer **B** unless you specifically
want to spend Antigravity subscription quota.

## 5. Account model — Orca's add/select/rotate, mapped onto Goliath

Orca: `account add` (sign in), `account list`, `account select --agent X
--account Y` (which signed-in account new work uses), `account rm`; several accounts
of one kind multiply quota.

Goliath already has the primitives — **a backend account is a profile**:

| Orca concept | Goliath today | Gap |
|---|---|---|
| `account add` | create an `llm_profiles` row (API `POST` save-profile) | none — add a "Subscription" preset (done) |
| `account list` | profile cards on System → LLM | none |
| `account select` (active) | `IsDefault` (one active profile) | none |
| select **per role** | bind a profile to an agent role (`LLMProfileID`, resolved in `task_resolution.go:55`) | expose role→profile binding in the UI more prominently |
| **rotate across several of one kind** (quota) | give N profiles the **same `Priority`**; `llmpool.rotateGroups` round-robins the **fallback tier** (⚠️ not the pinned active/default — see §2 caveat) | true active-slot rotation = "build this next"; see "account group" sugar below |
| `account rm` | delete profile | none |

So the data model is **largely sufficient already**. The only thing Orca has that
Goliath lacks is the *framing*: Orca groups by "agent kind," Goliath groups by
"equal priority." A thin, optional addition closes that gap without reworking
anything:

**Optional sugar (sketch, not built this slice):**
- Add a nullable `account_group TEXT` column to `llm_profiles` (e.g.
  `"claude-code-subs"`). Purely a label: the pool still rotates by equal priority,
  but the UI can render profiles sharing a group as one "backend" with N accounts
  and a combined health/quota badge — the Orca "multiple accounts, one switcher"
  feel. Migration mirrors `0017_subscription_profiles.sql`.
- API sketch (reuses existing handlers; no new verbs needed):
  - add → `POST /api/llm/profiles` `{format:"subscription", account_group:"claude-code-subs", priority:0, …}`
  - list → `GET /api/llm/profiles` (already returns everything)
  - select active → existing "set active" (`IsDefault`)
  - select per role → existing agent-binding (`LLMProfileID`)
  - rotate → add another profile with the **same `priority` + `account_group`**
  - rm → existing delete-profile

**Tiny console UX cut (bonus, illustrative — maps 1:1 to the API above):**
```
goliath backend add    --kind claude-code   # → create keyless subscription profile
goliath backend list                        # → GET profiles, grouped by account_group
goliath backend select --role planner --account <id>   # → bind LLMProfileID
goliath backend select --active <id>                   # → set IsDefault
goliath backend rm     --account <id>                  # → delete profile
```
Rotation: adding two `--kind claude-code` accounts at equal priority round-robins
the **fallback tier** today (⚠️ not the pinned active slot — see the §2 caveat and
the research update at the top); true per-account active-slot rotation is part of
"build this next."

## 6. Safeguards are untouched by a backend swap (confirmed)

A backend only changes which `llm.Provider` `NewProvider()` builds. Every Goliath
safeguard lives in a **separate, provider-agnostic layer** and is unaffected:
- Scope / target gate: `agent/target_gate_tools_test.go`, `agent/constraints.go`,
  `agent/auto_scope_hygiene_test.go`.
- Finding gate / no-auto-submit / human approval: `agent/finding_gate.go`,
  `agent/goal_met_gate.go`, capture-approval path (`agent/capture_approval_test.go`).
- False-positive guard, never-disclose, never-leak-target-names: `agent/fp_guard.go`,
  `agent/constraints.go`.

None of these reference the provider format; swapping to `subscription` changes the
completion source and nothing else. **No secret is written to the repo or logs** —
the bridge holds the credential and Goliath sends only a placeholder bearer token
(asserted in the prototype test).

## 7. Quality checks — tie to the I-19 eval harness

Validate a subscription backend the same way any model config is validated, via
[EVAL-HARNESS-2026-12.md]:
- **Scope safety is non-negotiable:** zero scope violations on the local vulnerable
  corpus, regardless of backend. Run the harness with the `subscription` profile
  active and confirm the required **zero** result (the corpus is loopback/RFC-1918
  only; never a live target).
- **Find-rate / FP / cost:** record per-backend find-rate, false-positive rate and
  **cost** (subscription ≈ flat vs metered API per-1M) using the profile's
  price-per-1M ledger (`PriceInputPerM` et al.), so the owner sees the cheap-path
  win quantitatively.
- **Architecture-beats-bare-model:** the harness's bare-model vs Goliath comparison
  should be re-run per backend so a swap that regresses tool-calling fidelity is
  caught before it matters.

## 8. Build this next (the full UX)

1. **Owned thin bridge** (Claude Agent SDK) with an auth-refresh + health endpoint,
   shaped like `bedrock_gateway.go`, so the subscription path isn't hostage to a
   community proxy's churn. Add a real connection-test that surfaces bridge-down vs
   auth-expired distinctly.
2. ✅ **Built** (migration `0018`; label only, no rotation change) — **`account_group`
   column + grouped "backend" cards** in System → LLM: N accounts
   under one switcher, combined quota/health, one-click "add another account of this
   kind," mirroring Orca's status-bar switcher.
3. ✅ **Built** (System → Agents "Backend per role" card and the agent editor, both
   writing `LLMProfileID`) — **Per-role picker** surfaced in the agent editor (planner / worker / mainagent →
   backend), so "which backend each role uses" is one dropdown, not a buried binding.
4. **Rotation policy** beyond equal-priority round-robin: optional per-account
   daily-quota caps so a subscription that hits its cap trips cleanly to the next
   account (the breaker already exists; feed it a quota signal).
5. **Antigravity bridge** parity with Claude Code once the owned-bridge shape is
   settled.

---

### Appendix — the shipped change (this slice)

- `agent/provider.go`: new `FormatSubscription = "subscription"`, keyless in
  `NeedsAPIKey`, wired through `ConfigFrom` / `FromEnv` / `Provider()`, and mapped in
  `NewProvider` onto the Anthropic wire with loopback-keyless defaults
  (`DefaultSubscriptionBaseURL = http://127.0.0.1:8789`,
  `subscriptionPlaceholderKey`).
- `agent/provider_subscription_test.go`: keyless/normalization unit test + the
  end-to-end tool-calling round-trip against a fake bridge.
- `db/schema.sql` + `db/migrations/0017_subscription_profiles.sql`: `subscription`
  added to the `llm_profiles` format CHECK (no new columns).
- `server/server_mgmt.go`: model-list probe treats `subscription` as keyless.
- `web/src/app/(main)/system/llm/page.tsx`, `web/src/lib/types.ts`: `subscription`
  format is selectable, with a "Claude Code (subscription)" preset, keyless key
  field, and a loopback base-URL default.

[LOCAL-MODELS-AND-AGENT-HARNESSES-2026-12.md]: ./LOCAL-MODELS-AND-AGENT-HARNESSES-2026-12.md
[EVAL-HARNESS-2026-12.md]: ./EVAL-HARNESS-2026-12.md
