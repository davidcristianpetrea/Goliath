# Turning on the subscription backend: operator guide (2026-12)

> Companion to [PROVIDER-BACKENDS-PLAN-2026-12.md](./PROVIDER-BACKENDS-PLAN-2026-12.md)
> (the design) and `LOCAL-MODELS-AND-AGENT-HARNESSES-2026-12.md` §3.1, §3.2 and §3.5
> (branch `davidcristianpetrea/HarnessDesign`).
>
> **Verified** = stated in the cited page, repo or Goliath source line.
> **Inference** = my reading. All web sources accessed 2026-12-25 (§7).
> **Not tested:** no bridge was run and no account was signed in for this guide. The
> commands come from the cited docs and source. §5 is how you prove them on your host.

## 1. What you're turning on, and the trade-off (read first)

The `subscription` backend is a keyless Anthropic-format client. It sends
`POST {base}/v1/messages` to a **local** endpoint, by default `http://127.0.0.1:8789`
(`agent/provider.go:164-182`, `:514-525`). Goliath ships the client side only.
**You must supply the endpoint.**

**There is no sturdy, vendor-endorsed bridge from a Claude Code subscription to an API
today.** Bridges exist and some are well maintained, but they can break, or cost you the
account, whenever Anthropic changes its auth, metering or enforcement.

| Backend | Sturdy? | Recommendation |
|---|---|---|
| **Claude via API key, paid by your plan's monthly API credits** (§2.1) | Yes | **Do this first for Claude** if you are on Max, Ultra or Team. |
| **Claude Code subscription via a bridge** (§2.2-2.5) | **No** | Optional, for supervised work on one account you can afford to lose. Never the only backend. |
| **Gemini via API key** (§3) | Yes | **Do this as the second backend**, on the paid tier for real engagement data. |
| **Antigravity subscription via a bridge** (§4) | **No** | **Don't.** Google's terms name this use as abuse. |
| **Drive-by MCP** (Claude Code operates Goliath) | Yes | Sturdiest use of the subscription login itself, but deprioritized by the owner. |

### What Anthropic's pages say

- **Verified:** signed in with a plan, the Agent SDK and `claude -p` "still draw from your
  subscription limits" [S1]. So the SDK on your own login works and is acknowledged.
- **Verified:** OAuth sign-in is "designed to support ordinary use of Claude Code and other
  native Anthropic applications". Developers building products or services, "including those
  using the Agent SDK, should use API key authentication". Plan limits "assume ordinary,
  individual usage". Anthropic may enforce this "without prior notice" [S2].
- **Verified:** the Consumer Terms bar automated access except via an API key "or where we
  otherwise explicitly permit it" [S3].
- **Inference:** one person running the SDK on their own login is a grey area, not a clear
  yes. An autonomous multi-agent engine is hard to call "ordinary, individual usage". Ask
  Anthropic if the account matters to you.

### Security work has its own gate

- **Verified:** Claude's cyber safeguards can block authorized penetration testing. The Cyber
  Verification Program (CVP) lifts this by tier. Pro, Max, Ultra and Team plans can only get
  **Defense Access**. **Red Team Access**, the tier that covers authorized penetration
  testing, is for **organizations on Enterprise or the API** [S4].
- **Inference:** even a perfect bridge may hit refusals an approved API organization would
  not. For Goliath's core workload this is the strongest argument for the API-key route.

## 2. Path A: Claude

### 2.1 Do this first: API key funded by your plan (sturdy, no bridge)

**Verified** [S5]: Max, Ultra and Team plans include monthly Claude API credits, meant "to
build Claude into your own apps and agents".

Max gets $100 a month, Ultra $200, and Team $20 per Standard seat or $100 per Premium seat
(pooled, capped at $500). Free, Pro and Enterprise get none.
They do not roll over. When they run out, requests stop unless the organization has bought
credits or auto-reload. Usage is never charged to the plan itself.

1. claude.ai → **Settings → Billing → API credits → Link organization**. You need 7 days on
   the plan. **Choose carefully:** you cannot change the linked organization yourself.
2. In the Claude Console, create an API key in that organization.
3. Goliath → **System → LLM → New profile** → format **Anthropic**, leave Base URL empty,
   paste the key, and enter a model such as `claude-sonnet-5-6` or `claude-opus-5-6` [S6].
4. **Test connection**, then **Set as active** or bind it to a role (§2.5, step 6).

This is not the `subscription` format, and it is metered. It is also the only route here that
uses plan value inside Goliath with documented vendor support.

### 2.2 Bridge options, checked 2026-12-25

Two mechanisms matter. **SDK/CLI bridges** run Anthropic's own client under your login.
**Token bridges** take the OAuth token and call Anthropic themselves. Anthropic says
developers may not "collect, store, or intermediate Claude.ai credentials or session
tokens" [S2], so avoid the second kind.

| Option | Mechanism | Default address | State (**Verified** via GitHub/npm) | Verdict |
|---|---|---|---|---|
| **Meridian** [S7] | Agent SDK | `127.0.0.1:3456` | v1.101.0 on 2026-12-24, ~2.2k stars, MIT | **Use this if you bridge** |
| **Own thin server** (§2.4) | Agent SDK | yours, `:8789` | Does not exist yet | Best control; you maintain it |
| claude-sub-as-api [S8] | `claude -p` | `127.0.0.1:8787` | Last push 2026-10-29, 0 stars, MIT | Unproven; port **collides with Goliath's console** |
| MehdiMohseni82/claude-code-proxy | Agent SDK | not checked | Last push 2026-09-23, 2 stars, no license | Skip |
| AntonioAEMartins/claude-code-proxy, cc-max-proxy, oliverox/claude-proxy | CLI | varies | Last pushes 2026-03 to 2026-05 | Look abandoned (**Inference**) |
| **CLIProxyAPI** [S9] | Token bridge | all interfaces, `:8317` | v8.1.37 on 2026-12-23, ~61k stars, MIT | **Avoid** (below) |
| aeroxy/claude-proxy | Token bridge | not checked | v1.11.0 on 2026-12-24, no license | **Avoid** |

All of these are **community tools. None is official or endorsed by Anthropic.**

**Why not CLIProxyAPI, the most popular one?** **Verified:** its example config describes
default "request cloaking" for non-Claude-Code clients: a "Claude Code CLI disguise and system
prompt replacement" [S9]. That hides the client from the vendor's enforcement and rewrites
Goliath's system prompts. Setup steps are left out on purpose. For the same reason, do not
install Meridian's optional "scrub" plugins, which strip client fingerprints from prompts.

**Meridian's record** (it is the best available, not safe):

- **Verified:** an open report from 2026-10-21 says an account was **banned after Meridian was
  deployed on a remote server**. A contributor replied that this is "very likely" on a VPS
  [S10]. It is one unconfirmed report, but **a server is exactly Goliath's setup.**
- **Verified:** between May and July 2026, tool-bearing requests failed with
  `400 You're out of extra usage`. The maintainer could not reproduce it on 2026-07-17 and
  closed the issue [S11]. That is the fragility in practice: weeks of breakage, server side.

### 2.3 Set up Meridian

Run it as a separate unprivileged user, so Goliath's agents (which have shell tools) cannot
read the Claude credential (**Inference**, but cheap insurance). Needs Node.js 22+ [S7].

```sh
# As the bridge user. Pin the version: releases land every few days.
npm install -g @anthropic-ai/claude-code @rynfar/meridian@1.101.0

# Sign in through Anthropic's own flow. On a headless host, open the printed URL elsewhere.
claude auth login
claude auth status        # exit code 0 = signed in

# Local shared secret. This is NOT a Claude key. Keep the value for step 4 of §2.5.
export MERIDIAN_API_KEY="$(openssl rand -hex 24)"; echo "$MERIDIAN_API_KEY"

MERIDIAN_HOST=127.0.0.1 MERIDIAN_PORT=8789 \
MERIDIAN_DEFAULT_AGENT=passthrough \
MERIDIAN_CLAUDE_EXTRA_USAGE=never \
meridian
```

- **`MERIDIAN_DEFAULT_AGENT=passthrough` matters for safety.** In passthrough mode the bridge
  returns `tool_use` to the client. In internal mode **the SDK runs the tools itself on the
  host** [S12], which would bypass Goliath's scope and approval gates. The `passthrough`
  adapter always forces the safe mode (**Verified** in its source).
- `MERIDIAN_CLAUDE_EXTRA_USAGE=never` stops routing to an account seen drawing paid Extra
  Usage. It is not a hard spend cap [S12], so also turn Extra Usage off in claude.ai.
- Prefer `claude auth login` over `meridian profile add --headless`. **Verified:** the latter
  exchanges the OAuth code itself [S13], which sits badly with the rule quoted in §2.2.
- Keep it alive with your usual service manager, and store the secret in a root-owned
  environment file. Never bind it to a public interface.

**Health:** `GET /health` (sign-in state, no key needed), `GET /livez` (process alive),
`GET /readyz` (503 with the failed check) [S12].

**Known gaps with Goliath:**

- **Verified:** `max_tokens` is ignored unless `MERIDIAN_ENFORCE_MAX_TOKENS=1` [S12].
- **Verified:** above 15 tools, non-core tools are deferred behind a search step;
  `MERIDIAN_DEFER_TOOL_THRESHOLD=0` turns that off [S12]. Try it if agents miss tools.
- **Verified:** at most 10 SDK queries run at once by default [S12].

### 2.4 Alternative: your own thin server on the Claude Agent SDK

This is the plan's §8 item 1. Same policy position as Meridian, but no third-party code and
no surprise releases. **It needs building; nothing here is ready to run.**

- **Install and sign in:** `npm install @anthropic-ai/claude-agent-sdk` (0.3.358 is current),
  then `claude auth login`. For a service, `claude setup-token` gives a one-year token for
  `CLAUDE_CODE_OAUTH_TOKEN` [S14]. Leave `ANTHROPIC_API_KEY` and
  `ANTHROPIC_AUTH_TOKEN` unset: both take precedence over it.
- **Serve:** `POST /v1/messages` (JSON and SSE), `GET /v1/models` and `GET /health` on
  `127.0.0.1:8789`. Health must distinguish "down" from "signed out".
- **Hard part:** the SDK is an agent loop, not a completion API. Register Goliath's tools as
  in-process MCP tools, disable built-in tools (`tools: []`), load no host settings
  (`settingSources: []`), stream with `includePartialMessages`, and stop before any tool runs
  with a `PreToolUse` hook returning `defer` or `deny` [S15]. Then map history back to a session.
- **Inference:** the plan's "100-200 lines" is optimistic. It covers a demo. Meridian's docs
  show how much goes into session resume, parallel tool calls and caching.

### 2.5 Wire it into Goliath

1. **System → LLM → New profile** → preset **"Claude Code (subscription)"**.
2. Format becomes *Subscription bridge*. Base URL: `http://127.0.0.1:8789`. Do not add
   `/v1/messages`; it is appended for you, and stripped if pasted (`agent/provider.go:248-254`).
3. **Model:** type an ID your plan serves, e.g. `claude-sonnet-5-6`. To fetch the list instead,
   first turn on **Allow private / LAN model endpoints** on the same page.
4. **API key:** leave it empty for a bridge with no secret. **If you followed §2.3, paste the
   `MERIDIAN_API_KEY` value.** Goliath sends it to the bridge as `x-api-key`. Never paste a
   Claude token or a real Anthropic key here.
5. **Custom session header:** `x-litellm-session-id`. This is the header Meridian's
   `passthrough` adapter reads as the session key. Without one, each tool round starts a fresh
   session: the model loses its earlier turns and cache cost climbs, while every request still
   returns 200 [S12]. (**Inference** from both codebases; confirm with §5, step 4.)
6. **Create → Test connection**, then **Set as active**, or bind it to one role under
   **System → Agent → (agent) → Default model (LLM profile)**.

> **Pool note (fixed in this PR).** A keyless `subscription` profile is now a valid failover
> target: `PoolProfiles()` accepts `format IN ('ollama','subscription')` alongside keyed rows
> (`db/config.go`), so you do **not** need to put the bridge secret in the key field for pool
> eligibility. (Before this fix a keyless subscription profile was dropped from the chain even
> as the active/default — it only worked on the direct, non-pool path.)

## 3. Path B: Gemini via API key (recommended second backend)

No bridge. Uses the existing `openai` format.

1. Create a key at <https://aistudio.google.com/apikey>. **Verified:** new AI Studio keys are
   "auth keys", and unrestricted older keys are rejected [S16].
2. Goliath → **System → LLM → New profile** → preset **Gemini**. It sets format **openai** and
   base URL `https://generativelanguage.googleapis.com/v1beta/openai`. **Verified** as the
   current URL [S17]; Goliath appends `/chat/completions`.
3. Paste the key and choose a model:

   | Model ID [S18][S19] | Use for | Free tier | Paid, per 1M tokens in / out |
   |---|---|---|---|
   | `gemini-helium` | High-volume roles, workers | Yes | $1.50 / $7.50 |
   | `gemini-4-hydrogen` | Everyday agent work | Yes | $1.50 / $7.50 |
   | `gemini-4-neon` | Harder agent work | No | $3.00 / $15.00 |
   | `gemini-4-carbon` | Planner, hardest reasoning | No | $4.00 / $20.00 |

   Do not use `gemini-4-argon`: it is deprecated and new projects cannot call it [S18].
4. Leave thinking type unset. If you set reasoning effort, use `low`, `medium` or `high`,
   which all four accept [S17].
5. **Create → Test connection**, then bind per role as in §2.5, step 6. Suggested start:
   `gemini-helium` for workers and `gemini-4-carbon` for the planner, then let the eval harness
   decide.

**Tool calling is covered.** Gemini requires its thought signatures to be echoed back on tool
calls, and Goliath's LLM library does that (Norma v0.4.12, `llm/openai.go:35-50`).

**Limits and data:**

- **Verified:** limits apply **per project, not per key**, so extra keys in one project add
  nothing. Daily quotas reset at midnight Pacific. Google does not list fixed numbers for these
  models; read yours at <https://aistudio.google.com/rate-limit> [S20]. Figures on third-party
  sites contradict each other.
- **Verified:** on the free tier, Google may use prompts and outputs to improve its products,
  human reviewers may read them, and it says not to submit confidential information. In the
  EEA, Switzerland and the UK the paid-tier data terms apply even to free quota [S21].
- **So:** use the **paid tier** for engagement data, wherever you are.

## 4. Path C: Antigravity subscription via a bridge (don't)

A mechanism exists: Meridian has a preview Antigravity backend that drives Google's `agy`
CLI [S7]. **Do not use it for Goliath.**

- **Verified:** Google's Antigravity terms list as abuse using its OAuth credentials in
  third-party software, and "repurposing the Antigravity harness to act as **a raw model proxy
  for an external agent loop or inference backend**". That is exactly this use. Violations can
  suspend Antigravity access, with an appeal path and no effect on the wider Google
  account [S22].
- **Verified:** the same terms allow running the unmodified CLI headless, or calling it as a
  tool or subagent from another harness [S22]. That suits a future "ask Antigravity" tool, not
  an LLM backend.

**Use Path B.** This supersedes the plan's §3.2 (second option), §4.C and §8 item 5.

## 5. Verification and health

Run these in order. Steps 1-3 apply to the bridge only.

```sh
export BRIDGE_KEY='<the MERIDIAN_API_KEY value>'

# 1. Is it up and signed in?
curl -s http://127.0.0.1:8789/health; echo; curl -s 'http://127.0.0.1:8789/readyz?verbose'

# 2. Does it answer on the wire Goliath uses?
curl -s http://127.0.0.1:8789/v1/messages -H "x-api-key: $BRIDGE_KEY" \
  -H 'anthropic-version: 2023-06-01' -H 'content-type: application/json' \
  -d '{"model":"claude-sonnet-5-6","max_tokens":256,
       "messages":[{"role":"user","content":"Reply with OK"}]}'

# 3. Does it hand tool calls BACK? Expect "stop_reason":"tool_use" and a tool named get_time.
curl -s http://127.0.0.1:8789/v1/messages -H "x-api-key: $BRIDGE_KEY" \
  -H 'x-litellm-session-id: smoke-1' \
  -H 'anthropic-version: 2023-06-01' -H 'content-type: application/json' \
  -d '{"model":"claude-sonnet-5-6","max_tokens":1024,
       "tools":[{"name":"get_time","description":"Current time in a city",
         "input_schema":{"type":"object","properties":{"city":{"type":"string"}},"required":["city"]}}],
       "messages":[{"role":"user","content":"Use get_time for Paris."}]}'
```

4. **Test connection** in Goliath. It sends one `ping` **without tools**
   (`agent/provider.go:815-858`), so a pass does not prove tool calling. Step 3 does. After
   that, run a short task on the local eval corpus and check in the bridge's `/telemetry` that
   later rounds resume the session.

**What Goliath does when a bridge fails** (`llmpool/pool.go:231-260`, `llmpool/health.go`):

| Failure | Tries next profile? | Breaker |
|---|---|---|
| Bridge down (connection refused), 429, 5xx | Yes | Opens after 3 failures in a row |
| 401, 402, 403, 404 (signed out, wrong secret, unknown model) | Yes | Opens at once |
| **400** (e.g. the "extra usage" error in §2.2) | **No**, the call fails | Does not open |
| Any error after output has started | No, the call fails | Does not open |

An open breaker cools for about 1, 5, then 30 minutes. Use **Recover all** on the LLM page to
clear it after a fix.

**All of this is off by default** (`server/manager.go:655-677`). On **System → LLM**, turn on:

- **Enable pool**, or only the active profile is ever used.
- **Also fall back when a pinned config fails**, or a role bound to the bridge just fails.

## 6. Caveats and rotation

- **Never depend only on a bridge.** Keep an API-key or self-hosted profile in the pool, with
  both switches above on.
- **Equal priority does not rotate the active profile.** The active or bound profile always
  goes first; only the *fallbacks* rotate among equal priorities (`server/llmpool.go:293-311`,
  `llmpool/pool.go:186-208`). So two equal-priority subscription profiles give failover, not an
  even split. This corrects the plan's §2 and §5.
- **Multiple accounts:** I found no Anthropic page that endorses combining subscriptions to
  raise limits, and limits "assume ordinary, individual usage" [S2]. Treat rotation as added
  ban risk, and never share or borrow accounts [S3].
- **Sign-ins lapse.** Alert on `/health`, not only on failed tasks.
- **Plan limits are shared** with your own Claude Code use. A busy run can lock you out.
- **Upgrade on purpose:** pin the version, then rerun §5 after every bridge or CLI update.
- **Gate every backend on the eval harness** before real work, with zero scope violations
  ([EVAL-HARNESS-2026-12.md](./EVAL-HARNESS-2026-12.md)).

**Suggested end state:** active = Claude via API key (§2.1); fallback = Gemini paid (§3); then
a self-hosted model; the bridge, if you run one, bound to a single supervised role.

## 7. Sources (all accessed 2026-12-25)

**Anthropic:** S1 [Agent SDK with your Claude plan](https://support.claude.com/en/articles/15036540-use-the-claude-agent-sdk-with-your-claude-plan) ·
S2 [Legal and compliance](https://code.claude.com/docs/en/legal-and-compliance) ·
S3 [Consumer Terms](https://www.anthropic.com/legal/consumer-terms) (version served: effective 2025-10-08) ·
S4 [Cyber Verification Program](https://support.claude.com/en/articles/14604842-cyber-verification-program) ·
S5 [Monthly API credits](https://support.claude.com/en/articles/17154008-monthly-api-credits-for-max-ultra-and-team-plans) ·
S6 [Models overview](https://platform.claude.com/docs/en/about-claude/models/overview) ·
S14 [Authentication](https://code.claude.com/docs/en/authentication) ·
S15 Agent SDK [reference](https://code.claude.com/docs/en/agent-sdk/typescript), [hooks](https://code.claude.com/docs/en/agent-sdk/hooks), [custom tools](https://code.claude.com/docs/en/agent-sdk/custom-tools)

**Community, not official:** S7 [Meridian](https://github.com/rynfar/meridian) ·
S8 [claude-sub-as-api](https://github.com/huybik/claude-sub-as-api) ·
S9 [CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI) and its [example config](https://github.com/router-for-me/CLIProxyAPI/blob/main/config.example.yaml) ·
S10 [Meridian #1439](https://github.com/rynfar/meridian/issues/1439) (user report) ·
S11 [Meridian #516](https://github.com/rynfar/meridian/issues/516), [#495](https://github.com/rynfar/meridian/issues/495) ·
S12 Meridian [configuration](https://github.com/rynfar/meridian/blob/main/docs/configuration.md), [passthrough adapter](https://github.com/rynfar/meridian/blob/main/src/proxy/adapters/passthrough.ts) ·
S13 [Meridian profiles](https://github.com/rynfar/meridian/blob/main/docs/profiles.md)

**Google:** S16 [API keys](https://aistudio.google.com/docs/api-key) ·
S17 [OpenAI compatibility](https://aistudio.google.com/docs/openai) ·
S18 [Models](https://aistudio.google.com/docs/models) ·
S19 [Pricing](https://aistudio.google.com/docs/pricing) ·
S20 [Rate limits](https://aistudio.google.com/docs/rate-limits) ·
S21 [Gemini API terms](https://aistudio.google.com/docs/terms) ·
S22 [Antigravity Additional Terms](https://antigravity.google/terms)
