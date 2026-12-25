# Claude subscription backend on the official Agent SDK (2026-12)

> Builds on [SUBSCRIPTION-BRIDGE-SETUP-2026-12.md](./SUBSCRIPTION-BRIDGE-SETUP-2026-12.md) §2.4 and
> [PROVIDER-BACKENDS-PLAN-2026-12.md](./PROVIDER-BACKENDS-PLAN-2026-12.md) §8. Prototype:
> [`tools/claude-bridge/`](../../tools/claude-bridge/bridge.py).
>
> **Docs** = stated on the cited official page (all accessed 2026-12-25, §8).
> **Tested** = seen with the real `claude` CLI 2.1.358 talking to a fake API on loopback, with a
> dummy key. **Inference** = my reading.
> **Not tested:** the real `claude-agent-sdk` package, a real subscription, a real model. §6 is how
> to close that gap.

## 1. Verdict

**Can the Agent SDK act as a pure relay with the caller's tools? Yes, with one change to the idea.**
It cannot be a *stateless* single-turn endpoint without losing fidelity. It works well if the
bridge keeps **one SDK session open per Goliath conversation**. Then `tool_use`, parallel calls,
`tool_result`, streaming, usage and prompt caching all stay native.

**Recommendation: use an API key funded by the plan's monthly credits for security work.** Keep this
bridge as an optional, supervised extra. Do not build the Go `claude -p` provider.

The reason is policy more than engineering:

- **Docs:** penetration testing workloads "trigger fallback frequently, often on the first request"
  in Claude Code [D1]. The bridge cannot change that, and does not try to.
- **Docs:** subscription sign-in is "designed to support ordinary use of Claude Code and other native
  Anthropic applications", and developers building on the Agent SDK "should use API key
  authentication" [D2].

**Is this "what Orca does"?** Only partly. Orca starts the official CLI and Claude Code itself is the
agent. Here Goliath is the agent and Claude Code is reduced to a model endpoint. The sign-in is the
same, but the use is less ordinary. The literal equivalent is Claude Code driving Goliath over MCP
(the guide's "drive-by MCP").

## 2. How it works

```
Goliath                      bridge (127.0.0.1:8789)            Agent SDK -> claude CLI
POST history + tools   --->  open a session                -->  model request
<--- tool_use A, B           map events, strip name prefix <--  tool_use A, B
gates, approval, run         handlers for A and B wait
POST history + results --->  find the session by history   -->  handlers return, same session goes on
<--- next message                                          <--  next message
```

Each Goliath tool is registered as an in-process SDK tool. Its handler does one thing: wait for the
matching `tool_result` in Goliath's next request. **Docs:** in-process servers have no idle limit
[D3], so a long scan or a slow human approval is fine.

A request continues an open session only if model, system prompt, tools, thinking, effort and history
all match, and it answers exactly the pending calls. Otherwise the bridge opens a new session and
**replays the history as JSON text**. That happens after a compaction, a tool-list change, a bridge
restart or an eviction. The `x-bridge-mode` response header says which: `new`, `warm` or `replayed`.

### Why not the obvious alternatives

| Idea | Why not |
|---|---|
| `--bare` | **Docs + CLI help:** bare mode never reads the subscription login [D4]. |
| `PreToolUse` hook returning `defer` (guide §2.4) | **Docs:** at most one call stays pending; the others are refused and the model is told to repeat them [D5]. Breaks parallel calls. |
| `max_turns=1` and deny tools | You get the `tool_use`, but the next request must rebuild history. |
| Feed assistant turns over stdin | **Tested:** accepted, but the first user message lands *after* them. Undocumented. |
| Write a transcript file and resume it | **Tested:** keeps native blocks, but the CLI marks unanswered calls as interrupted and adds an extra assistant turn. The format is undocumented. |

## 3. The options that make it a relay

The full set is `sdk_options` in `bridge.py`. Python SDK names, with CLI flags in brackets:

| Option | Effect |
|---|---|
| `tools=[]` (`--tools ""`) | No built-in tools |
| `mcp_servers={"g": …}`, `strict_mcp_config=True` | Only the caller's tools |
| `setting_sources=[]` (`--setting-sources ""`) | No host settings, hooks or `CLAUDE.md` |
| `permission_mode="dontAsk"` + `allowed_tools` | Anything unlisted is denied |
| `PreToolUse` hook, `on_failure="block"` | Second deny, and records each call's id |
| `verbatim_prompts=True`, `CLAUDE_CODE_DISABLE_ATTACHMENTS=1` | **See the warning below** |
| `ENABLE_TOOL_SEARCH=false` | All tool schemas are sent, none deferred |
| `DISABLE_COMPACT=1`, `CLAUDE_CODE_MAX_RETRIES=0` | Goliath owns compaction and retries |
| `settings={"switchModelsOnFlag": false}` | No silent switch to another model after a safety flag |
| `anthropic/maxResultSizeChars` = 500,000 | Without it, results over 50,000 characters become a 2 KB preview |
| `include_partial_messages=True` | Raw API stream events |

> **Warning, for any bridge of this kind.** **Tested:** with every tool off, the text `@/some/file` in a
> prompt still made the CLI read that file and send its contents to the API, and `/context` ran as a
> command. Goliath's prompts contain target-controlled text, so that is a file-read hole.
> **Tested:** either setting above stops the file read; `verbatim_prompts` also stops commands.

### Gates stay in Goliath

The bridge has no code that runs a command, opens a target or approves anything. It also fails closed:
it refuses to run if the SDK reports any tool Goliath did not send, and errors if the model calls one.
Scope, target, command and finding gates, human approval and never-auto-submit are untouched, because
Goliath still receives a plain `tool_use` and decides. No existing Go code changed.

One new exposure: Goliath's agents have shell tools. Run the bridge as **another OS user**, or they can
read the Claude credential, and set `CLAUDE_BRIDGE_SECRET`, or they can use the endpoint.

## 4. Fidelity

| Feature | Result | Basis |
|---|---|---|
| `tool_use` id, name, input | Kept. The model sees `mcp__g__bash`; Goliath sees `bash` | Tested |
| Parallel calls, results in any order, `is_error` | Kept, native blocks | Tested |
| 60,000-character tool result | Kept whole | Tested |
| Streaming | Raw API events, passed through | Tested |
| Usage, including cache fields | Passed through | Tested |
| Prompt cache | The CLI sets its own cache breakpoints on system prompt and latest turn. Real hit rate unknown | Tested / not measured |
| `max_tokens` | Applied when a session opens; later changes ignored | Tested |
| `thinking`, `effort` | Mapped. `enabled` without a budget becomes `adaptive` | Mock only |
| Refusals | `stop_reason: "refusal"` reaches Goliath, which already handles it. The CLI starts one hidden retry before the bridge closes it | Tested |
| `temperature`, `top_p`, `top_k`, `stop_sequences` | **Dropped**, listed in `x-bridge-ignored` | No SDK option |
| `tool_choice` other than `auto`, prefill, server tools, documents | Rejected with 400 | By design |
| Text sent next to tool results | Arrives, wrapped in "The user sent a new message while you were working" | Tested |
| Extra context | The CLI adds an identity line and a message with cwd, OS and date. Not removable that I found | Tested |
| Replayed history | Works, but tool calls and results become text | Mock only |

**Consequences**

- **Keep the interception judge and other one-shot classifiers on an API profile.** The judge asks for
  temperature 0 (`server/intercept.go`), which the SDK cannot give.
- **Replays weaken the line between data and instructions**, since target output then sits in a user
  message. Goliath's own untrusted-output markers are still inside it.
- **Memory:** Anthropic suggests about 1 GiB per session [D6]. The default is 8 sessions. When full,
  finished conversations are dropped first, then the oldest waiting one, which is replayed later.
- **Latency:** about 0.8 s to open a session here (one run took 5 s under load), under 0.5 s to continue.
- Every CLI update can change this behaviour. Pin versions and rerun `smoke.py` after upgrading.

## 5. The tier problem

**This transport does not bypass or soften Anthropic's cyber safeguards.** They act on the model side,
on content, whichever client sends it.

| Cyber Verification Program tier [D7] | Covers | Available on |
|---|---|---|
| **Defense Access** | Vulnerability triage and validation, detection, malware analysis. Bug bounty hunters can apply | Pro, Max, Ultra, Team, Enterprise, API |
| **Red Team Access** | **Authorized penetration testing**, exploit development | **Enterprise and API only, organizations only** |

- On a consumer plan, expect refusals on Goliath's core work. The bridge reports them and never
  retries on another model.
- An individual *can* apply for **Defense Access** on Max or Ultra (target: two days). It then applies
  to the account automatically, so it should also apply through this bridge (**Inference**). It does
  not cover penetration testing.
- "Internal use" includes bug bounty research you do independently. **Client work needs a separate
  external-use approval.**
- **The API route has its own catch.** In the Console, Defense Access currently allows only API keys
  that expire within seven days, and none after 2027-02-28. Red Team Access needs API keys turned off
  [D7]. Goliath's `anthropic` profile only takes a static key, so **using either tier over the API needs
  short-lived credential support in Goliath first**. Ordinary API use without the program is unaffected.

**Account risk:** the consumer terms bar automated access except by API key or where Anthropic
"otherwise explicitly permit[s] it" [D8]. Its help page does say the Agent SDK works on a plan login and
draws from plan limits [D9]. Your own login on your own server is a grey area, and an autonomous
multi-agent engine stretches "ordinary, individual usage" [D2].

## 6. Run it live

Needs Python 3.10+ and about 8 GiB of free RAM at the default session limit.

```sh
# 1. As root, from the Goliath checkout: a separate user, so agents cannot read the credential.
useradd --create-home --shell /bin/bash claude-bridge
install -d -o claude-bridge /opt/claude-bridge
install -o claude-bridge tools/claude-bridge/{bridge,smoke}.py /opt/claude-bridge/
sudo -iu claude-bridge

# 2. As that user: install, then sign in through Anthropic's own flow.
curl -fsSL https://claude.ai/install.sh | bash && export PATH="$HOME/.local/bin:$PATH"
claude auth login
claude auth status          # must exit 0
python3 -m venv ~/venv && ~/venv/bin/pip install claude-agent-sdk==0.2.205

# 3. Start it. The secret is local only; it is not a Claude key.
export CLAUDE_BRIDGE_SECRET="$(openssl rand -hex 24)"; echo "$CLAUDE_BRIDGE_SECRET"
~/venv/bin/python -I /opt/claude-bridge/bridge.py

# 4. In a second shell as the same user, with the same CLAUDE_BRIDGE_SECRET exported:
curl -s http://127.0.0.1:8789/health
python3 -I /opt/claude-bridge/smoke.py        # two small requests on your plan
```

`smoke.py` must print `PASS`, with `mode=warm` on line 2. **Stop there if it does not:** it is the first
run against the real SDK, and the mock may be wrong somewhere.

5. Goliath → **System → LLM → New profile** → preset **"Claude Code (subscription)"**. Base URL
   `http://127.0.0.1:8789`, API key = the secret from step 3, and a model your plan serves, such as
   `claude-sonnet-5-6`.
6. **Test connection**, then bind it to **one supervised role**. Keep an API-key profile as fallback,
   with both pool switches on (setup guide §5).
7. Turn off extra usage in claude.ai so a long run cannot spend beyond the plan.

If you see `replayed` on most requests, something changes the prompt or tools every round; fix that
before relying on it. The bridge will not start while `ANTHROPIC_API_KEY` or a similar override is set.

**Tests:** `go test ./tools/claude-bridge/` runs the Python unit tests and a two-round, parallel-tool
conversation from Goliath's real `subscription` provider through the bridge to a mocked SDK.

## 7. Alternative: a Go `claude-cli` provider

A new format in `agent/provider.go` that runs `claude -p --input-format stream-json --output-format
stream-json` and adapts stdout to `llm.Provider`.

**One process per request does not work well:** it hits the history problem in §2 on every round. The
process has to stay open with tool calls parked, exactly as here, so Goliath would also have to serve
the tools over MCP. For an HTTP MCP server the idle limit is 5 minutes unless changed [D3].

| | Bridge on the SDK | Go `claude -p` provider |
|---|---|---|
| New Goliath code | None | Provider, process pool, MCP tool server |
| Tool plumbing | Documented SDK API | Documented MCP, more parts |
| Credential isolation | Separate OS user | Runs as Goliath, next to agents with shells |
| Runtime | Python + CLI | CLI only |
| Fidelity, policy, cyber limits | Same | Same |

It wins only if shipping a single binary without Python becomes a hard requirement. **Verdict: don't
build it.**

## 8. Sources (all accessed 2026-12-25)

D1 [Model configuration: security research workloads](https://code.claude.com/docs/en/model-config) ·
D2 [Legal and compliance](https://code.claude.com/docs/en/legal-and-compliance) ·
D3 [MCP: time limits on tool calls](https://code.claude.com/docs/en/mcp) ·
D4 [Headless: bare mode](https://code.claude.com/docs/en/headless) ·
D5 [Hooks: defer several tool calls](https://code.claude.com/docs/en/hooks) ·
D6 [Hosting the Agent SDK](https://code.claude.com/docs/en/agent-sdk/hosting) ·
D7 [Cyber Verification Program](https://support.claude.com/en/articles/14604842-cyber-verification-program) ·
D8 [Consumer Terms](https://www.anthropic.com/legal/consumer-terms) ·
D9 [Agent SDK with your Claude plan](https://support.claude.com/en/articles/15036540-use-the-claude-agent-sdk-with-your-claude-plan)

Option names: [Python SDK reference](https://code.claude.com/docs/en/agent-sdk/python),
[environment variables](https://code.claude.com/docs/en/env-vars),
[CLI reference](https://code.claude.com/docs/en/cli-reference). Plan credits and how to claim them:
setup guide §2.1.
