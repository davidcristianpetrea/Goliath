# LANDSCAPE.md — comparable projects & where Goliath stands

> Web research conducted 2026-12-14. Vendor marketing is flagged as such; treat
> benchmark/capability claims as self-reported unless from a neutral source. All
> URLs are listed under **Sources**. Goliath file references are `file:line`.

## TL;DR

Goliath sits in the **autonomous / AI-driven offensive security agent** category,
alongside XBOW (commercial), Strix and PentAGI (open source), and a wave of
research frameworks (PentestGPT, PentestAgent, VulnBot, AutoPentester). What makes
Goliath distinctive is **not** its discovery capability — where it currently trails
the leaders — but its **safety architecture**: deterministic scope/verification
enforcement outside the model, human-in-the-loop network pinning, and
evidence-verified findings. That architecture is exactly what the 2025–2026
academic literature on prompt-injection defence now recommends, and most
competitors under-invest in it.

## The upstream: ARTEX

Goliath forks `Autumn-27/ARTEX`, an AGPL-3.0 multi-agent AI pentest framework in Go,
first published July 2026 with a dual-graph planner-worker architecture, a browser
extension for authenticated traffic capture, ScopeSentry asset sync, and
local/cloud LLM support. Press coverage reports the FBI flagged ARTEX after criminal
actors used it against finance/government/healthcare since ~August 2026, and the
original author removed the repository in October 2026; **~130+ forks remain
public**. (Darkreading; Help Net / alphasignal; techjack tracker — all secondary.)

**What this means for Goliath:**
- Upstream is effectively frozen/removed, so Goliath cannot rely on a living
  upstream for fixes — it must self-maintain. The retained module path
  `github.com/Autumn-27/artex` (`go.mod:1`) eases cherry-picking from surviving
  forks but muddies Goliath's own identity.
- One tracked report describes ARTEX being **RCE-able by its own targets** (a
  compromised target attacking the pentest agent). Goliath's nonce-tagged untrusted
  boundary (`agent/untrusted_boundary.go`) and pin-at-dial directly harden this
  class — a concrete way Goliath already improves on upstream. **Worth an explicit
  security-posture doc comparing the two** (see IMPROVEMENTS R-DOC-2).
- Goliath's visible deltas vs upstream (`README.md`): LXC/no-Docker installer,
  runtime tool inventory, local-LLM presets + keyless local OpenAI + LAN toggle,
  the 14-rule FP guard, the universal `ChatTriageClient`, and the Teal/Carbon UI.

## XBOW (commercial, cloud)

Multi-agent "swarm": many short-lived narrow-objective agents under a persistent
coordinator, with a **separate validator** that reviews findings to cut false
positives and produce actionable evidence. Claims: discovers/chains/exploits vulns,
proves every finding with a working exploit, re-tests every fix, configurable
scope/rate-limits/windows, reached the top of a HackerOne leaderboard. (xbow.com —
vendor.)

**vs Goliath:**
- **Shared ground:** separate validation of findings (Goliath: FP guard + dedup +
  verification gate), exploit/proof requirement (Goliath: POE ≥ L3 + verbatim
  quotes), re-test-every-fix (Goliath: `finding_retests`, `agent/retester.go`),
  configurable scope/rate-limits (Goliath: target gate + egress governor).
- **Goliath lacks:** XBOW's benchmark-proven breadth of automated exploitation and
  chaining, and its managed enterprise trust/compliance packaging.
- **Goliath does better / differently:** self-hosted + local-LLM (data never leaves
  the operator), human-pinned network egress, open source. For operators who cannot
  send target traffic/data to a cloud service, Goliath is in a different (and
  defensible) niche.

## Strix (open source, Apache-2.0)

`usestrix/strix` — autonomous AI agents that find and validate exploitable issues,
each finding shipping with a PoC; credits **Nuclei and Caido** as foundational
dependencies (i.e. it wraps template-based detection and a proxy inside an agentic
loop). Reviews: ~19 min/challenge; "solved 100 of 104 real-world exploits at ~$3.37
each" (vendor-adjacent). CI/CD-native, merge-ready fixes. (GitHub; Help Net Security
2025-11-17; dev.to reviews.)

**vs Goliath:**
- **Shared:** open source, PoC-per-finding, agentic loop over security tooling.
- **Goliath lacks:** Strix's CI/CD-native "merge-ready fix" developer workflow, and
  its explicit, documented integration of Nuclei + Caido as first-class engines.
- **Goliath does better:** a far stronger **scope/authorization substrate** (the
  target gate, pins, finding gate) and evidence-verification gate; Strix's public
  material emphasises capability and cost, not deterministic guardrails.
- **Lesson to steal:** Strix leans on Nuclei templates for cheap deterministic
  breadth. Goliath has a runtime tool inventory (`agent/tool_inventory.go`) and
  ingests `nuclei`/`bbot`/scan output (`agent/scan_ingest*.go`,
  `agent/bbot_ingest*.go`), but a **first-class, templated Nuclei pass as a cheap
  recall floor before the LLM loop** would improve coverage-per-dollar.

## PentAGI (open source) & the research frameworks

- **PentAGI** (VXControl): multi-agent, plans/researches/executes with minimal human
  direction; hierarchy of flows→tasks→subtasks→actions; many LLM backends; **optional
  Langfuse observability/tracing**. (Help Net 2026-04-22.)
- **PentestGPT** (arXiv 2308.06782): tripartite senior/junior-tester design; relies
  heavily on human intervention.
- **PentestAgent** (arXiv 2411.05185): multi-agent + RAG, larger state/action space.
- **VulnBot** (arXiv 2501.13411), **AutoPentester** (arXiv 2510.05605, +27%
  subtask completion / +39.5% coverage vs PentestGPT per authors), **AutoPentest**
  (GPT-4o + LangChain, source released).

**vs Goliath:**
- **Goliath lacks:** (a) **observability/tracing** of the PentAGI/Langfuse kind —
  Goliath has a rich DB activity trace + `slog` but no metrics/tracing backend
  (`grep` for `otel`/`prometheus` → none); (b) **RAG over a pentest knowledge base**
  of the PentestAgent kind (Goliath has `knowledge/` + `toolrag` for
  skills/tools, but not a retrieval corpus of exploit techniques/writeups).
- **Goliath does better:** a production deployment story (LXC/systemd, backup,
  `goliath-ctl`), real persistence and audit, and the safety substrate — most of
  these are research prototypes without an ops story.

## Deterministic scanners (Nuclei, ZAP, Burp/Caido)

Template/signature engines sweep thousands of endpoints in seconds at ~zero marginal
cost; they lack reasoning/chaining. The consensus pattern across the agentic tools is
**agent-over-scanner**: use deterministic engines for cheap breadth, the LLM for
reasoning and exploitation. Goliath already ingests scanner output; the opportunity
is to make that a **built-in recall floor** rather than an agent-initiated option.

## HackerOne / bug-bounty norms (rules of engagement)

The platform landscape shifted hard in 2025–2026 toward governing AI agents:
- Human operators of "Hackbots" **do** qualify for bounties; programs are advised to
  review policies and reword blanket "automated testing" bans.
- HackerOne's updated Code of Conduct (April 2026) **prohibits large-scale submission
  of low-signal/unverified reports** and AI-assisted testing that causes unsafe or
  prohibited activity; **Identity Verification is now required** before bug-bounty
  submission; **agentic validation** checks reports against policy/scope/prior
  reports; the Internet Bug Bounty was paused amid an AI-driven remediation crisis.
  (hackerone.com blogs; The Register 2026-02-18; Dark Reading.)

**vs Goliath:**
- Goliath's design is **well-aligned** with where the platforms are going: it
  refuses to auto-submit, it deduplicates, it gates scope, and it requires verified
  proof (POE ≥ L3 + quotes) before a finding is "verified" — exactly the
  "no low-signal unverified reports" norm. This is a **selling point**, not just a
  constraint.
- **Gap:** Goliath does not itself model per-program submission *eligibility*
  (signal requirements, IDv, "AI-assisted testing allowed?") beyond parsing deny
  constraints. A pre-submission **"policy/scope/duplicate" readiness check mirroring
  HackerOne's agentic validation** would fit naturally after the finding pipeline.

## Guardrail / prompt-injection best practice (the academic frame)

The 2025–2026 literature (OWASP AI Agent Security Cheat Sheet; "Defeating Prompt
Injections by Design", arXiv 2503.18813; "Treating the Model as an Untrusted
Component", arXiv 2611.11571; ToolFence, arXiv 2609.37196) converges on:

1. Treat all external/tool data as untrusted; separate instructions from data with
   delimiters.
2. **Enforce authorization in the execution component, outside the model; fail
   closed** on unknown tools / missing approval.
3. Separate a privileged planner (sees only trusted instructions) from a quarantined
   processor of untrusted data.
4. Bind high-impact actions to explicit approval scoped to actor/tool/target/params.
5. Don't rely on filters/guardrail prompts alone — architectural controls dominate.

**Goliath maps onto this unusually well:**

| Best practice | Goliath mechanism |
|---------------|-------------------|
| Untrusted data separated from instructions | Nonce-tagged untrusted boundary (`agent/untrusted_boundary.go`); data-can't-change-scope prompt (`agent/untrusted_prompt.go:34`) |
| Authorization outside the model, fail closed | Target gate + argv command gate + finding gate, all deterministic and fail-closed |
| Planner vs untrusted data | Planner/worker role split; `guard.NewTargetOnly` for planner/mainagent |
| Approval bound to actor/target/params | Target pins: human-approved `(host,port)` with captured addresses, written only by the decide endpoint (`db/target_pins.go:393`) |
| Don't trust filters alone | Deterministic gates are authoritative; the LLM judge is advisory/fail-open |

The one place Goliath currently relies on prompt-level control rather than
architecture is **recording-proxy capture on the non-gated common path**
(`agent/worker.go:312`) — see IMPROVEMENTS R-LOOP-1/R-FIND-1.

## Capability scorecard (qualitative)

| Dimension | Goliath | XBOW | Strix | PentAGI/research |
|-----------|:------:|:----:|:-----:|:----------------:|
| Autonomous discovery breadth | ◑ | ● | ◑ | ◑ |
| Automated exploitation/chaining | ◑ | ● | ◑ | ◑ |
| Deterministic scope/auth guardrails | ● | ◑ | ○ | ○ |
| Evidence-verified findings | ● | ● | ◑ | ○ |
| Self-host / local-LLM / data residency | ● | ○ | ◑ | ◑ |
| Observability/metrics/tracing | ○ | ◑ | ◑ | ◑ (PentAGI) |
| Templated-scanner recall floor | ◑ | ● | ● | ◑ |
| Production/ops story | ● | ● | ◑ | ○ |
| Open source | ● | ○ | ● | ◑ |

● strong · ◑ partial · ○ weak/absent. Competitor cells are from vendor/secondary
sources and are necessarily approximate.

## Net read

Goliath's **moat is trustworthy autonomy for self-hosters** — the guardrails and
evidence discipline competitors treat as an afterthought are its core. Its **gaps
are capability breadth (templated recall, exploitation), observability, and a RAG
knowledge base**. The highest-leverage work is to (1) add a cheap deterministic
recall floor, (2) add observability, and (3) harden the last prompt-level boundary
into an architectural one — all detailed in
[IMPROVEMENTS.md](IMPROVEMENTS.md).

## Sources

- XBOW: https://xbow.com/platform · https://xbow.com/blog/core-components-ai-pentesting-framework · https://xbow.com/blog/ai-pentesting-strengths-weaknesses-xbow-fills-gaps · https://www.linuxjournal.com/index%2ephp/node/1341437
- Open-source pentesting agent / XBOW benchmark: https://medium.com/data-science-collective/building-the-leading-open-source-pentesting-agent-architecture-lessons-from-xbow-benchmark-f6874f932ca4
- Strix: https://github.com/usestrix/strix · https://www.helpnetsecurity.com/2025/11/17/strix-open-source-ai-agents-penetration-testing/ · https://dev.to/andrew-ooo/strix-review-open-source-ai-penetration-testing-agents-4463 · https://news.creeta.com/en/strix-ai-pen-testing-agents-vs-nuclei-zap/
- PentAGI / research frameworks: https://www.helpnetsecurity.com/2026/04/22/pentagi-autonomous-ai-penetration-testing/ · https://arxiv.org/pdf/2308.06782 · https://arxiv.org/html/2411.05185v2 · https://arxiv.org/pdf/2501.13411 · https://arxiv.org/abs/2510.05605
- ARTEX upstream: https://darkreading.com/cyberattacks-data-breaches/artex-ai-pen-test-tool-hackers-weapon · https://alphasignal.ai/news/open-source-artex-turns-ai-agents-into-autonomous-hacking-teams · https://www.it-connect.tech/i-tested-artex-the-ai-offensive-framework-that-alarmed-the-fbi/
- HackerOne / RoE: https://www.hackerone.com/blog/welcome-hackbots-how-ai-shaping-future-vulnerability-discovery · https://www.hackerone.com/blog/ai-hackbots-security-testing-update · https://www.theregister.com/2026/02/18/hackerone_ai_policy/ · https://www.darkreading.com/application-security/ai-led-remediation-crisis-prompts-hackerone-pause-bug-bounties
- Guardrails / prompt injection: https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html · https://arxiv.org/pdf/2503.18813 · https://arxiv.org/pdf/2611.11571 · https://arxiv.org/pdf/2609.37196
- Go best practices: https://dev.to/ohugonnot/go-2025-2026-conventions-what-the-best-projects-do-dj3 · https://bourgon.org/go-for-industrial-programming/
