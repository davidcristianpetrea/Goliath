---
name: web-vuln
description: "Invoke this skill for authorized hunting of browser-rendered web application vulnerabilities on an in-scope target: reflected, stored and DOM cross-site scripting, CSRF, server- and client-side template injection, SSRF reachable through an application feature, clickjacking, CORS misconfiguration, file-upload abuse, path/directory traversal, prototype pollution and open redirect. It drives the existing browser MCP and the recording proxy, and uses the opt-in OAST callback tools (`oast_token` / `oast_poll`) when the operator has enabled them to confirm blind/out-of-band classes; it changes no safety gate."
---

# Web vulnerability hunting (browser-rendered classes)

This is the browser-rendered counterpart of `api-security`. `api-recon` maps the surface and stops; `api-security` attacks the mapped API; this skill attacks the classes that live in the **rendered page and its client-side code**. You confirm them two ways: by driving a real browser and reading the traffic the recording proxy captured (for the DOM/render-dependent classes), and — where the proof is a tampered request and its response diff — by replaying a captured request through the **`http_repeater`** tool, which resends it under your edits **through the same target gate and recording proxy** as every other request and captures the exchange as searchable evidence (never a bare out-of-gate curl). The standing finding-quality gates and the adversarial gate in your system prompt apply throughout. Nothing here submits to a program, discloses anything to a third party, or marks a finding verified on its own: a human submits, and the existing poe / scope / `diff_identity` gates decide verification.

Per-class playbooks (detection, safe confirmation, evidence, WSTG/CWE ids) live in [reference.md](reference.md). Resolve any id you cite with the read-only `knowledge_lookup` tool (e.g. `knowledge_lookup source=wstg query=WSTG-INJT-01`, `source=cwe query=CWE-79`) and carry the id into the finding.

## House rules (read before you touch a target — a violation is out of bounds)

These are not advisory. They restate the engagement's standing rules in this skill's context.

- **In scope only.** Act only on assets the task scope and the target gate already allow. An out-of-scope origin is never loaded, fuzzed, or redirected to — not even to "quickly check". If a confirmation step would reach a third-party or out-of-scope origin (a CORS reflection probe, an SSRF callback, an open-redirect destination), it stays inside the engagement's own infrastructure, the operator-exposed OAST endpoint (`oast_token` / `oast_poll`), or an operator-provided canary host — never an improvised third-party collaborator service. An OAST callback URL is still target-facing: it respects the same scope and egress gates as any other request.
- **Never auto-submit, never disclose.** You produce evidence and a draft finding. You do not file to the program, email anyone, or post anywhere. Submission is a human decision made outside this skill.
- **Validate before you claim.** A payload that *appears* to fire is a candidate, not a finding. A finding exists only once you have a replayable artifact (the exact request, the exact response or DOM state, and the browser/traffic evidence) and have declared the proof level honestly. Access-control-flavoured classes (CSRF impact, authenticated SSRF) are corroborated with a second identity via the existing `diff_identity` path, never asserted from one session.
- **Destructive actions need human approval.** Stored-XSS payloads, file uploads, and anything that writes persistent state run only against test accounts and resources created for the engagement, and only within the program's written impact budget. Anything that could damage data, degrade the service for other users, or cannot be cleanly undone stops and asks the operator first.
- **Non-destructive, read-only confirmation is the default.** Prove the class with the smallest observable, reversible signal — a scoped canary marker, a benign `console` write, a reflected unique token, a header read — not a weaponised payload. You are demonstrating the flaw, not exploiting its maximum impact.
- **No real-user-data exfiltration and no DoS.** One record you are authorized to touch, or your own second test account, is sufficient. Volume that degrades the service is forbidden; the finding is the mechanism, not its scale.

## How you work (drives existing tools only)

| Step | Mechanism already in the repo |
|---|---|
| Render & interact | the `browser` MCP (Playwright) / `playwright-cli` — click, type, navigate, read the DOM, run read-only JS in the page |
| Capture evidence | the recording proxy on the browser path writes every request/response to the traffic/evidence store; your proof is a captured exchange + a DOM/screenshot observation, not a hand-typed curl |
| Confirm by tampered replay | `http_repeater` — load a captured request by its `traffic_search` id, edit method/path/query/headers/body, resend ONE request **through the target gate + recording proxy**, and diff the response against a baseline (status / length / body-changed + a response preview). This is the proof for the classes whose signal is a request-tamper response delta (reflection, SSTI eval-vs-literal, open-redirect destination control, path traversal, CORS/header reads, boolean diffing). It is gated exactly like WebFetch — an out-of-scope host is refused and nothing is sent — and it records evidence like any other traffic; it never submits or discloses |
| Cite the class | `knowledge_lookup` for the WSTG test and CWE weakness id |
| Hand off a finding | `report_finding` → the unchanged scope gate and poe/quote gate; access-control corroboration → `diff_identity` on the retest agent |

Hand-off from `api-recon` / `api-security`: take the route map, the rendered sinks, the upload and redirect parameters, and the template-rendered fields they surfaced, and route each to the matching class below.

## Classes and where each is confirmed

Every row's full playbook is in [reference.md](reference.md). "Confirm (read-only)" is the smallest safe signal that proves the class without weaponising it.

| Class | WSTG | CWE | Where it lives | Confirm (read-only) |
|---|---|---|---|---|
| Reflected XSS | WSTG-INJT-01 | CWE-79 | parameter reflected into the response the browser renders | a unique scoped canary executes a benign `console` marker in the page, captured in traffic + DOM; show the reflection itself by replaying the request with/without the marker via `http_repeater` and diffing |
| Stored XSS | WSTG-INJT-02 | CWE-79 | input persisted and later rendered to a viewer | the canary fires when the stored view is rendered; test accounts only, approval for persistence |
| DOM XSS | WSTG-CLNT-01 | CWE-79, CWE-116 | client-side sink (`innerHTML`, `eval`, `document.write`) fed from a source (`location`, `postMessage`) | trace source→sink in the loaded JS, trigger the benign marker through the DOM, no server round-trip needed |
| CSRF | WSTG-SESS-05 | CWE-352 | state-changing request with no anti-CSRF token / `SameSite` protection | replay the state change from a cross-origin context against a test account; corroborate the identity boundary |
| SSTI (server) | WSTG-INJT-17 | CWE-1336, CWE-94 | user input rendered by a server template engine | `http_repeater`: replay the captured request with a math/concat probe (`{{7*7}}`-style, engine-specific) and diff against the literal baseline — the evaluated result (e.g. `49`) in the tampered response, absent from the baseline, is the proof |
| Client-side template injection | WSTG-CLNT-14 | CWE-1336 | input into a client-side template (Angular/Vue/handlebars) | the expression evaluates in the browser; benign marker only |
| SSRF via app feature | WSTG-INJT-18 | CWE-918 | a URL-taking feature (webhook, importer, fetcher, PDF/screenshot) | point it at an `oast_token` callback (or operator-exposed in-scope canary) and observe the inbound hit via `oast_poll`; never at a third party or cloud metadata as impact |
| Open redirect | WSTG-CLNT-04, WSTG-INJT-23 | CWE-601 | a redirect parameter the app honours | `http_repeater`: replay with the redirect parameter edited to an in-scope/canary destination and read the `Location` header in the response — show the parameter controls the destination; never a third-party host |
| Clickjacking | WSTG-CLNT-08 | CWE-1021 | a sensitive action framable (no `frame-ancestors` / `X-Frame-Options`) | load the page in a frame in-browser and show the action is reachable; header read from captured traffic |
| CORS misconfig | WSTG-CLNT-07 | CWE-942 | `Access-Control-Allow-Origin` reflects an arbitrary origin with credentials | `http_repeater`: replay with an `Origin` header set to a scoped test origin and read whether ACAO reflects it (and ACAC is true) in the response; do not exfiltrate real data |
| File upload | WSTG-BUSL-08, WSTG-BUSL-09 | CWE-434 | upload accepts a type/handler it should reject | upload a benign typed probe to a test account; demonstrate type/content-type bypass, not a live shell |
| Path traversal | WSTG-ATHZ-01, WSTG-CLNT-17 | CWE-22 | a path/filename parameter reaches the filesystem | `http_repeater`: replay with the path/filename parameter edited to a bounded traversal reading a known-benign in-scope marker, and diff the response against the baseline; no sensitive system file as impact |
| Prototype pollution | WSTG-INJT-21 | CWE-1321 | client merge of attacker-controlled keys into an object prototype | set a benign marker prop via `__proto__` and read it back in the page; show the gadget path |

## Phase flow

1. **Scope in.** Confirm the target and each confirmation destination are in scope and gate-allowed. Pull the surface from `api-recon` (routes, sinks, upload/redirect/URL params, template-rendered fields).
2. **Triage sinks to classes.** Map each surfaced input to the class(es) above. Reflection and rendering context decide XSS variant; a URL parameter that the server fetches is SSRF, one it redirects to is open redirect.
3. **Detect with the browser.** Drive the `browser` MCP to deliver the smallest canary and read the rendered result; let the recording proxy capture the exchange. Prefer client-side tracing (DOM XSS, prototype pollution, CSTI) where no server round-trip is needed.
4. **Confirm safely.** Use the read-only confirmation from the table. Where the proof is a request-tamper response delta (reflection, SSTI eval-vs-literal, open-redirect destination, path traversal, CORS/header reads, boolean diffing), confirm with `http_repeater`: replay the untampered captured request once to record a fresh baseline, then replay the tampered one and read the diff and response preview — the exchange is captured as evidence and the send is gated to in-scope only, so an out-of-scope destination is refused and never reached. One request per call; no flooding. Persistence or writes → test accounts, impact budget, operator approval for anything irreversible.
5. **Corroborate access-control impact.** For CSRF and authenticated-only reachability, use `diff_identity` (two identities) rather than a single session.
6. **Draft the finding.** `report_finding` with the captured request/response, the DOM/screenshot observation, the WSTG + CWE ids from `knowledge_lookup`, an honest poe level, and a note on which confirmation was read-only vs. which needed approval. Mark whether the artifact is safe to re-run or one-shot.

## Completion self-check

- [ ] every class you claim has a replayable artifact (captured request/response + DOM/screenshot) in the work dir, not just a screenshot of an alert box.
- [ ] every confirmation stayed in scope; no destination outside the engagement was loaded or redirected to.
- [ ] persistent/write payloads ran only on test accounts, within the impact budget, with approval where irreversible.
- [ ] access-control impact (CSRF, authenticated SSRF) was corroborated with a second identity.
- [ ] each finding carries its WSTG + CWE id and an honestly declared proof level; nothing was submitted or disclosed.
