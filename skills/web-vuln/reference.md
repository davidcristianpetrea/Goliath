# web-vuln — per-class playbooks

Detailed detection and **safe, non-destructive confirmation** for each browser-rendered class, with the WSTG test and CWE weakness to resolve through `knowledge_lookup` and carry into the finding. Read [SKILL.md](SKILL.md) first: the house rules there bind every step below. Throughout, `example.com` and `t1`..`t8` are stand-ins — never write a real target name into a note, a payload, or a finding.

Common discipline for all classes:

- Deliver the probe by driving the `browser` MCP; let the recording proxy capture the exchange. The captured request/response plus a DOM read or screenshot is the artifact.
- Canaries are **unique and scoped** (e.g. `t1-canary-<random>`) so you can grep traffic/DOM for them and prove causation, and so you never collide with real content.
- The confirmation signal is the **smallest observable, reversible** one that proves the class. You are demonstrating the flaw, not maximising its impact.

---

## Cross-site scripting — reflected (WSTG-INJT-01, CWE-79)

**Where.** A request parameter is reflected into the HTML/JS/attribute the browser renders without context-correct output encoding (CWE-116 is the encoding root cause).

**Detect.**
1. From `api-recon`, list every parameter that reaches the rendered response. Send a unique inert marker (`t1-canary-<random>`) and locate it in the captured response and in the live DOM.
2. Read the **reflection context**: HTML body, attribute value, `<script>` block, URL/CSS context. The context dictates the break-out, not a blind payload list.

**Confirm (read-only).** Replace the marker with the minimal context-appropriate expression that runs a **benign** `console.log('t1-canary-<random>')` (or sets a scoped DOM marker) — not a cookie-stealer, not a network beacon. Capture: the request carrying the payload, the response reflecting it unencoded, and the browser console/DOM showing the marker executed. That triad is the proof; a bare alert screenshot is not.

**Boundaries.** Stay on in-scope parameters. No payload that exfiltrates a session or beacons to an external host — the benign marker proves execution.

---

## Cross-site scripting — stored (WSTG-INJT-02, CWE-79)

**Where.** Input is persisted (comment, profile field, filename, log viewer) and later rendered to a viewer.

**Detect.** Submit a unique inert marker through a write feature **on a test account created for the engagement**; then render every view that could display it and search the DOM/traffic for the marker.

**Confirm (read-only).** Once a view renders the marker unencoded, store the smallest benign-marker expression (scoped `console`/DOM write), and capture the viewer-side execution. Persistence is a **write** and may be irreversible: use test accounts only, stay within the impact budget, and get operator approval before storing anything that another real user could see or that you cannot delete afterwards. Clean up stored test content.

---

## Cross-site scripting — DOM-based (WSTG-CLNT-01, CWE-79, CWE-116)

**Where.** A client-side **sink** (`innerHTML`, `outerHTML`, `document.write`, `eval`, `setTimeout(string)`, `location`, framework HTML bindings) is fed from a client-controllable **source** (`location.hash/search`, `document.referrer`, `postMessage`, `localStorage`). No server round-trip is required.

**Detect.** In the loaded bundle (use `api-recon`'s harvested JS), trace source→sink data flow. Drive the browser to set the source (e.g. a URL fragment) to a unique marker and watch where it lands in the DOM.

**Confirm (read-only).** Trigger the sink with a benign-marker expression through the DOM and capture the console/DOM result. Record the exact source, the sink, and the fragment/`postMessage` that bridged them — the data-flow path is the finding. Because this is client-side, keep everything in-browser; no payload leaves the page.

---

## Cross-site request forgery (WSTG-SESS-05, CWE-352)

**Where.** A state-changing request relies only on an ambient credential (cookie) with no anti-CSRF token, no `SameSite` protection, and no custom-header requirement.

**Detect.** Inspect the state-changing request in captured traffic: is there an unpredictable token tied to the session? What is the cookie's `SameSite`? Does the server require a non-simple header (forcing a preflight)?

**Confirm (read-only, test accounts).** From a cross-origin context in the browser, issue the state change against a **test account** and observe it took effect. Corroborate that the identity boundary is real with `diff_identity` (the action succeeds as the victim identity, fails/absent otherwise) rather than asserting it from one session. Keep the change reversible and on test data; approval for anything irreversible.

---

## Server-side template injection (WSTG-INJT-17, CWE-1336, CWE-94)

**Where.** User input is concatenated into a server-side template (Jinja2, Twig, Freemarker, Velocity, ERB) and evaluated.

**Detect.** Send a polyglot arithmetic/concat probe appropriate to the candidate engine (e.g. `{{7*7}}`, `${7*7}`, `#{7*7}`, `<%= 7*7 %>`) and look in the captured response for the **evaluated** result (`49`) rather than the literal. Fingerprint the engine from which syntax evaluates and from error strings.

**Confirm (read-only).** Stop at a **safe evaluation primitive** that proves code evaluation — arithmetic, string multiplication, or reading a benign template variable. Do **not** escalate to command execution or file reads as "impact": that is weaponisation, needs explicit operator approval and a lab, and is out of this skill's read-only default. The evaluated arithmetic in a captured response is sufficient proof of the class.

---

## Client-side template injection (WSTG-CLNT-14, CWE-1336)

**Where.** Input flows into a client-side template/expression context (AngularJS `{{ }}`, Vue mustache, handlebars) rendered in the browser.

**Detect & confirm (read-only).** Supply the engine's expression syntax with a benign arithmetic marker and read the rendered DOM for the evaluated value. Keep it to evaluation proof plus a benign-marker expression; no sandbox-escape weaponisation without approval. Capture the DOM showing the evaluated expression.

---

## SSRF reachable through an application feature (WSTG-INJT-18, CWE-918)

**Where.** A feature takes a URL or hostname and the server fetches it: webhooks, link previews, document/image importers, PDF/screenshot renderers, URL health-checks.

**Detect.** From `api-recon`, list every URL-taking parameter the **server** consumes. Mint an out-of-band callback with `oast_token` (see **Out-of-band confirmation** below) and point the parameter at the returned `callback_url` / `callback_host`, then watch `oast_poll` for the inbound request (source IP = the target's egress, method, path, headers, timing).

**Confirm (read-only).** A hit on your OAST callback proves the server fetches attacker-controlled URLs — that is the finding. **Do not** demonstrate impact by reaching cloud metadata endpoints, internal services, or any third party; naming them as the risk in the write-up is fine, reaching them is not. Keep every destination inside the engagement's infrastructure or the operator-exposed OAST endpoint. Correlate the polled interaction with the exact payload you sent before recording the fact; `oast_poll` is evidence only and never records a finding by itself. Corroborate authenticated-only reachability with `diff_identity` if relevant.

### Out-of-band confirmation (OAST)

Classes whose only signal appears elsewhere — SSRF the response hides (blind SSRF), SSRF via an app feature, XXE/SSRF that fetches an external entity, and blind injection that can issue an HTTP request — confirm through the out-of-band callback fabric instead of an ad-hoc canary host:

- `oast_token` mints a task-scoped `callback_url` (and `callback_host` when a zone is configured) that expires. Inject it into the payload under test.
- `oast_poll` lists callbacks received for that token; pass the previous `next_after_id` to read only new ones.

The listener is **opt-in** (`ARTEX_OAST=1`) and **loopback-bound**; Goliath never exposes it publicly. A target can only reach it when the **operator deliberately tunnels or reverse-proxies** it and sets `ARTEX_OAST_PUBLIC_URL` — the minted URL then points at that operator-exposed, in-scope endpoint. If OAST is not enabled, fall back to an operator-provided in-scope canary host; do not improvise a third-party collaborator service. The callback URL is still target-facing traffic: deliver it only through your normal, scope- and egress-gated tools, and keep every destination in scope. Minting and polling are **evidence only** — they never submit, disclose, or verify a finding; a human still submits and the existing finding/poe gates still decide verification.

---

## Open redirect (WSTG-CLNT-04, WSTG-INJT-23, CWE-601)

**Where.** A redirect parameter (`?next=`, `?url=`, `?returnTo=`) — server-side (`Location` header) or client-side (`location = param`) — is honoured without an allow-list.

**Detect & confirm (read-only).** Set the parameter to an **in-scope or operator-canary** destination and capture the resulting `Location` header or the client-side navigation to that host. Showing the parameter controls the destination is the proof; the destination stays in-scope/canary — never send a user to a real external site as "impact".

---

## Clickjacking (WSTG-CLNT-08, CWE-1021)

**Where.** A sensitive, state-changing page can be framed because it sends no `X-Frame-Options` / no CSP `frame-ancestors`.

**Detect.** Read the response headers from captured traffic for the sensitive page.

**Confirm (read-only).** Load the page inside a frame in the browser (a local test harness pointing at the in-scope URL) and capture a screenshot showing the sensitive action renders and is reachable within the frame, plus the missing-header evidence from traffic. No overlay deception against real users — the framed render plus header absence is the proof.

---

## CORS misconfiguration (WSTG-CLNT-07, CWE-942)

**Where.** The server reflects an arbitrary `Origin` into `Access-Control-Allow-Origin` and also sends `Access-Control-Allow-Credentials: true`, letting a malicious origin read authenticated responses.

**Detect & confirm (read-only).** Send requests with a **scoped test `Origin`** (e.g. `https://t1-canary.example.com`) and read the ACAO/ACAC headers in captured traffic. Reflecting your arbitrary origin with credentials allowed is the finding. Prove it with the header read; **do not** exfiltrate a real user's authenticated data to demonstrate impact — one scoped read of your own test account's response is enough.

---

## File-upload abuse (WSTG-BUSL-08, WSTG-BUSL-09, CWE-434)

**Where.** An upload accepts a file type, extension, content-type, or path it should reject, and the stored file is reachable/handled dangerously.

**Detect.** On a **test account**, upload a **benign typed probe** and observe how the server validates (extension, magic bytes, content-type, stored path, returned URL).

**Confirm (read-only).** Demonstrate the **validation bypass** — a disallowed type accepted, a double extension honoured, a content-type mismatch stored — with a harmless file (e.g. a text/image probe carrying a unique marker), and capture the accepted response plus the retrieval. **Do not** upload a live web shell or executable payload as "impact": that is weaponisation requiring explicit operator approval and a lab. Prove the bypass, not the shell. Delete test uploads afterwards.

---

## Path / directory traversal (WSTG-ATHZ-01, WSTG-CLNT-17, CWE-22)

**Where.** A path or filename parameter (download, include, avatar, template loader) reaches the filesystem without normalisation, letting `../` escape the intended directory. Client-side path traversal (WSTG-CLNT-17) is the in-browser analogue reaching a client resource.

**Detect & confirm (read-only).** Use a **bounded** traversal to read a **known-benign, in-scope marker file** placed for the engagement, or a non-sensitive application file whose presence proves the escape, and capture the response. **Do not** read `/etc/passwd`, secrets, or credentials as "impact" — a bounded read proving the directory escape is the finding; reading sensitive files is exfiltration. Keep traversal depth minimal.

---

## Prototype pollution (WSTG-INJT-21, CWE-1321)

**Where.** Client-side code merges attacker-controlled keys (query, JSON body, `postMessage`) into objects via a recursive merge/clone/`extend`, letting `__proto__` / `constructor.prototype` keys land on `Object.prototype`.

**Detect.** In the harvested client JS, find unsafe merge/clone sinks and the source that feeds them.

**Confirm (read-only).** Drive the browser to set a **benign marker property** through `__proto__` (e.g. `?a[__proto__][t1marker]=1`) and read it back on a fresh object in the page console (`({}).t1marker`). The reflected marker proves pollution; identify the gadget chain (which widget/library reads the polluted prop) in the write-up, but prove the class with the benign marker, not a weaponised gadget. Reload to confirm the page state is not left polluted for other sessions.

---

## Handoff to validation and reporting

For every confirmed class:

- Attach the captured request/response and the DOM/screenshot observation; cite the WSTG test and CWE id from `knowledge_lookup`.
- Declare the proof level honestly; note which confirmation was read-only and which needed operator approval.
- Access-control-flavoured impact (CSRF, authenticated SSRF reachability) is corroborated with `diff_identity`, never a single session.
- Mark whether the artifact is safe to re-run (idempotent) or one-shot (nonce/state dependent) for the retester and reporter.
- Nothing here submits to the program or discloses the finding — a human does that, outside this skill.
