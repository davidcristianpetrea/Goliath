# framework-ssr — per-class playbooks

Detailed detection and **safe, non-destructive confirmation** for each modern-JS-framework / SSR class, with the WSTG test and CWE weakness to resolve through `knowledge_lookup` and carry into the finding. Read [SKILL.md](SKILL.md) first: the house rules there bind every step below. Throughout, `example.com` and `t1`..`t8` are stand-ins — never write a real target name into a note, a payload, or a finding.

Common discipline for all classes:

- **Fingerprint first.** None of these classes applies until you have confirmed the target is the matching framework. Read `api-recon`'s harvested bundles and the captured response headers for markers: `__NEXT_DATA__`, `/_next/static/`, `/_next/image`, `_rsc`, `x-powered-by: Next.js`, `x-nextjs-*`, build-manifest paths (Next.js); `__NUXT__`, `/_nuxt/`, `/_ipx/` (Nuxt); `__remixContext` (Remix); `__sveltekit` (SvelteKit). The marker, not a guess, decides which class is in play.
- Deliver the probe by driving the `browser` MCP or by replaying a captured request with `http_repeater`; let the recording proxy capture the exchange. The captured request/response plus a DOM read, screenshot, or OAST hit is the artifact.
- Canaries are **unique and scoped** (e.g. `t1-canary-<random>`) so you can grep traffic/DOM for them and prove causation.
- The confirmation signal is the **smallest observable, reversible** one that proves the class. You are demonstrating the flaw, not maximising its impact.

---

## Middleware / edge authorization bypass (WSTG-ATHZ-02, WSTG-CONF-11, CWE-863, CWE-862, CWE-425)

**Where.** A Next.js (or similar edge/middleware) layer runs `middleware.ts` to enforce authentication, a redirect, a rewrite, or a security header before the request reaches the page/route handler. A framework that uses an internal header to mark "this request has already passed through middleware" (the `x-middleware-subrequest` family) will skip the middleware entirely when a client supplies that header — so the auth/redirect check never runs. Path-confusion variants (`WSTG-CONF-11`: trailing-slash, `//`, `..;`, encoded separators, matcher mismatches) reach a protected route the middleware matcher did not cover.

**Detect.** From `api-recon`, list the paths the middleware guards (those that redirect to `/login`, return `403`, or add a gate). Capture a clean baseline request to one such protected path as an unauthenticated / low-privilege identity and record the redirect or `403`.

**Confirm (read-only).** With `http_repeater`, load that captured request and replay it twice: once untouched (fresh baseline), once with the internal bypass header set (the documented `x-middleware-subrequest` value shape for the fingerprinted version). The protected page body — the content that was gated — appearing in the second response, with the redirect/`403` gone, is the proof. For the path-confusion variant, replay with the normalised-vs-confused path and diff. **Corroborate with `diff_identity`**: the protected content must appear under the bypass that the second (authorized) identity legitimately sees and be absent in the plain low-privilege baseline, so you prove a real authorization boundary, not a public page. Do not act on the data behind the gate — showing the gate is skippable is the finding.

**Boundaries.** One protected path is enough. Do not enumerate or scrape the protected area; the bypass mechanism plus one gated body is the proof.

---

## Image-optimizer SSRF / remote fetch (WSTG-INJT-18, CWE-918, CWE-669)

**Where.** The framework image-optimization endpoint fetches a caller-supplied URL **server-side** to resize/re-encode it: Next.js `/_next/image?url=...&w=...&q=...`, Nuxt/`/_ipx/`, or a custom loader. If the allow-list of remote patterns is missing, too broad, or bypassable, the server fetches arbitrary URLs.

**Detect.** From `api-recon`, find the optimizer endpoint and its `url=` parameter. Read the configured remote allow-list behaviour from a few benign in-scope requests (which hosts are accepted, which rejected).

**Confirm (read-only).** Mint an out-of-band callback with `oast_token` and set `url=` to the returned `callback_url`. Drive the request through your normal gated tools and watch `oast_poll` for the inbound hit (source IP = the target's egress, path, headers, timing). A hit proves the server fetches attacker-controlled URLs — that is the finding. **Do not** demonstrate impact by pointing the loader at cloud-metadata endpoints, internal services, or any third party; naming them as the risk in the write-up is fine, reaching them is not. Correlate the polled interaction with the exact `url=` you sent before recording the fact; `oast_poll` is evidence only.

---

## Image-optimizer local-file / allow-list bypass (WSTG-ATHZ-01, WSTG-INJT-18, CWE-73, CWE-918)

**Where.** The same loader dereferences a relative path, a `file:`-style reference, or a host that bypasses the remote allow-list (encoded host, `@`-confusion, open-redirect-on-allowed-host), reaching a local resource.

**Detect & confirm (read-only).** With `http_repeater`, replay the optimizer request with `url=` set to a **bounded, in-scope, benign** path or a scoped canary host, and diff the response's content-type / length against the baseline to show the loader dereferenced the path. **Do not** read secrets, `/etc/passwd`, or internal credentials as "impact" — proving the loader follows a path it should reject is the finding; reading sensitive files is exfiltration. Where the bypass is an allow-listed-host open redirect, chain it only to an in-scope / OAST destination.

---

## SSR Host / forwarded-header trust (WSTG-INJT-16, CWE-444, CWE-441, CWE-20)

**Where.** Server-side rendering, absolute-URL/asset generation, or an SSR fetch trusts the `Host`, `X-Forwarded-Host`, or `X-Forwarded-Proto` header and reflects it into the response body, a `Location`, a generated link (password-reset, email, canonical, preload), or the host of a server-side fetch.

**Detect.** In captured traffic, find responses that echo the request host into absolute URLs or links, or an SSR flow that builds a link from the host.

**Confirm (read-only).** With `http_repeater`, replay the captured request with `X-Forwarded-Host` (or `Host`) set to a **scoped canary** (e.g. `t1-canary.example.com`) and read whether the canary lands in the response body, a `Location` header, or a generated link. The reflected canary host is the proof of untrusted-host reflection. Keep the injected host **in-scope / canary** — never send a real user to an external host, and if the sink is an SSR fetch, confirm the fetch out-of-band with `oast_token` rather than pointing it at a third party.

---

## Framework / CDN cache poisoning (WSTG-CONF-14, CWE-524, CWE-525, CWE-444)

**Where.** The SSR or CDN layer caches a response but keys the cache on a subset of the request, while reflecting an **unkeyed** input (a header like `X-Forwarded-Host`, `X-Forwarded-Scheme`, or an unkeyed query param) into the cached body — so a poisoned entry could later serve to another user.

**Detect.** Identify a cacheable response (cache headers: `x-nextjs-cache`, `cf-cache-status`, `age`, `cache-control: public`). With `http_repeater` header reads, determine which inputs the cache key **omits** (vary the input; the same cached response returns → the input is unkeyed) and whether an unkeyed input is reflected into the body.

**Confirm (read-only).** Prove the two facts separately and safely: (1) the input is reflected into the response (via a scoped canary in `http_repeater`), and (2) the cache key omits that input (same cache hit across different values). That pairing demonstrates the poisoning primitive. **Do not** store a payload on a shared cached path that another user would then be served — a cache-poisoning *demonstration* that actually poisons shared state is a destructive action needing operator approval and a cache key you can prove is isolated to your own request. The finding is the unkeyed-reflection mechanism, not a live poisoned page.

---

## RSC / Server-Action over-fetch & data exposure (WSTG-APIT-03, WSTG-INFO-05, CWE-200, CWE-862)

**Where.** React-Server-Component "flight" payloads stream serialized props/data to the client; the rendered UI may hide fields the payload still contains (`CWE-200` over-fetch). Separately, a Server Action (the framework's `POST` RPC with an action id) may be invokable directly, outside the UI's authorization path (`CWE-862`).

**Detect.** From `api-recon`, list the RSC routes and the Server-Action ids referenced in the bundle. Capture the flight payload for an authenticated route (request with `RSC: 1` / `Next-Router-Prefetch`, or the `.txt`/`?_rsc=` variant) and the rendered DOM for the same route.

**Confirm (read-only).** With `http_repeater`, replay the route's RSC request and **diff the flight payload against the rendered DOM**: fields present in the payload but never shown in the UI (other users' data, internal flags, tokens) are the excessive-exposure proof. For Server-Action authz, replay the action's `POST` as a **lower-privilege or second identity** and show it returns data / succeeds where the UI would forbid it — corroborate with `diff_identity`. **Do not invoke a mutating Server Action** (create/update/delete) to prove this; a read-only action or a diff on a read action is the safe proof, and any mutation needs a test account and operator approval.

---

## Client-side hydration source-to-sink (WSTG-CLNT-01, CWE-79, CWE-116)

**Where.** SSR-serialized state (`__NEXT_DATA__`, `window.__INITIAL_STATE__`, the flight payload) or a client router source is read during or after hydration and flows into a DOM sink (`innerHTML`, framework HTML binding, `dangerouslySetInnerHTML`).

**Detect & confirm (read-only).** Trace source->sink in the loaded bundle (use `api-recon`'s harvested JS), drive the browser to set the source to a unique benign marker, and watch where it lands in the DOM. This is a DOM-XSS proof: hand it to **`web-vuln`'s DOM-XSS playbook** (benign `console`/DOM marker only, in-browser, no payload leaves the page) and cite `WSTG-CLNT-01` / `CWE-79`. The framework-specific contribution here is identifying the SSR-state source; the confirmation discipline is `web-vuln`'s.

---

## Hydration / SSR-state prototype pollution (WSTG-INJT-21, CWE-1321)

**Where.** A client merge/clone folds attacker-controllable keys (from the serialized SSR state, the URL, or `postMessage`) into an object via a recursive merge, letting `__proto__` / `constructor.prototype` keys land on `Object.prototype` during hydration.

**Detect & confirm (read-only).** In the harvested client JS, find the unsafe merge sink and the source that feeds it. Drive the browser to set a **benign marker property** through `__proto__` and read it back on a fresh object (`({}).t1marker`). The reflected marker proves pollution; hand the proof to **`web-vuln`'s prototype-pollution playbook** and cite `WSTG-INJT-21` / `CWE-1321`. Reload to confirm the page is not left polluted for other sessions.

---

## Framework debug / build-metadata exposure (WSTG-CONF-02, WSTG-INFO-08, WSTG-CONF-03, CWE-540, CWE-200)

**Where.** Source maps (`*.js.map`), build manifests (`_buildManifest.js`, `_ssgManifest.js`), exposed `.next`/`.nuxt` artifacts, verbose dev/error overlays shipped to production, or an over-stuffed `__NEXT_DATA__` leak internal file paths, environment values, unreleased route names, or server-only data.

**Detect & confirm (read-only).** Read the artifact from captured traffic (request the manifest/source-map path, or read `__NEXT_DATA__` from the rendered page). Report the **category** of exposed internal detail (internal path, env var name, unreleased route, server-only prop) and cite `WSTG-CONF-02` (platform configuration) / `WSTG-INFO-08` (framework fingerprint) / `CWE-540`. **Do not copy a leaked secret value verbatim into the finding** — describe it (e.g. "an API key for t3 is present in the source map at line N") and keep the raw value out of the repo-visible artifact. This class is fully read-only.

---

## Handoff to validation and reporting

For every confirmed class:

- Attach the captured request/response and the DOM/screenshot or OAST observation; cite the WSTG test and CWE id from `knowledge_lookup`.
- Declare the proof level honestly; note which confirmation was read-only and which needed operator approval (cache poisoning, any Server-Action mutation).
- Authorization-flavoured impact (middleware bypass, RSC/Server-Action authz, authenticated SSR reachability) is corroborated with `diff_identity`, never a single session.
- Route generic DOM-XSS, open-redirect, and prototype-pollution proofs through `web-vuln`; JWT/session mechanics through `api-security`. This skill owns the framework-specific confirmation only.
- Mark whether the artifact is safe to re-run (idempotent) or one-shot (nonce/state dependent) for the retester and reporter.
- Nothing here submits to the program or discloses the finding — a human does that, outside this skill.
