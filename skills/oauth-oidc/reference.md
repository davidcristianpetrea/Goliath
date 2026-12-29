# oauth-oidc — per-class playbooks

Detailed detection and **safe, non-destructive confirmation** for each OAuth 2.0 / OpenID Connect flow-abuse class, with the WSTG test and CWE weakness to resolve through `knowledge_lookup` and carry into the finding. Read [SKILL.md](SKILL.md) first: the house rules there bind every step below. Throughout, `example.com` and `t1`..`t8` are stand-ins — never write a real target name, a real `client_id`, a real code, or a real token into a note, a payload, or a finding.

Common discipline for all classes:

- **Both ends in scope.** You only touch the flow once the OAuth provider *and* the relying party are in scope and gate-allowed. Every destination you introduce (`redirect_uri`, leak sink, mix-up IdP) is in-scope or an `oast_token` canary — never a third party.
- **Your own identities only.** Run the honest flow as a test identity you created for the engagement, capture *your own* `authorize` -> callback -> `token` exchange, and replay from that. Never capture, redirect, or replay another real user's code or token.
- Replay through `http_repeater` so the send goes through the target gate + recording proxy and is captured as evidence; one parameter per call; a handful of samples, never load tooling.
- The confirmation signal is the **smallest observable, reversible** one that proves the class — a code reaching a destination you control, a protection absent, a tampered `id_token` accepted on a test session — not a hijacked account.

---

## redirect_uri validation bypass / code exfiltration (WSTG-ATHZ-05, CWE-601, CWE-20)

**Where.** The `authorize` endpoint should accept only an **exact** match of a pre-registered `redirect_uri`. Weak validation accepts a prefix (`...example.com.attacker`), a suffix / path append (`/callback/../evil`), an added subdomain or port, an `@`-userinfo trick, a second `redirect_uri` parameter (HPP), or an encoded separator — any of which can send the authorization code or token to a destination the attacker influences. An open redirect *on an allow-listed host* chains to the same effect.

**Detect.** From `api-recon`, record the registered `redirect_uri`(s) and `response_type`. Capture your own clean `authorize` request as a baseline.

**Confirm (read-only).** With `http_repeater`, replay the `authorize` request with `redirect_uri` edited to an **in-scope** attacker-shaped value or an `oast_token` callback, and read the `Location` / the callback: your own test code arriving at the destination you control is the proof that the parameter steers where the code lands. **Keep the destination in-scope / canary** — never a real third-party host, and never capture a real user's code. One altered value per call. Corroborate the identity boundary with `diff_identity`; hand the generic open-redirect proof shape to `web-vuln`.

---

## Missing / weak state — login CSRF (WSTG-ATHZ-05, WSTG-SESS-05, CWE-352)

**Where.** `state` binds the `authorize` request to the user's session and defeats CSRF on the callback. If it is absent, ignored on return, or predictable, an attacker can start a flow and splice their authorization onto a victim's session (login CSRF / account-fixation).

**Detect.** In the captured flow, check whether `state` is present on `authorize`, whether the callback is rejected when `state` is wrong/missing, and whether the value is unpredictable (not a constant, not derived from a known field).

**Confirm (read-only, test accounts).** With `http_repeater`, replay the callback with `state` dropped or left unchanged across two flows and show the server still accepts it. Corroborate the session-binding impact with `diff_identity` (the spliced authorization lands on the second identity's session) rather than asserting it from one session. Keep both identities test accounts; hand the CSRF proof shape to `web-vuln`. Cite `WSTG-ATHZ-05` + `WSTG-SESS-05` / `CWE-352`.

---

## Missing / downgradable PKCE on a public client (WSTG-ATHZ-05, CWE-287)

**Where.** A public client (SPA, mobile) must use PKCE: `authorize` carries a `code_challenge`, and the `token` exchange must present a matching `code_verifier`. If the server issues tokens for a public client without PKCE, or accepts a `token` exchange whose `code_verifier` is absent or does not match the challenge, an intercepted code is redeemable.

**Detect.** Check whether `code_challenge` / `code_challenge_method` appear on `authorize` and whether `code_verifier` is required on `token`.

**Confirm (read-only).** With `http_repeater`, replay the `token` exchange for **your own** freshly minted test code without a `code_verifier` (or with a verifier that does not match the challenge) and show it still returns a token. That acceptance is the proof PKCE is not enforced. Use your own code only; do not brute-force a verifier.

---

## Missing nonce / id_token replay — OIDC (WSTG-ATHN-13, CWE-294)

**Where.** In OIDC, `nonce` binds an `id_token` to a specific `authorize` request so a previously issued `id_token` cannot be replayed. If the RP omits or does not verify `nonce`, an old (or captured-from-your-own-session) `id_token` can be presented again.

**Detect.** Check whether `nonce` is sent on `authorize` and whether the `id_token`'s `nonce` claim is verified on the callback.

**Confirm (read-only, test session).** Replay **your own** prior `id_token` into the RP's callback on a fresh test session (via `http_repeater`) and show it is accepted — the RP treating a replayed token as a fresh authentication is the proof. Corroborate the boundary with `diff_identity`. Never replay a real user's `id_token`. Cite `WSTG-ATHN-13` / `CWE-294`.

---

## id_token signature / alg confusion / JWKS trust (WSTG-ATHN-13, WSTG-SESS-10, CWE-347)

**Where.** The RP must verify the `id_token` signature against the provider's JWKS with a sound algorithm. Weaknesses: `alg:none` / stripped signature accepted, RS256-vs-HS256 key confusion (the public key used as an HMAC secret), or a `jku` / `kid` header steering key retrieval to an attacker-shaped source.

**Detect.** Read the `id_token` header (`alg`, `kid`, `jku`) from captured traffic and the RP's verification behaviour.

**Confirm (read-only, test session).** Tamper **your own** test `id_token` — this is the JWT signature mechanics `api-security`'s JWT playbook already owns (`alg:none`, signature strip, key confusion, `kid`/`jku` injection); drive those there and bring the result back here as the OIDC-flow finding. Show the RP accepts the tampered token on your test session. Any `jku` / `kid` destination stays **in-scope / `oast_token`** — never a third-party key host. Cite `WSTG-ATHN-13` + `WSTG-SESS-10` / `CWE-347`. Do not forge a token for a real user.

---

## Token leakage — Referer / fragment / logs / implicit (WSTG-ATHZ-05, CWE-200)

**Where.** The authorization code or access/`id_token` ends up somewhere cross-origin-readable: an implicit-flow token in the URL `#fragment`, a code in a `Location` or `Referer` sent to a third-party resource loaded on the callback page, in browser history, or in a logged/echoed URL.

**Detect & confirm (read-only).** Read the captured traffic and the rendered callback page for the token in a leakable location: a third-party `<script>`/`<img>`/analytics request carrying the `Referer` with the code, a token left in `location.hash`, a code echoed into a logged URL. The presence of the token in that leakable position (from **your own** flow) is the proof of the leak path. **Do not** exfiltrate a real user's token or actually send it to a third party — showing the mechanism from your own session is enough. Cite `WSTG-ATHZ-05` / `CWE-200`.

---

## Issuer / IdP confusion & mix-up (WSTG-ATHN-13, CWE-290)

**Where.** When the RP supports more than one identity provider (or a multi-tenant one), it must validate `iss` and that the response came from the authorization server it started the flow with. If it does not, a response (code/`id_token`) minted by a different — attacker-controlled, but **in-scope test** — IdP is accepted as if from the honest one (the OAuth "mix-up" class).

**Detect.** Check whether the RP pins/validates `iss` and the authorization server per flow.

**Confirm (read-only, test providers).** With `http_repeater`, replay the callback with an `iss` / token issued by a **different in-scope test provider** and show the RP accepts it. Both providers must be in scope; corroborate the boundary with `diff_identity`. The RP treating the wrong issuer's token as valid is the proof. Cite `WSTG-ATHN-13` / `CWE-290`.

---

## Scope / consent escalation (WSTG-ATHZ-05, CWE-863)

**Where.** The authorization server should grant only the `scope` the user consented to. Weaknesses: a widened `scope` on `authorize` is granted without fresh consent, a prior consent is silently re-used to add scopes, or the `token` response returns more scope than requested.

**Detect & confirm (read-only).** With `http_repeater`, replay `authorize` for **your own** test client with a widened `scope` and read whether the returned token carries the extra scope without a new consent screen. The silently broadened grant is the proof. Keep it to your own client/account; corroborate any resulting access difference with `diff_identity`. Cite `WSTG-ATHZ-05` / `CWE-863`.

---

## Authorization-code reuse / client-binding (WSTG-ATHZ-05, CWE-294)

**Where.** An authorization code must be single-use and bound to the `client_id` it was issued for. Weaknesses: the same code redeems a token twice, or a code issued for one client is redeemable by another.

**Detect & confirm (read-only).** With `http_repeater`, replay **your own** test `token` exchange twice and show the second redemption still returns a token (no single-use enforcement), or replay it with a swapped in-scope `client_id` and show it succeeds (no client binding). A handful of samples, never load tooling. Cite `WSTG-ATHZ-05` / `CWE-294`.

---

## Handoff to validation and reporting

For every confirmed class:

- Attach the captured `authorize` / callback / `token` request/response and the traffic/OAST observation; cite the WSTG test and CWE id from `knowledge_lookup`.
- Declare the proof level honestly; note that every confirmation used your own test identity and kept every destination in-scope / on an `oast_token` canary.
- Identity-boundary impact is corroborated with `diff_identity`, never a single session.
- `id_token` signature mechanics are handed to `api-security`'s JWT playbook; generic open-redirect and CSRF proof shapes to `web-vuln`. This skill owns the OAuth/OIDC flow class and its citation.
- Mark whether the artifact is safe to re-run (idempotent) or one-shot (single-use code / nonce dependent) for the retester and reporter.
- Nothing here submits to the program, discloses the finding, or completes an account takeover — a human submits, outside this skill.
