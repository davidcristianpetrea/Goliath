---
name: oauth-oidc
description: "Invoke this skill for authorized hunting of OAuth 2.0 and OpenID Connect flow-abuse classes on an in-scope target: redirect_uri validation bypass and authorization-code exfiltration, missing/weak state (login CSRF), missing or downgradable PKCE on public clients, missing nonce and id_token replay, id_token signature / alg-confusion / JWKS trust, token leakage via Referer / fragment / logs, issuer (IdP) confusion and mix-up, scope and consent escalation, and authorization-code reuse. It confirms request-tamper classes by replaying captured authorize / token / callback requests through `http_repeater`, keeps every redirect/leak destination in-scope or on an `oast_token` canary, and corroborates impact with `diff_identity`; it changes no safety gate."
---

# OAuth 2.0 / OIDC flow abuse (deep)

This skill deepens the four OAuth bullets in `api-security` into a full flow-abuse playbook and adds the OpenID Connect relying-party classes neither `api-security` nor `web-vuln` covers. `api-recon` maps the login/SSO surface; `api-security` owns the JWT signature mechanics and the broader auth checklist; `web-vuln` owns generic open-redirect and CSRF proof. This skill owns the **OAuth/OIDC flow itself**: how `authorize`, the `redirect_uri` callback, and the `token` exchange can be made to leak a code/token, skip a protection, or trust the wrong party. You confirm classes by replaying captured flow requests through **`http_repeater`** — which resends them under your edits **through the same target gate and recording proxy** as every other request and captures the exchange as evidence (never a bare out-of-gate curl) — and, where a leak needs an out-of-band sink, through an **`oast_token`** canary read with **`oast_poll`**. The standing finding-quality gates and the adversarial gate in your system prompt apply throughout. Nothing here submits to a program, discloses anything to a third party, completes an account takeover, or marks a finding verified on its own: a human submits, and the existing poe / scope / `diff_identity` gates decide verification.

Per-class playbooks (detection, safe confirmation, evidence, WSTG/CWE ids) live in [reference.md](reference.md). Resolve any id you cite with the read-only `knowledge_lookup` tool (e.g. `knowledge_lookup source=wstg query=WSTG-ATHZ-05`, `source=wstg query=WSTG-ATHN-13`, `source=cwe query=CWE-601`) and carry the id into the finding.

Attribution: the idea of a dedicated OAuth/OIDC protocol skill is reimplemented independently from Strix's `protocols/` skills (Apache-2.0). No Strix source was used; the playbooks, tool wiring, and safety rules below are Goliath's own.

## House rules (read before you touch a target — a violation is out of bounds)

These are not advisory. They restate the engagement's standing rules in this skill's context.

- **In scope only.** Act only on assets the task scope and the target gate already allow. A `redirect_uri`, a leak sink, or a mix-up "honest IdP" destination is **never** a third-party or out-of-scope origin — not even to "quickly check" where a code lands. It stays inside the engagement's own infrastructure, the operator-exposed OAST endpoint (`oast_token` / `oast_poll`), or an operator-provided canary host. An OAST callback URL is still target-facing: it respects the same scope and egress gates as any other request. Both the OAuth provider and the relying party must be in scope before you touch the flow between them.
- **Never auto-submit, never disclose, never take over.** You demonstrate the mechanism (a code reaches a destination you control, a protection is absent, a signature is not verified). You do **not** complete an account takeover, log into a real user's account, replay a captured real-user token, or file/email/post anything. Submission is a human decision made outside this skill.
- **Validate before you claim.** A flow that *appears* abusable is a candidate, not a finding. A finding exists only once you have a replayable artifact (the exact `authorize` / callback / `token` request, the exact response or redirect, and the traffic evidence) and have declared the proof level honestly. Every class here is an authorization/identity boundary, so impact is corroborated with a second identity via `diff_identity`, never asserted from one session.
- **Use your own test identities and codes only.** Prove `redirect_uri` abuse, code reuse, and PKCE/state gaps against **accounts and authorization codes you minted for the engagement**. Never capture, redirect, replay, or exfiltrate another real user's code or token — your own flow's code reaching your own controlled in-scope destination is sufficient evidence of the mechanism.
- **Non-destructive, read-only confirmation is the default.** Prove the class with the smallest observable, reversible signal — the `authorize` response's `Location` carrying your code to an attacker-shaped (but in-scope/canary) `redirect_uri`, a `token` exchange that succeeds without PKCE/state/nonce, an `id_token` accepted with a stripped/forged signature on a test session — not a hijacked account. You are demonstrating the flaw, not exploiting its maximum impact.
- **No DoS, no volume.** Code/token brute force or state-entropy tests use a handful of samples, never load tooling. The finding is the mechanism, not its scale.

## How you work (drives existing tools only)

| Step | Mechanism already in the repo |
|---|---|
| Map the flow | `api-recon` surfaces the `authorize` / `token` / callback endpoints, the `client_id`, the declared `redirect_uri`(s), `response_type`, `scope`, and whether `state` / `nonce` / `code_challenge` appear |
| Drive the flow | the `browser` MCP (Playwright) runs the real login/consent as your **test identity**; the recording proxy captures every `authorize` -> callback -> `token` exchange as evidence |
| Confirm by tampered replay | `http_repeater` — load a captured `authorize` / callback / `token` request by its `traffic_search` id, edit the parameter under test (`redirect_uri`, `state`, `code_challenge`, `nonce`, `scope`, `code`, the `id_token`), resend ONE request **through the target gate + recording proxy**, and diff the response (`Location`, status, body, the token it returns). It is gated exactly like WebFetch — an out-of-scope `redirect_uri` host is refused and nothing is sent — and it records evidence like any other traffic; it never submits or discloses |
| Confirm a leak out-of-band | `oast_token` mints a task-scoped in-scope callback; use it as the controlled `redirect_uri` / leak sink so a leaked code arrives as an `oast_poll` interaction (evidence only), never at a third party |
| Cite the class | `knowledge_lookup` for the WSTG test and CWE weakness id |
| Hand off a finding | `report_finding` → the unchanged scope gate and poe/quote gate; identity-boundary corroboration → `diff_identity` on the retest agent; JWT signature mechanics → `api-security` |

Hand-off from `api-recon` / `api-security` / `web-vuln`: `api-recon` gives you the endpoints and parameters; `api-security` owns the JWT/`alg`/key-confusion mechanics (this skill points at it for the `id_token` signature classes); `web-vuln` owns the generic open-redirect and CSRF confirmation primitives this skill reuses for `redirect_uri` and `state`.

## Classes and where each is confirmed

Every row's full playbook is in [reference.md](reference.md). "Confirm (read-only)" is the smallest safe signal that proves the class without weaponising it.

| Class | WSTG | CWE | Where it lives | Confirm (read-only) |
|---|---|---|---|---|
| redirect_uri validation bypass / code exfiltration | WSTG-ATHZ-05 | CWE-601, CWE-20 | `authorize` accepts a `redirect_uri` that is not an exact match of a registered value (prefix/suffix/subdomain/path/`@`/encoded bypass), sending the code/token elsewhere | `http_repeater`: replay the `authorize` request with `redirect_uri` edited to an **in-scope / `oast_token` canary**, read the `Location` / callback carrying your own test code there. Never a third-party host; prove the parameter controls the destination |
| Missing / weak state (login CSRF) | WSTG-ATHZ-05, WSTG-SESS-05 | CWE-352 | the flow has no `state`, an ignored `state`, or a predictable one, so an attacker can bind their authorization to a victim session | `http_repeater`: replay the flow with `state` dropped / unchanged and show the callback is accepted; corroborate the session-binding impact with `diff_identity`. Hand the CSRF proof shape to `web-vuln` |
| Missing / downgradable PKCE (public client) | WSTG-ATHZ-05 | CWE-287 | a public client omits `code_challenge`, or the server accepts a `token` exchange whose `code_verifier` does not match / is absent | `http_repeater`: replay the `token` exchange for your own test code without PKCE (or with a mismatched verifier) and show it still returns a token |
| Missing nonce / id_token replay (OIDC) | WSTG-ATHN-13 | CWE-294 | the RP does not send or verify `nonce`, so a previously issued `id_token` can be replayed | replay your own prior `id_token` into the RP's callback on a fresh test session and show it is accepted; `diff_identity` for the boundary |
| id_token signature / alg confusion / JWKS trust | WSTG-ATHN-13, WSTG-SESS-10 | CWE-347 | the RP accepts an `id_token` with `alg:none`, a stripped signature, HS/RS confusion, or a `jku`/`kid` pointing at an attacker-shaped (in-scope) key source | tamper the `id_token` on your own test session (hand the signature mechanics to `api-security`'s JWT playbook) and show acceptance; `jku`/`kid` destinations stay in-scope / `oast_token` |
| Token leakage (Referer / fragment / logs / implicit) | WSTG-ATHZ-05 | CWE-200 | the code/token appears in a `Referer`, an implicit-flow URL fragment, a `Location`, browser history, or a logged URL reachable cross-origin | read the captured traffic / DOM for the token in a leakable location; prove the leak path, do not exfiltrate a real user's token |
| Issuer / IdP confusion & mix-up | WSTG-ATHN-13 | CWE-290 | the RP does not validate `iss` / the authorization server the response came from, so a response from the wrong (in-scope test) IdP is accepted | `http_repeater`: replay the callback with an `iss` / token from a different in-scope test provider and show it is accepted. Both providers in scope; `diff_identity` for impact |
| Scope / consent escalation | WSTG-ATHZ-05 | CWE-863 | the server grants a broader `scope` than consented, or re-uses a prior consent to widen scope silently | `http_repeater`: replay `authorize` with a widened `scope` for your own test client and read whether the returned token carries the extra scope without fresh consent |
| Authorization-code reuse / client-binding | WSTG-ATHZ-05 | CWE-294 | a single-use code is accepted more than once, or a code issued for one `client_id` is redeemable by another | `http_repeater`: replay your own test `token` exchange twice (or with a swapped `client_id`) and show the second succeeds |

## Phase flow

1. **Scope in.** Confirm the OAuth provider, the relying party, and every `redirect_uri` / leak / mix-up destination are in scope and gate-allowed. Both ends of the flow must be in scope before you touch it.
2. **Map the flow.** From `api-recon`, record the `authorize` / `token` / callback endpoints, `client_id`, registered `redirect_uri`(s), `response_type` (code vs implicit), `scope`, and whether `state` / `nonce` / `code_challenge` are present. Decide which classes below are even reachable.
3. **Run the honest flow once.** Drive the real login/consent as your **test identity** through the `browser` MCP so the recording proxy captures a clean `authorize` -> callback -> `token` baseline to replay from.
4. **Confirm safely.** For each reachable class, load the matching captured request in `http_repeater`, replay the clean one for a fresh baseline, then the tampered one (one parameter at a time), and read the diff (`Location`, status, the token returned). Where a leak needs a sink, use an `oast_token` in-scope canary and `oast_poll`. Use your own test code/token only; one parameter per call; a handful of samples, never load tooling.
5. **Corroborate identity impact.** Every class here crosses an identity boundary — confirm with `diff_identity` (two identities) that the mechanism actually moves a code/token or acceptance across the boundary, rather than asserting it from one session.
6. **Draft the finding.** `report_finding` with the captured `authorize`/callback/`token` request/response, the traffic/OAST evidence, the WSTG + CWE ids from `knowledge_lookup`, an honest poe level, and a note on which confirmation was read-only. Route the JWT signature mechanics through `api-security`, and the generic open-redirect / CSRF proof shapes through `web-vuln`.

## Completion self-check

- [ ] both ends of the flow (provider and relying party) were confirmed in scope; every `redirect_uri` / leak / mix-up destination stayed in-scope or on an `oast_token` canary — no code or token was ever sent to a third party.
- [ ] every class was proven with **your own** test identity, code, and token; no real user's code/token was captured, replayed, or exfiltrated, and no account takeover was completed.
- [ ] every class you claim has a replayable artifact (captured authorize/callback/token request + response + traffic/OAST evidence) in the work dir.
- [ ] identity-boundary impact was corroborated with `diff_identity`, never a single session.
- [ ] `id_token` signature mechanics were handed to `api-security`; generic open-redirect / CSRF proof shapes to `web-vuln`; this skill cited the OAuth/OIDC flow class.
- [ ] each finding carries its WSTG + CWE id and an honestly declared proof level; nothing was submitted or disclosed.
