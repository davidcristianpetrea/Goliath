# Out-of-band callbacks (OAST)

Goliath can mint callback tokens so an agent can confirm vulnerability classes
that only produce a side effect elsewhere: blind SSRF, SSRF reachable through an
application feature, XXE/OOB, and blind injection that can issue an HTTP request.
These are the `web-vuln` skill's **blind** classes; OAST replaces the earlier
hand-waved "operator-controlled canary host" with a real signal.

**Provenance.** This feature is adapted from
[`failsafe-security/artex`](https://github.com/failsafe-security/artex) (AGPL-3.0,
the same license as Goliath), which ships it as `ARTEX_OAST=1` plus the
`oast_token` / `oast_poll` agent tools. Goliath keeps the upstream behaviour and
attribution; the schema is a Goliath migration (`db/migrations/0018_oast.sql`)
rather than the upstream runtime table creation.

This is **phase 1**: an HTTP callback listener. DNS and SMTP listeners, external
(interactsh-compatible) providers and automatic finding promotion are not
implemented. An interaction is evidence the target made the request; the agent
still correlates it with the injected payload and records the finding through the
normal gates — nothing here submits, discloses or verifies anything.

## Enabling

The feature is **off by default**. The listener binds loopback only; Goliath
never exposes it to the internet. To receive callbacks from a target, the
operator deliberately tunnels or reverse-proxies the listener and points
`ARTEX_OAST_PUBLIC_URL` at that endpoint.

```bash
export ARTEX_OAST=1
export ARTEX_OAST_PUBLIC_URL=https://oast.example.com   # operator tunnel / public endpoint
export ARTEX_OAST_ZONE=oast.example.com                  # optional host-style tokens
export ARTEX_OAST_BIND=127.0.0.1:8088                    # optional; loopback only
```

| Variable | Default | Meaning |
| --- | --- | --- |
| `ARTEX_OAST` | off | `1`, `true`, `yes` or `on` enables the listener |
| `ARTEX_OAST_BIND` | `127.0.0.1:0` | listener address; a non-loopback host is refused |
| `ARTEX_OAST_PUBLIC_URL` | empty | absolute `http(s)` base URL of the operator's tunnel |
| `ARTEX_OAST_ZONE` | empty | bare DNS zone used to also return `token.zone` |

Without `ARTEX_OAST_PUBLIC_URL`, minted URLs point at the loopback listener and
are useful only for local testing — a target cannot reach your loopback address.
Expose the listener with a tunnel or port-forward you control; Goliath never
binds a public interface itself.

When `ARTEX_OAST_ZONE` is set, tokens also come with a `callback_host` such as
`abc234def567.oast.example.com`. This does not start a DNS server: point the
wildcard `*.oast.example.com` at the same tunnel.

## Agent workflow

1. `oast_token` returns a token, `callback_url` (and `callback_host` if a zone is
   configured). A token lives for 60 minutes by default, up to 24 hours.
2. Inject the URL or host into the payload under test — only through Goliath's
   normal, scope- and egress-gated tools. The callback URL is still target-facing
   traffic and respects the engagement's scope/egress rules.
3. `oast_poll` lists callbacks received for the token. Pass `next_after_id` from
   the previous poll to fetch only new ones.
4. Correlate the interaction with the payload, then record the fact or finding
   with the normal graph tools. `oast_poll` is read-only and promotes nothing.

The `oast_token` / `oast_poll` tools surface to an agent only while the listener
is running and only when bound to that agent in the tools table (default binding:
`worker`, like the traffic tools).

## Storage and safety

- Tokens and interactions are appended to the `oast_tokens` and
  `oast_interactions` tables; rows are never updated or deleted by the runtime, so
  the evidence trail is append-only. There is no foreign key to tasks: a token may
  be minted in a non-task (chat) run, and captured hits must outlive the task.
- Unknown, expired and rate-limited callbacks receive a normal `200 ok` but are
  not persisted, so the tables stay free of unauthenticated noise.
- Request bodies are capped at 64 KiB; the tool returns at most 8 KiB per body in
  its result. Nothing is relayed anywhere — OAST is not an exfiltration or C2
  channel, only a confirmation signal for a consented engagement.
- The listener enforces 200 callbacks/second globally and 20/second per token.
- Token access is capability-based: whoever holds the 60-bit random token can poll
  it. Tokens are bound to the task that minted them; a tool call from a different
  task is rejected.
- **Evidence only.** Minting a token and polling hits never submit, disclose, or
  verify a finding. A human still submits; the existing finding / poe / scope
  gates still decide verification. Every other safety gate is unchanged.

## Follow-ups

- DNS and SMTP listeners, authoritative-only and non-relaying.
- An `external` provider mode for deployments that cannot accept inbound traffic.
