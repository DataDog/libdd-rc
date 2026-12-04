# Finding: staging delivery backend resets the connection on `ClientToServer::ChainFetch`

**Date:** 2026-12-03 · **Found by:** wasm e2e of `rc-x509-wasm` (see `scripts/e2e/` in the
`ban/poc/x509-wasm-bindgen` worktree) · **Status:** unreported — no issue/PR in
`DataDog/libdd-rc` mentions it, and the repo tracks no issues at all.

**TL;DR for the agent picking this up:** when the libdd-rc client receives a signed
Magic Tunnel dispatch whose signing certificate is not yet in its local trust cache,
it defers verification and sends `ClientToServer::ChainFetch { cert_id }`. The
staging delivery backend **resets the TCP connection** (websocket close code 1006)
~2–4 s later instead of pushing the requested certificate chain. The client side is
wire-verified correct. The task is to find out why the **server** (dd-source side)
drops the connection.

## Exact observed behavior

Host: Node 24 running the `rc-x509-wasm` module (clean, unpatched build at
libdd-rc commit `433d724` + console-log bridge `cfc2275`; client core identical to
native). Transport: `wss://config.datad0g.com/api/v2/ws` with a `DD-API-KEY` header.
Tested with API keys from **both** staging orgs (`dd-auth --domain dd.datad0g.com`
and `dd-auth --domain ddstaging.datadoghq.com`) — identical behavior.

Sequence on the wire (frames are single binary websocket frames, each one
protobuf `ClientToServer`/`ServerToClient`):

```
[host] ws -> {"clientHello":{...}}                     (89b)   # handshake OK
[host] ws <- {"clientHelloAck":{...}}                  (40b)
DEBUG   handshaking: connection handshake complete connection_id=<UUID>
# (minutes of idle: connection stays up, no frames, no close)
[host] ws <- {"dispatch":{"signature":{"certId":"w3BRVYIm…","signature":"MEUCIQ…"},
                            "encodedDispatchRequest":"…"}}    (249-250b)
DEBUG   active: received dispatch request … signing_cert_id=c3:70:51:55:…
DEBUG   verifier_state: deferred payload verification …
DEBUG   active: deferring validation to resolve missing certificate missing_cert_id=c3:70:…
[host] ws -> {"chainFetch":{"certId":"w3BRVYIm…"}}     (24b)
# ~2–4 seconds later, with no further frames received:
[host] websocket closed { code: 1006, reason: '' }     # 1006 = no close frame; TCP reset
```

Then `rc-x509-cli debug ping` (which triggered the dispatch) fails with:

```
Error: Ping failed: sending to client failed: SEND_ERROR_ACTOR_STOPPED (The operation was aborted)
```

`SEND_ERROR_ACTOR_STOPPED` is a server-side error: the delivery actor for that
connection stopped — consistent with the connection reset rather than a client
failure to respond.

## What was ruled out

- **Org/keys**: both `dd.datad0g.com` (org 2, us1 staging) and `ddstaging.datadoghq.com`
  keys behave identically.
- **Idle timeout**: 3 minutes of a fully idle connection (no frames either way) —
  no close. Connections only die after a `ChainFetch` is sent.
- **Wasm-specific bug**: every frame was decoded/validated at the JS boundary with
  protobufjs against `lib/rc-x509-proto` — the client's `ChainFetch` is well-formed
  (`{"chainFetch":{"certId":"w3BRVYIm…"}}`, 24 bytes). The encode path is the same
  codec the native/Go hosts use.
- **Stale connection ID**: confirmed each ping targeted the most recent
  `connection handshake complete` ID, and the dispatch frame *does* arrive (the
  server routed correctly before the reset).
- **The routing-publication race** (ClientHelloAck before route published): pings
  were sent minutes after handshake.

## Client-side context (all in `DataDog/libdd-rc`)

The behavior was introduced by this recent train of merged PRs — note the Sept 11
PoC demo (working pong) predates all of them, so it never hit this path:

- #394 (merged 2026-11-24): deferred payload verification state tracking. Design
  intent: *"in practice we want to avoid this by shoving the entire chain down the
  wire in response to a cert fetch request"* — i.e., the server is *expected* to
  answer `ChainFetch` with `ServerToClient::CertificatePush`.
- #406 (merged 2026-11-25): `refactor: add ClientToServer::ChainFetch`.
- #408 (merged 2026-11-30): `feat: enable full dispatch verification` — **this is
  what makes real clients defer on staging today**.
- #418: `perf: one cert lookup request across deferrals`.
- Client code path: `lib/rc-x509-client/src/connection/handler/delegate/fsm/active/
  active.rs` → `verify_or_defer` in `…/active/verifier_state.rs` →
  `Err(VerificationError::MissingLeafCert) → ClientToServer::ChainFetch`.

The signing cert the client is missing is the dispatch signer leaf
(`signing_cert_id=c3:70:51:55:82:26:90:32:c2:10:b1:bc:8a:c5:83:db:e2:dc:e4:7d`,
certId base64 `w3BRVYImkDLCELG8isWD2+Lc5H0=`), which is not part of the preloaded
`rc-x509-roots` (R1/R2) by design — it is supposed to arrive via push/fetch.

Related signal: open libdd-rc PR **#423 "devKube env: trust a testing root in debug
builds"** — the RC team is building a devKube environment with a throwaway dev root
CA in a dev Vault precisely so e2e tests don't depend on real cert resolution,
suggesting staging cert resolution is not usable (or not deployed) yet.

## What to check in dd-source (the server side)

The delivery backend / `rc-x509-api` live in `ddoghq/dd-source` on Bitbucket
(`domains/remote-config/…`; policy/rego examples reference
`domains/remote-config/libs/x509/…`). Confluence context:
<https://datadoghq.atlassian.net/wiki/spaces/RC/pages/6670388950> (Magic Tunnel) and
<https://datadoghq.atlassian.net/wiki/spaces/RCI/pages/7194674051> (Ping PoC).

Hypotheses, in order of plausibility:

1. **Unhandled `ChainFetch` variant in the edge/delivery actor.** If the server's
   `ClientToServer` decoder was built from an older `rc-x509-proto` (or its Rust
   enum match is non-exhaustive), a `chain_fetch` field could hit an unhandled path
   that closes/resets the connection. Check: the proto revision vendored/used by the
   delivery service vs libdd-rc's `chainFetch` introduction (proto field landed
   2026-09-22 in #275 "chain resolution + batched cert push"; the *client message
   type* was only consumed client-side from Nov 25). Grep for how the server handles
   `ClientToServer` variants, especially any fallthrough/error → connection-close.
2. **Cert push service not wired in staging.** The actor may attempt to resolve the
   requested chain from Vault / `rc-x509-signer` and fail (missing secret, wrong DC),
   with the failure path tearing down the actor/connection. Check: staging config for
   the cert-push backend, Vault paths for the signer leaf above, and error handling
   around chain resolution.
3. **Version skew / staging rollout lag.** #408 landed Nov 30; staging may simply
   not have the matching server deployment yet. Check: dd-source deploy state for
   `rc-x509-delivery`/`rc-x509-api` on `us1.staging.dog` vs main, and the
   #rc-x509-updates digests for a server-side rollout note.

## Reproduction (any host, incl. the Go PoC)

```sh
# Terminal A — a client with libdd-rc @ main (Nov 30+), e.g.:
dd-auth --domain ddstaging.datadoghq.com -- \
  env DD_SITE=datad0g.com node scripts/e2e/node_e2e.mjs   # wasm host (this worktree)
# …or the Go PoC: cd ffi-hosts/go && dd-auth --domain ddstaging.datadoghq.com -- make runtest

# Terminal B — trigger the dispatch (copy connection_id from Terminal A's logs):
dd-auth --domain ddstaging.datadoghq.com -- \
  rc-x509-cli --datacenter us1.staging.dog debug ping \
    --connection-id <UUID> --reason repro --payload x

# Expected today: ACTOR_STOPPED + websocket reset ~2-4s after the client's
# {"chainFetch":{"certId":"w3BRVYIm…"}} frame. Wire evidence is logged by the
# wasm host script (protobufjs-decoded frames with timestamps).
```

Note: dispatching with an unverified payload (pre-#408 behavior) round-trips fine —
the transport, signing, routing, dispatch delivery and response paths all work; only
cert fetch is broken. That patch (deferral → dispatch anyway) was used during the
original e2e and is deliberately **not** part of any branch.

## Next steps

1. Confirm the root cause in dd-source (hypotheses above).
2. Report in `#rc-x509` (Slack) and/or as a comment on libdd-rc PR #408/#394 — the
   wire trace above is ready to paste.
3. Once staging serves `ChainFetch` → `CertificatePush`, re-run the e2e unpatched;
   the deferred dispatch should resume verification and the pong should round-trip
   with full signature checks.
