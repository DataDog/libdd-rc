# libdd-capabilities Refactor Plan

This document records the plan for refactoring the libdd-rc Remote Config x509
client to build on the `libdd-capabilities` abstraction layer from
[libdatadog](https://github.com/DataDog/libdatadog), so that the client can
target `wasm32-unknown-unknown` (wasm-bindgen, single-threaded, browser/Node
event loop) instead of `wasm32-wasip1-threads` — removing the WASI-threads
dependency that the current WASM proof-of-concept build carries.

Reference analysis of the threading inventory that motivates this plan is in
`THREADING_ANALYSIS.md`.

## Background: what exists in libdd-capabilities today

- `libdd-capabilities` (trait crate, zero platform dependencies, compiles on
  `wasm32-unknown-unknown`): `HttpClientCapability`, `FileCapability`,
  `EnvCapability`, `SleepCapability`, `LogWriterCapability`,
  `MaybeSend`/`MaybeSync`/`MaybeSendFuture`, `SpawnError`.
- `libdd-capabilities-impl`: `NativeCapabilities` bundle — hyper HTTP, tokio
  sleep, std env, std file.
- `libdd-shared-runtime`: `SharedRuntime` trait with `ForkSafeRuntime`
  (native, fork protocol), `BasicRuntime` (native, caller-owned runtime),
  and `LocalRuntime` (wasm32, single-threaded, spawns via
  `wasm_bindgen_futures::spawn_local`, no `block_on`, no threads).
- Reference consumer: `libdd-remote-config` is generic over
  `C: HttpClientCapability + SleepCapability` — the pattern this refactor
  follows.

The wasm capability bundle crate ("WasmCapabilities", the Node.js binding
crate referenced by the capabilities README) does not exist yet in the
libdatadog worktree; its creation is deliberately deferred out of Phase 1.

## What libdd-rc can reuse as-is

| libdd-rc platform touchpoint | Maps to |
|---|---|
| `tokio::time::sleep` (retry backoff, `retry.rs`) | `SleepCapability` |
| `RC_LOG` env read, log-sink fd write (`log_sink.rs`) | `EnvCapability` + `LogWriterCapability` |
| Executor/thread ownership | New `ExecutorCapability` (Phase 1) |
| HTTP | Not applicable — the host owns the websocket transport by design |

Most of `rc-x509-client` needs zero refactor for single-threaded wasm:
`tokio::sync` channels, `tokio::select!`, `tokio_util::sync::CancellationToken`,
`tokio_stream`, the protocol FSM, the prost codec, and the signature
verification logic are all executor-independent.

## Inventory of what breaks on `wasm32-unknown-unknown`

**rc-x509-client:**

1. `tokio::spawn` — `entrypoint.rs:138, :240` (connection-events task,
   per-connection `conn.run()`).
2. `tokio::time::Instant` — `actor.rs:19, :97` (connection lifetime reporting).
   `std::time::Instant` cannot be fabricated on wasm; a capability-owned
   timestamp type is needed.
3. `Send + Sync + 'static` bounds baked into the sealed trait surface
   (`LibraryEntrypoint<IO>`, `Connection`, `ConnectionUpdate<IO>`,
   `DispatchStream`); JS-interop futures are `!Send`.

**rc-x509-ffi:**

4. `ctx.rs:152` — the single `std::thread` spawn + `block_on(entrypoint)` +
   `shutdown_timeout` + `join()`.
5. `connection.rs:874, :885` — `spawn_blocking` io_task/dispatch_task; sync
   loops that exist to keep FFI callbacks off the runtime thread.
6. Clock-dependent timeouts (graceful shutdown, 30s handler timeout) need a
   working clock on wasm.

**rc-crypto / rc-x509-trust (the hard blocker):**

7. `aws-lc-rs` does not support `wasm32-unknown-unknown` (its supported wasm
   targets are `wasm32-unknown-emscripten` and `wasm32-wasip2`); the C build
   fails before Rust compiles. Entropy (`getrandom`) also needs the `js`
   feature.

## Phased plan

### Phase 0 — Dependency alignment (COMPLETE)

libdd-rc consumes `libdd-capabilities` via a git rev dependency on
libdatadog (`rev = "c77c4db85"`, the `ban/x509-capabilities` exploration
branch, pushed as "feat(remote-config): poc for rc-v2 refactor"), matching
how dd-trace-py consumes libdatadog. Both `rc-x509-client` and `rc-x509-ffi`
pin the same rev. Track the rev until the capability traits are published
to crates.io (required before any libdd-rc release).

### Phase 1 — Extend libdd-capabilities (in libdatadog)

Add to the trait crate:

```rust
// clock.rs — NEW
/// Capability-owned timestamp: opaque nanoseconds over a platform epoch.
/// std::time::Instant has no stable constructor, so wasm implementations
/// (performance.now / Date.now) cannot fabricate one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Instant { /* nanos: u64 */ }

pub trait ClockCapability: Clone + std::fmt::Debug {
    fn new() -> Self;
    fn now(&self) -> Instant;
}
```

```rust
// executor.rs — NEW
pub trait TaskHandle: MaybeSend {
    fn abort(&self);
    fn join(self) -> impl Future<Output = Result<(), SpawnError>> + MaybeSend;
}

pub trait BlockingTaskHandle<T>: MaybeSend {
    fn abort(&self);
    fn join(self) -> impl Future<Output = Result<T, SpawnError>> + MaybeSend;
}

pub trait ExecutorCapability: Clone + MaybeSend + MaybeSync + std::fmt::Debug {
    /// Handle type returned by spawn, so supervision code (libdd-rc's
    /// `ActiveConn`) can name and store it without extra type parameters.
    type Handle: TaskHandle;

    fn new() -> Self;
    fn spawn<F>(&self, task: F) -> Self::Handle
        where F: Future<Output = ()> + MaybeSend + 'static;
    fn spawn_blocking<F, T>(&self, task: F) -> impl BlockingTaskHandle<T>
        where F: FnOnce() -> T + MaybeSend + 'static, T: MaybeSend + 'static;
}
```

As-built adjustments made during Phase 1/2:

- `ExecutorCapability::spawn` returns an **associated `Handle` type** rather
  than `impl TaskHandle` (RPITIT cannot be named as a struct field, which the
  rc-x509-client refactor needs).
- `MaybeSync` on native was corrected from `: Send` to `: Sync` (copy-paste bug
  in `libdd-capabilities` vs its documented meaning; no existing consumer
  relied on the old semantics).
- `SleepCapability`, `ClockCapability` and `ExecutorCapability` gained
  `MaybeSend + MaybeSync` supertraits: capability objects are held across
  await points inside spawned tasks.
- `SleepCapability::sleep` futures are additionally `MaybeSync`, so futures
  that hold a sleep across an await satisfy the `MaybeSend + MaybeSync`
  bounds on delegate trait methods.

Design notes:

- `spawn` handles have abort-on-drop semantics, mirroring the `AbortOnDrop`
  wrapper libdd-rc uses for its io/dispatch tasks.
- On native, `spawn_blocking` runs on the tokio blocking pool (closures may
  block). On single-threaded wasm implementations it runs on the event loop,
  which is only correct for closures that return promptly — the existing
  `MUST NOT block` contract on `DispatchCb`/`SendCb` makes this sound.
- `block_on` is deliberately not part of the capability: the native
  `rc-x509-ffi` backend keeps driving its entrypoint with the runtime it owns
  on its worker thread; on wasm there is no blocking entry point at all
  (the `LocalRuntime` precedent in `libdd-shared-runtime`).
- `NativeClock` (std::time::Instant baseline epoch) and `NativeExecutor`
  (ambient tokio runtime handle; `spawn` → `Handle::spawn`,
  `spawn_blocking` → `Handle::spawn_blocking`) are added to
  `libdd-capabilities-impl` and wired into the `NativeCapabilities` bundle.
  The executor binds the runtime handle lazily on first spawn, so the bundle
  can be constructed outside a runtime context.
- The wasm capability bundle crate (WasmCapabilities: sleep via `setTimeout`,
  clock via `Date.now`, env via `process.env`, executor via `spawn_local` +
  `remote_handle`) is **deferred** to a later phase; Phase 1 delivers only the
  traits and native implementations.

### Phase 2 — Refactor rc-x509-client (COMPLETE)

- `Main<V, C>` is generic over the capability bundle;
  `Main::new(app_info, capabilities)`.
- `entrypoint.rs`: `tokio::spawn` → `C::spawn` (capability handles replace
  `AbortOnDrop`; `ActiveConn` stores `C::Handle`).
- `actor.rs`: `ConnectionActor<IO, T, D, C>` holds the capabilities;
  dispatch-ack retries use the sleep capability, connection lifetime uses
  the clock capability.
- `retry.rs` / the FSM (`MessageDelegate<V, C>`, `State<V, C>`,
  `Fsm<S, V, C>`, phase impls, `ServerMessageDelegate<IO, V, C>`): the
  1-second retry backoff goes through `SleepCapability`.
- Sealed-trait bounds swapped: `Send`/`Sync` → `MaybeSend`/`MaybeSync` on
  `LibraryEntrypoint`, the two `ServerMessageDelegate` traits,
  `SendToServer`, and the host `Connection` trait.
- `tokio::sync` / `select!` / `CancellationToken` left untouched.
- New `test_support` module (gated `test`, `fuzzing`, or the new
  `test-capabilities` feature) provides tokio-backed `TestCapabilities`
  (with a `tokio::time::Instant`-based clock so tests can virtualise time
  with `pause`/`advance`), used by unit tests, the fuzz targets and the test
  client harness.
- `rc-x509-ffi` gained a minimal native capability module
  (`NativeClientCapabilities`: tokio sleep/clock + lazily-bound ambient
  executor) and constructs `Main::new(app_info, capabilities)` in `rc_init`.

### Phase 3 — Refactor rc-x509-ffi (COMPLETE)

- `capabilities.rs` gained `HostCapabilities` / `HostBlockingTask<T>` type
  aliases — the single cfg-switch point where a future wasm32-unknown-unknown
  backend substitutes event-loop-backed implementations — plus a
  `from_handle` constructor that binds the executor to a specific runtime.
- `Ctx` stores the runtime-bound capabilities instead of a raw tokio
  `Handle`. The native worker thread (unchanged: `rc-x509-worker` +
  current-thread runtime + `shutdown_timeout` + join) constructs the
  capabilities bound to the runtime it owns, and hands clones to every
  connection it creates.
- `FFIConnection` holds the Ctx capabilities; `set_connected` spawns
  `io_task` / `dispatch_task` via `ExecutorCapability::spawn_blocking`
  (native: the Ctx runtime's blocking pool — identical to the previous
  `Handle::spawn_blocking`). `State::Connected` stores the capability
  handles (`HostBlockingTask<()>`, abort-on-drop built in, replacing the
  `AbortOnDrop` wrapper). `set_disconnected` joins the handles via
  `BlockingTaskHandle::join`, which consumes them and defuses the
  abort-on-drop — the same defuse-and-await semantics as the old
  `into_inner()`.
- The C ABI is unchanged: `include/libdd_rc.h` regenerates identically
  (cbindgen runs in `build.rs`), and the Go host is unaffected.
- The `Main` entrypoint's own capabilities (from `rc_init`) lazily bind to
  the ambient runtime, which inside the worker thread's `block_on` context
  resolves to the same Ctx runtime — so entrypoint spawns and connection
  delivery tasks all execute on the one dedicated runtime.
- The wasm backend work (async io/dispatch tasks on the event loop, no
  `std::thread`, `rc_free` as signal-only shutdown) now reduces to
  implementing the `HostCapabilities` aliases plus the async task variants,
  deferred to Phase 5 when the wasm-bindgen host adapter exists.
- Native behavior verified host-visible-identical: worker thread name,
  blocking-pool spawning, disconnect-blocking semantics, graceful shutdown
  join, and all tests (workspace suite green, including the FFI connection
  lifecycle tests; one integration test initially failed only because the
  repo HEAD moved to `a647576` mid-flight, staling its baked
  `BUILD_GIT_COMMIT_HASH` — fixed by recompiling, not by any code change).

### Phase 4 — Crypto backend for web (COMPLETE)

- `rc-crypto` gained a `web` feature: a ring backend for
  `wasm32-unknown-unknown` (aws-lc-sys cannot target it). Because aws-lc-rs
  mirrors ring's API, the swap is a single `crypto_backend` alias
  (`pub(crate) use ring` / `pub(crate) use aws_lc_rs` per feature) in
  `lib.rs`, with per-file uses of `crate::crypto_backend::{digest, signature,
  rand}`. aws-lc-rs and ring are now optional deps gated by fips / non-fips /
  web.
- One API divergence gated inline: ring's `EcdsaKeyPair::from_pkcs8` takes
  an extra `&dyn SecureRandom`.
- `web` enables `ring/wasm32_unknown_unknown_js` (getrandom via
  wasm-bindgen → host `crypto.getRandomValues`), `rcgen/ring`, and
  `x509-parser/verify` (which is already ring-backed — ring was in the
  dependency tree all along).
- `rc-x509-trust` gained `web = ["rustls-webpki/ring", "rc-crypto/web",
  "rc-x509-roots/web"]`; the webpki algorithm provider is a
  `signature_algorithms` alias (`webpki::aws_lc_rs` native /
  `webpki::ring` web). The web algorithm list is the ring-supported subset:
  SHA-512 ECDSA and all P-521 variants are **excluded on web** (ring does not
  support them) — flagged as the known, accepted gap; native keeps the full
  set. P-256/P-384 (SHA-256/384), ED25519 and the RSA algorithms are covered
  on both.
- Certificate-validity clock: `UnixTime::now()` is gated off by
  `rustls-pki-types` on `wasm32-unknown-unknown` (std system time
  unimplemented there), so `verify_chain` reads the host wall clock via
  `js_sys::Date::now()` on that target (target-gated, js-sys is a
  target-scoped dependency).
- `rc-x509-client` gained `web = ["rc-crypto/web", "rc-x509-trust/web"]`.

**Result:** `rc-crypto`, `rc-x509-trust` and `rc-x509-client` all compile
for `wasm32-unknown-unknown` with `--no-default-features --features web`.
(The client crate compiles wasm-side thanks to the Phase 2 MaybeSend
refactor; it is not yet runnable there — that is Phase 5.)

**Parity evidence:** the full rc-crypto test suite (46 lib + 2 + 1,
including the fixed key/signature/SHA-256 fixtures and proptests) passes
under both backends — aws-lc (FIPS default) and ring (`web`) on native.
rc-x509-trust (31 tests, exercising the webpki chain-verification path)
and the whole workspace remain green; clippy and fmt clean. The webpki
ring-vs-aws algorithm-subset gap above is the one acknowledged parity
reduction.

### Phase 5 — Wasm target + CI (COMPLETE)

- New workspace member `lib/rc-x509-wasm` (crate `rc-x509-wasm`; empty on
  non-wasm targets via `#![cfg(target_arch = "wasm32")]`):
  - **Typed JS host contract** replacing the C ABI + function-table
    trampolines: `RcX509Client::new(appName, version, onSend, onDispatch)`
    plus `onOpen(endpointHostname)` / `onFrame(bytes)` / `onClosed()` /
    `shutdown()`. `onSend` is the `SendCb` equivalent; `onDispatch(correlationId,
    request) -> Promise<response>` is the `DispatchCb` +
    `rc_conn_dispatch_result` pair collapsed into one async JS call
    (rejections map to host dispatch errors).
  - `WasmCapabilities` (the deferred bundle): sleep via global
    `setTimeout` + oneshot; clock via `Date.now()`; executor via
    `spawn_local` + `Abortable`/`RemoteHandle` (abort-on-drop, joinable);
    `spawn_blocking` runs at the next event-loop turn (never used by the
    adapter — a native-only concept).
  - `WasmIo` implements the client `Connection` trait over unbounded
    channels (no back-pressure is possible on a single-threaded event
    loop); the io/dispatch delivery loops are event-loop tasks — the FFI
    layer's blocking-thread structure replaced entirely.
- **Runtime blockers fixed along the way:**
  - macOS `ar` rejects wasm objects (producing an empty ring archive) —
    building requires `AR=llvm-ar` on macOS (any Linux ar works); noted in
    the CI job.
  - `jiff` needs its `js` feature on wasm (std system time is
    unimplemented there); enabled via `rc-crypto/web`.
  - `mini-moka`'s clock also uses std `Instant::now` — `MemoryCertCache`
    is now feature-gated to native, with a simple bounded `WebCertCache`
    behind the `web` feature, both exposed through the `DefaultCertCache`
    alias used by `Main::new` and every test call site.
  - The all-algorithms-are-FIPS test is native-only (the web ring list is
    not FIPS-marked by construction).
- **Golden tests pass headless in Node** (`wasm-bindgen-test`, 2/2): the
  module executes the real client library — the entrypoint runs on the
  event loop, the handshake emits a well-formed `ClientHello` through the
  JS `onSend` callback, invalid-state frames are rejected, and shutdown
  is clean. No WASI syscalls, no threads, no `wasi_thread_start`.
- CI: a `wasm-bindgen` job in `.github/workflows/wasm.yml` (compile checks
  for the crypto/trust/client/wasm crates + Node-executed golden tests);
  the wasip1-threads compile gate is kept for parity.

The earlier wasm analysis' open items all resolve here: the function-table
trampoline problem is gone (typed wasm-bindgen imports/exports), the
thread-runtime dependency was removed by the Phase 2–3 capability
generics, and the crypto backend is Phase 4's `web` feature.

### Bonus for dd-trace-py embedding

`ForkSafeRuntime` provides the fork protocol dd-trace-py needs around the
client, and a native `Ctx` can share the tracer's runtime instead of owning a
thread — fewer threads per process (today: one worker plus up to two blocking
threads per connection; see `THREADING_ANALYSIS.md`).

## Effort / coverage estimate

| Crate | Refactor share | Size |
|---|---|---|
| `rc-x509-client` | ~4 tokio call sites + trait-bound churn | S–M |
| `rc-x509-ffi` | executor restructure, `ctx.rs` + 2 tasks | M–L (bulk) |
| `rc-crypto`/`trust` | new web verification backend + parity tests | M–L (riskiest) |
| `libdd-capabilities` (libdatadog) | clock + executor traits (+ deferred wasm bundle crate) | M |
| `rc-x509-proto`/`roots`, FSM, codec, verifier logic | untouched | 0 |

Roughly 90% of the client crate survives unchanged; the work concentrates at
the executor boundary and the crypto backend.

## Risks / open decisions

1. **aws-lc → ring/p256 on wasm** — verification-path parity is
   security-critical; equivalent test vectors are required on both backends.
   The alternative (`wasm32-unknown-emscripten`) keeps aws-lc but resurrects
   emscripten glue and its pthread assumptions.
2. **`spawn_blocking` semantics on wasm** — dispatch latency isolation is
   lost (a slow handler stalls the loop). Mitigated by the existing
   MUST-NOT-block contract + 30s timeout, but a page-freezing bug class is
   new.
3. **Upstream ownership** — capability trait extensions live in libdatadog;
   libdd-rc consumes by git rev until published; release-train coordination
   required.
4. **Sealed traits** — `ProdSealed` blocks external implementations in
   release builds; genericizing over `C` happens inside libdd-rc itself,
   where the sealed surface is internal.
5. **wasip1-threads parity** — keep the existing compile gate short-term (the
   Go host is unaffected), drop it once the `unknown-unknown` path is green,
   since `unknown-unknown` + wasm-bindgen is strictly more deployable (no
   COOP/COEP, no worker shims, no dependence on an abandoned spec).

## E2E: Node host against staging Magic Tunnel (DebugService/Ping) — PASS

Run 2026-12-03, `scripts/e2e/node_e2e.mjs` (untracked POC tooling):

- wasm32-unknown-unknown module in Node 24, JS event loop executor, `ws`
  transport with a `DD-API-KEY` header to `wss://config.datad0g.com/api/v2/ws`
  (keys from `dd-auth --domain ddstaging.datadoghq.com`).
- Full round trip: signed handshake (connection `fe41664b-…`) → `rc-x509-cli
  --datacenter us1.staging.dog debug ping --payload "hello from wasm"` →
  Magic Tunnel dispatch delivered to the **JS handler** (DispatchRequestPayload
  decoded with protobufjs) → PingResponse returned → CLI printed
  `pong: client reported time Timestamp { seconds: 1796294370, nanos: 16000000 }`.
  Sub-second dispatch→response latency.

**Finding (blocking full verification): the staging delivery backend resets the
websocket connection (close code 1006) whenever the client sends the new
`ClientToServer::ChainFetch` message** (cert fetch on deferred dispatch
verification, enabled client-side by libdd-rc `3d65379` on Nov 26 — after the
Sept PoC demo). Both staging orgs behave the same. Client-side wire behavior
is protocol-correct (verified with wire-level protobufjs decode of every
frame). The e2e PASS above was achieved with an **uncommitted, never-to-be-
pushed local patch** dispatching deferred payloads unverified (the pre-Nov-26
behavior) purely to prove the transport; the reverted source and clean module
are what the PRs contain. Follow-ups: (1) report the ChainFetch reset to
#rc-x509 and confirm the server-side rollout; (2) re-run the e2e unpatched once
staging supports cert fetch; (3) wasm adapter naming polish
(`on_open`/`on_frame`/`on_closed` snake_case exports; consider `js_name`
attributes) — tracked in the wasm PR.
