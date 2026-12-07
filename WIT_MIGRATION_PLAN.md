# Migrating rc-x509-wasm to WIT Component-Model output

**Source pattern:** `libdatadog` worktree `ban-wit` (`bindings/wasm/remote-config-poc` +
`bindings/wasm/component-spike`) — the proven house style for generating WIT modules from
Rust in libdatadog.
**Target:** this repo's `lib/rc-x509-wasm` (today: wasm-bindgen → wasm32-unknown-unknown,
JS-host glue in `scripts/e2e/`). The component output is **added alongside** the existing
build behind a `component` cargo feature, exactly as remote-config-poc keeps its scalar
(wasm32-wasip1) and Component (wasm32-wasip2) ABIs in one crate.

---

## Part 1 — how WIT generation works in ban-wit (the pattern to copy)

### Guest side
1. **WIT world** — `wit/remote-config.wit`: `package datadog:remote-config@0.1.0`,
   `interface client` + `world remote-config { import wasi:…; export client; }`.
2. **Vendored WASI deps** — `wit/deps/<package>/<iface>.wit` verbatim from the WASI repos
   at v0.2.0 (`clocks/monotonic-clock`, `io/poll`, `random/random`). Subsets do not work;
   the toolchain-embedded component metadata must merge with the real upstream interfaces.
3. **Generation** — in Rust:
   ```rust
   mod bindings {
       wit_bindgen::generate!({
           path: "wit",
           with: { "wasi:random/random@0.2.0": generate,
                   "wasi:clocks/monotonic-clock@0.2.0": generate,
                   "wasi:io/poll@0.2.0": generate },
       });
       export!(ComponentApi);
   }
   ```
   `wit-bindgen` pinned `=0.63.0`. Gated behind a `component` feature.
4. **Build** — plain `cargo build --target wasm32-wasip2 --release --features component`.
   **No cargo-component**: the wasip2 target emits a Component-Model binary directly.
   `CC_wasm32_wasip2`/`AR_wasm32_wasip2` must point at LLVM clang/llvm-ar (needed for ring —
   remote-config-poc's `scripts/build.m` sets exactly this for its TUF/ring dependency, so
   the ring-on-wasm path is already proven in-tree). **No wasm-opt** on the component
   (Binaryen CM support is weak); size comes from the release profile.
5. **Import-check gate** — `wasm-tools component wit <artifact>` must show
   `export datadog:…/client@0.1.0` and **imports WASI-only** (anything else fails the
   build). wasm-tools pinned 1.258.0. Note (spike finding): wasip2 declares the *full*
   WASI 0.2.x set unconditionally — hosts provide the standard WASI world.

### Host side
- **Node**: `jco transpile <component> -o out --name <x>` (CLI only — the JS `transpile()`
  API is broken in jco 1.42.0's vendored bindgen). WASI imports auto-map to
  `@bytecodealliance/preview2-shim`; exports arrive camelCase; variants as `{tag, val}`;
  u64 as bigint; byte lists as Uint8Array.
- **.NET**: wasmtime-dotnet generated bindings.
- **Java**: Typewire/Endive — AOT-compiles the *core module* extracted from the component
  (`scripts/extract-component-core.mjs`); wasm-opt `-O1` (not `-Oz`) to stay under the
  JVM 64 KiB method limit, method-splitting flag on; jar published with sha256 provenance.

### Hard design constraints (spike-documented, host-matrix-driven)
- **No async WIT functions** (wasmtime-dotnet has no component API; endive excludes async
  from its conformance corpus).
- **No WIT resources** (incomplete in wasmtime-dotnet). Integer handles instead.
- **Inverted event protocol**: the host drives every step; guest calls never overlap; the
  guest asks for host work (HTTP, timers) via an `events()` drain + `complete()` pattern.
- Open-ended enums stay string lists; records not tuples (host-bindgen support is uneven).
- The **libdd-capabilities seam is already used for this**: remote-config-poc's guest
  implements `HttpClientCapability`/`SleepCapability` on a `Host` bridge whose `sleep`
  parks on a oneshot resolved by the host's `complete()` — the host-driven poll pumps the
  futures with a noop waker.

---

## Part 2 — the rc-x509 WIT world

Same inverted protocol, because the x509 client has the same shape as remote-config: the
host owns all I/O (websocket), the guest owns the protocol FSM. **The capability
genericity from this branch is the entire migration surface** — `Main<V, C>` just gets a
second capability implementation.

### Proposed `wit/rc-x509.wit`

```wit
package datadog:x509@0.1.0;

interface client {
    record options {
        app-name: string,
        app-version: string,
    }

    variant x509-error {
        invalid-handle,
        protocol(string),      // lifecycle violations, decode failures, detail string
        socket-closed,         // host reported the send side dead
    }

    /// One client instance. Handles allocated from 1, like remote-config.
    create: func(options: options) -> result<u32, x509-error>;

    /// The host websocket is open. Starts a session (handshake). The guest
    /// emits the ClientHello through a `send` event on the next events() drain.
    open: func(handle: u32, endpoint-hostname: string) -> result<_, x509-error>;

    /// One inbound binary websocket frame (opaque ServerToClient bytes).
    frame: func(handle: u32, bytes: list<u8>) -> result<_, x509-error>;

    /// The host websocket closed. Tears the session down (one session per
    /// open..closed cycle, mirroring the FFI connection lifecycle).
    closed: func(handle: u32) -> result<_, x509-error>;

    /// Work the guest wants performed between calls.
    variant host-event {
        /// Fire a protobuf ClientToServer frame over the websocket.
        send(list<u8>),
        /// Arm a timer in ms; complete with `timer` (retry backoff, graceful
        /// shutdown deadline — replaces setTimeout from the wasm-bindgen host).
        sleep(u32, u64),
        /// Abort a previously emitted operation id (e.g. the guest dropped a
        /// pending dispatch).
        cancel(u32),
        /// Handle a signature-verified DispatchRequestPayload (the raw bytes,
        /// as with the JS adapter) and answer by completing the id with
        /// `dispatch-response` or `dispatch-error`. The 30s handler budget is
        /// host-enforced.
        dispatch(u32, u64, list<u8>),
        /// Handshake complete; carries the connection ID — replaces the
        /// debug-log scraping the e2e uses today.
        connected(string),
    }

    events: func(handle: u32) -> result<list<host-event>, x509-error>;

    variant completion {
        send-ok,                     // frame handed to the socket
        send-closed,                 // socket rejected the frame — kill session
        timer,                       // sleep elapsed
        dispatch-response(list<u8>), // encoded DispatchResponsePayload
        dispatch-error(string),
    }

    complete: func(handle: u32, operation: u32, completion: completion) -> result<_, x509-error>;

    /// The connection ID of the active session, once the handshake completed.
    connection-id: func(handle: u32) -> result<option<string>, x509-error>;

    /// Signal shutdown and drop the instance (graceful drain is a `sleep`).
    shutdown: func(handle: u32) -> result<_, x509-error>;
}

world rc-x509 {
    import wasi:random/random@0.2.0;          // ring entropy
    import wasi:clocks/monotonic-clock@0.2.0; // ClockCapability (optional — see below)
    export client;
}
```

Design notes, following remote-config-poc's documented reasoning:
- `dispatch` keeps `list<u8>` in both directions — protobuf stays opaque to the host
  exactly as in the JS adapter and the C ABI; only the dispatch path crosses typed.
- `connected(string)` event is the clean fix for the connection-ID visibility problem
  (the `init_console_logs` bridge exists only because wasm-bindgen had no better channel).
- No resources, no async, integer handles, string error details — per the spike matrix.
- The completion kind is deliberately not checked against the emitted event's kind
  (same accepted gap as remote-config-poc); mismatches surface as protocol errors later.

---

## Part 3 — guest implementation (the one new machine: the pump executor)

remote-config-poc never needs an executor: its single poll future is polled directly by
the host-driven calls. The x509 client *spawns* tasks (entrypoint, per-session io/dispatch
loops — `ExecutorCapability::spawn`). On wasip2 there is no JS event loop, so:

- **`ComponentExecutor`** implements `ExecutorCapability`:
  - `spawn` pushes the boxed future into a guest-side task set (thread-local
    `RefCell<Vec<Option<Task>>>`); the returned handle removes/aborts it on drop
    (abort = a per-task flag the pump checks — futures cannot be truly killed).
  - `spawn_blocking`: same as `spawn` (single-threaded; never used by this adapter).
- **`pump()`** runs at the end of every exported call: poll every task with a real
  waker (wake-flag set, not remote-config-poc's noop — fewer redundant polls), loop to a
  fixed point (bounded iterations per call as a safety valve), then return. Events
  (send/sleep/dispatch/connected) enqueued by tasks during the pump are drained by
  `events()`.
- **SleepCapability**: a future that allocates an op id, emits a `sleep` event, and parks
  on a oneshot resolved by `complete(timer)` — byte-for-byte remote-config-poc's
  `Host::sleep` pattern, but writing into the event queue instead of its JSON registry.
- **ClockCapability**: `std::time::Instant` works on wasm32-wasip2 (WASI-backed), so the
  native implementation is reused and the wasi:clocks import may be droppable from the
  world — keep the vendored file either way; the world's import set is cosmetic since
  wasip2 declares the full WASI set regardless.
- The existing `WasmCapabilities` (spawn_local/setTimeout/Date.now) stays untouched for
  the wasm-bindgen `wasm32-unknown-unknown` build — dual ABI in one crate, exactly the
  remote-config-poc layout (`#[cfg(feature = "component")] mod component { … }`).

### Crypto backend
Keep the `web` (ring) feature for the component: ring builds for wasm32-wasip2 with the
LLVM CC/AR (proven in-tree by remote-config-poc's TUF dependency). Two wasip2-specific
relaxations to verify: `jiff` may not need `js` (std system time exists on wasip2), and
`WebCertCache` gating could be keyed to `unknown` OS specifically so mini-moka is usable —
minor cleanups, not blockers. **Future option:** aws-lc-rs officially supports
wasm32-wasip2, which would restore native/wasm crypto parity (removing the web P-521 /
SHA-512 exclusion) — evaluate after the basic component works.

---

## Part 4 — build pipeline (mirroring `scripts/build.mjs`)

New `bindings/wasm`-style layout inside this repo (or extend `lib/rc-x509-wasm`):

```
lib/rc-x509-wasm/
  wit/
    rc-x509.wit
    deps/random/random.wit        # vendored verbatim, WASI v0.2.0
    deps/clocks/monotonic-clock.wit
    deps/io/poll.wit
  src/… existing + #[cfg(feature="component")] mod component { … }
```

`scripts/component-build.mjs` (or extend `scripts/e2e/build.sh`):
1. Toolchain pin via `rust-toolchain.toml` + `rustup which` (build.mjs pattern);
   `rustup target add wasm32-wasip2`.
2. `CC_wasm32_wasip2`/`AR_wasm32_wasip2` → LLVM (homebrew path default, `E2E_LLVM_DIR`
   override — same handling as today's AR for wasip1-style builds).
3. `cargo build -p rc-x509-wasm --target wasm32-wasip2 --release --features component
   --locked`.
4. **Import check** with `wasm-tools component wit` (pin 1.258.0): must export
   `datadog:x509/client@0.1.0`, imports WASI-only.
5. `jco transpile` (pin 1.42.0) → `hosts/node/bindings/` for the Node host.
6. `manifest.json` (sha256, bytes, world version, toolchain, source rev) +
   `LICENSE-3rdparty.csv` from `cargo metadata --features component` (build.mjs already
   emits this CSV — copy the snippet).
7. CI: extend the `wasm-bindgen` job in `wasm.yml` with the wasip2 build + import check
   + node conformance run.

---

## Part 5 — hosts and testing

- **Golden tests first (no staging):** a mock host drives the component exactly like the
  wasm-bindgen golden tests — open, feed a canned ClientHelloAck (+cert push), expect a
  ClientHello `send` event and the `connected` event with the derived ID. Reuse the shapes
  from `lib/rc-x509-wasm/tests/web.rs`, ported to the jco bindings; run under
  `node --test` like remote-config-poc's `test/conformance.mjs`.
- **Node e2e (staging)**: `scripts/e2e/node_e2e.mjs` rewritten on the jco bindings —
  websocket + `events`/`complete` loop instead of callbacks. The
  ChainFetch/staging-reset finding is transport-orthogonal and will reproduce
  identically (the dispatch still defers on the missing signer cert).
- **Later hosts**: .NET (wasmtime-dotnet) and Java (Typewire AOT: extract core module,
  wasm-opt -O1, method-splitting on) following the spike's per-host findings verbatim.

---

## Part 6 — phased plan

- **W0 — in-repo spike (1 day):** wit/ dir + `component` feature exporting a trivial
  `create` + vendored deps; wasip2 build + import check + jco transpile + a Node "hello".
  Proves the whole toolchain inside this repo (mirrors component-spike phase 0).
- **W1 — world + pump executor:** full `rc-x509.wit`, `ComponentExecutor` +
  SleepCapability events + ClockCapability; guest wiring of `Main<V, C>` with the new
  capabilities; mock-host golden tests green in Node.
- **W2 — Node host + conformance:** jco host driver (websocket, events/complete loop,
  dispatch handler); conformance test; staging e2e port. The `connected` event retires the
  console-log connection-ID hack.
- **W3 — release engineering:** manifest + 3rd-party licenses, CI gate, size audit
  (component vs today's 1.4 MB core module), decide whether the wasm-bindgen build stays
  long-term. Note the end-state option: **jco transpile yields pure JS** — a component
  could eventually *replace* the wasm-bindgen path for browsers/Node (no WASI syscalls
  needed by the transpiled output), leaving one artifact for all hosts.
- **W4 (optional):** .NET/Java hosts; aws-lc wasip2 backend for crypto parity.

## Risks / open questions

- **Pump correctness** is the main new machinery: fixed-point termination, fairness across
  many tasks, no re-entrancy into exported calls from within the pump. Mitigation: real
  wake-flag wakers, per-call poll-iteration bound, golden tests covering reconnect and
  dispatch-deferral paths.
- wit-bindgen `=0.63.0`, wasm-tools 1.258.0, jco 1.42.0 pinned (house pins — keep them
  aligned with ban-wit; bump deliberately and regenerate host artifacts together).
- wasip2's unconditional full-WASI import set (spike finding) — harmless for jco/
  wasmtime/Typewire hosts, but the import check must accept WASI-only, not "nothing".
- Guest size: ring + client core in a component; measure against the 1.4 MB
  wasm-bindgen core module; the component wrapper adds type metadata.
- The staging `ChainFetch` reset (see CHAINFETCH_STAGING_FINDING.md) blocks the full
  dispatch e2e on any wasm target equally — the WIT migration neither fixes nor worsens
  it.

## Status (2026-12-04, branch `ban/poc/x509-wit`)

- **W0** ✅ `428d586` — toolchain proven in-repo (wit + vendored deps, wasip2
  component build, wasm-tools import check, jco transpile, Node smoke).
- **W1** ✅ `b41fdc9` — full inverted-protocol interface + pump executor;
  component golden test PASS in Node; wasm-bindgen golden tests unaffected.
  Includes the upstream-PR-#401-style connection-ID watcher in rc-x509-client
  (the `connected` event replaces log scraping).
- **W2** ✅ `2aca312` — Node host driver (ws + events/complete loop) and
  staging e2e: handshake, `connected` event with the real connection ID, and
  a pong round-trip through the dispatch event + completion path (demonstrated
  with the uncommitted deferred-verification bypass; the clean build reproduces
  the documented staging ChainFetch reset instead — see
  CHAINFETCH_STAGING_FINDING.md).
- **W3** ✅ `25c5170` — manifest.json + LICENSE-3rdparty.csv artifacts from
  build.sh, Linux-capable LLVM selection, CI `wit-component` job (build gate +
  golden test). Artifact: 1.39 MB release component.

W4 (optional, not started): .NET/Java hosts (wasmtime-dotnet, Typewire/Endive
AOT), aws-lc wasm32-wasip2 crypto backend for native/wasm parity (would retire
the web P-521/SHA-512 exclusion).

## Dispatch latency loop (2026-12-04, branch `ban/poc/x509-wit-java`)

10 dispatches per variant (one connection each, one CLI ping per dispatch,
~0.4 s apart, staging us1, deferred-verification bypass so every dispatch
round-trips; host-side dispatch frame-in -> response frame-out, ms):

| Host | n | p50 | mean | min | max | warm samples |
|---|---|---|---|---|---|---|
| Node, wasm-bindgen (JS event loop, wasm32-unknown-unknown) | 9 | 0 | 0 | 0 | 3 | 0,0,0,0,1,1,1,3 |
| Node, WIT component (jco/V8, wasm32-wasip2) | 9 | 0 | 0 | 0 | 4 | 0,0,0,0,1,1,1,4 |
| Java, WIT component (Endive AOT) | 10 | 1 | 4 | 1 | 37 | 1,1,1,1,1,1,1,2,37 |
| Java, WIT component (interpreter) | 9 | 2 | 6 | 2 | 35 | 2,2,2,2,2,3,7,35 |

Conclusions:

- Warm dispatch handling is single-digit milliseconds on every host; the
  earlier one-shot samples (12 ms Node wasm-bindgen, 4 ms Node component,
  43 ms Java AOT, 75 ms Java interpreted) were dominated by cold JIT on the
  JVM and single-sample noise elsewhere.
- AOT vs interpreter on the JVM, warm: 1 vs 2 ms p50 (halved), handler-only
  0 vs 1 ms — consistent but small at this message size.
- The identical ~35 ms spike on the last dispatch in both Java modes is a
  GC pause (protobuf allocations), not guest cost; Node shows the same
  shape as 3-4 ms tails.
- The earlier README claim of "35 ms vs 62 ms" was a cold-JIT artifact and
  is corrected there; the one-shot golden test remains dominated by
  component parse + class loading, where AOT adds no win.

Host-runtime choice between wasm-bindgen / WIT-component and AOT /
interpreter is therefore a deployment-convenience decision, not a
performance one: all four sustain sub-2 ms p50 Magic Tunnel handler
round-trips warm, far inside the 30 s backend timeout.

Raw logs of the runs: /tmp/loop-v1b.log, /tmp/loop-v2.log, /tmp/loop-v3.log,
/tmp/loop-v4.log (session-local; the table above is the record).
