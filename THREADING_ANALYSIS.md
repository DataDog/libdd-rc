# Threading Analysis

This document records an inventory of every place the libdd-rc client library
creates operating-system threads, directly or indirectly, and which of its
dependencies do so. It was produced while evaluating embedding the Remote
Config x509 client into a language tracer (reference: dd-trace-py), and
compiling the library to WebAssembly (`wasm32-wasip1-threads`).

## Direct `std::thread` spawns in first-party code: exactly one

The only `std::thread` spawn in the entire repository (`lib/` and
`ffi-hosts/`) is in `lib/rc-x509-ffi/src/ctx.rs:152`:

```rust
let runtime_thread = std::thread::Builder::new()
    .name("rc-x509-worker".into())
    .spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .thread_name("rc-x509-runtime")
            .thread_keep_alive(Duration::from_secs(60 * 60))
            .build()
            .expect("tokio runtime init for rc-x509-client");

        let handle = runtime.handle().clone();
        handle_tx.send(handle).expect("handle transfer tx");

        // Execute the client library "main" entrypoint function to
        // completion.
        runtime.block_on(main.entrypoint(signal2, UnboundedReceiverStream::new(conn_rx)));

        // Allow spawned tasks to observe the shutdown signal and
        // perform cleanup before the runtime exits.
        runtime.shutdown_timeout(GRACEFUL_SHUTDOWN_TIMEOUT);
    })
    .expect("failed to spawn worker thread for rc-x509-client");
```

Key properties of this thread:

- It is named `rc-x509-worker`, its `JoinHandle` is stored on the `Ctx`
  struct, and it is joined during `Ctx::shutdown`, which is reached through
  the `rc_free()` FFI call.
- It drives a **current-thread** tokio runtime: the library `entrypoint()`
  and every `tokio::spawn`ed async task execute on this single thread.
  Async tasks are therefore *not* additional threads.
- The runtime handle is transferred back to the `Ctx` over an
  `std::sync::mpsc` channel, which is how `FFIConnection`s created later
  obtain a `Handle` for spawning blocking work (see below).

Everything else in the codebase that looks thread-related is async-only:
`tokio::spawn` in `lib/rc-x509-client/src/entrypoint.rs` (lines 138 and 240,
for handling connection events and running per-connection FSM tasks),
`abort_on_drop.rs`, and `shutdown_signal.rs` all run on the one runtime
thread described above.

## Indirect thread creation: tokio's blocking pool, two call sites

The only other source of OS threads is `tokio::runtime::Handle::spawn_blocking`,
used twice per `FFIConnection` in `set_connected()` (i.e. once per host call
to `rc_conn_connected`), at `lib/rc-x509-ffi/src/connection.rs:874` and
`:885`:

```rust
// connection.rs:874 — outgoing I/O task
let io_task = AbortOnDrop::from(self.runtime.spawn_blocking({
    let io_task_stop = io_task_stop.clone();
    move || io_task(lib2ffi, io_task_stop, send, user_data)
}));

// connection.rs:885 — dispatch delivery task
let dispatch_task = AbortOnDrop::from(self.runtime.spawn_blocking({
    let dispatch = self.dispatch;
    let dispatch_user_data = self.dispatch_user_data;
    let dispatch_task_stop = dispatch_task_stop.clone();
    let dispatch_responder = dispatch_responder.clone();
    move || {
        dispatch_task(
            stream,
            dispatch_responder,
            dispatch_task_stop,
            dispatch,
            dispatch_user_data,
        )
    }
}));
```

`spawn_blocking` submits work to tokio's blocking pool, which spawns real
OS threads internally (tokio's blocking pool implementation uses
`std::thread::Builder`). The consequences:

- Blocking threads are created **on demand** and **reused** across
  connections and tasks; the default cap is 512 threads per runtime.
- The blocking threads are named `rc-x509-runtime` — the runtime builder's
  `thread_name` applies to blocking-pool threads as well as runtime worker
  threads.
- `thread_keep_alive(Duration::from_secs(60 * 60))` applies to the blocking
  pool: idle I/O and dispatch pool threads can linger **up to one hour**
  after `rc_conn_disconnected()` / `rc_free()` before exiting. This matters
  for embedders that care about teardown at process exit (e.g. `atexit`
  handlers in a tracer) and for short-lived processes.
- The `io_task` thread is where the host's `SendCb` is invoked; the
  `dispatch_task` thread is where the host's `DispatchCb` is invoked. Both
  tasks are stopped via `CancellationToken` + `AbortOnDrop` when the
  connection is disconnected — `rc_conn_disconnected()` blocks until
  in-flight callbacks have returned, which is what makes the callback
  lifetime guarantees in `include/libdd_rc.h` hold.
- The tasks themselves use `block_on` internally (they are blocking threads
  that await channel results); they do not spawn further threads.

## Dependencies that create threads: none in the shipped graph

The runtime dependency tree of the `rc-x509-ffi` crate (the artifact an
embedder actually links) contains no library that spawns its own threads:

| Dependency | Verdict |
|---|---|
| `tokio` 1.x (features `rt`, `sync`, `time`, `macros`) | Only source of additional threads — the blocking pool described above. The `net` feature is not enabled; there are no other pools or thread spawners. |
| `mini-moka` 0.10.3 (certificate cache in `rc-x509-trust`) | No background threads. mini-moka 0.10 removed them from `sync::Cache` (see its changelog and the Moka family comparison table; some stale doc text for `invalidate_all()` still mentions a thread, but the source runs housekeeping inline, amortized into caller operations via `sync()`). Its `crossbeam-channel` and `dashmap` dependencies are data structures only, not thread spawners. |
| `aws-lc-rs` / `aws-lc-fips-sys` (via `rc-crypto`) | No background threads. Entropy comes from `getrandom` (WASI `random_get` on wasm); the library uses locks but does not create threads. |
| `rcgen`, `x509-parser`, `rustls-webpki`, `rustls-pki-types` (verification paths in `rc-x509-trust`) | No threads. |
| `prost`, `hashbrown`, `twox-hash`, `xorf`, `bytes`, `thiserror`, `tracing`, `tracing-subscriber`, `tokio-stream`, `tokio-util`, `futures` | No threads. |
| `rayon`, `criterion`, `proptest`, `crossbeam-deque` | Development/benchmark graph only (rayon is pulled in solely by `criterion`). Not present in the shipped `cdylib`/`staticlib`. |

One wasm-specific dependency note: `parking_lot` is **excluded** on
`cfg(target_family = "wasm")` (see `lib/rc-x509-ffi/Cargo.toml`,
`[target.'cfg(not(target_family = "wasm"))'.dependencies]`) because its
thread parker panics at runtime on wasm targets. Tokio falls back to the
standard-library synchronization primitives on that platform.

## Thread totals for an embedding host

Steady state with one connected session:

| Thread | Name | Lifetime |
|---|---|---|
| 1 runtime worker | `rc-x509-worker` | `rc_init()` → `rc_free()` (joined) |
| Up to 2 blocking-pool threads (`io_task`, `dispatch_task`; typically two, since both tasks usually run concurrently) | `rc-x509-runtime` | Created on `rc_conn_connected()`; tasks stop on disconnect, then the threads idle for up to one hour before exiting, and are reused for the next connection's tasks |

With N concurrent websocket sessions against one `Ctx`: 1 worker thread plus
up to 2N blocking tasks, served by a shared, reused pool capped at 512
threads. A reconnect storm therefore does not spawn unbounded threads.

## Implications for the WebAssembly build

On `wasm32-wasip1-threads`, both thread-creation paths lower to the WASI
threads ABI: the `rc-x509-worker` spawn **and** every blocking-pool spawn
become `wasi_thread_spawn` imports serviced by the host runtime, which
instantiate the module again (sharing memory) and call its exported
`wasi_thread_start`. The practical requirements for a wasm host are
therefore:

- At least 2–3 threads must be spawnable per client `Ctx` (worker plus
  I/O and dispatch tasks for each connection).
- Because blocking threads are pooled and reused, reconnects do not grow
  the thread count without bound.
- Blocking threads may outlive a disconnected connection by up to one hour
  of idle time, so a wasm runtime must be prepared to host those threads
  for the full lifetime of the process.

This confirms that threading is structural to the client design (not
incidental), which is why the upstream WASM build is currently a
compile-only proof of concept: running it requires a WASI-threads-capable
runtime, which browsers do not provide natively (a Web Worker-based shim
plus cross-origin isolation would be needed) and which recent wasmtime
versions no longer support.
