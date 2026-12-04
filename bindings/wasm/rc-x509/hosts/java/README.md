# rc-x509 component — Java e2e sample

A minimal Gradle project that runs the `datadog:x509/client` WebAssembly
component (built by `bindings/wasm/rc-x509/build.sh`) on the JVM against the staging RC
x509 platform, driving the inverted events/complete protocol from Java. It is
the counterpart of `bindings/wasm/rc-x509/e2e.mjs` (Node) and follows the Typewire
component pattern from the libdatadog `ban-wit` POC and dd-trace-java's
`ban-java-wit-rc` worktree — minus the Endive AOT publishing pipeline, which a
sample host does not need.

## Pieces

| File | Role |
|---|---|
| `src/main/java/…/Bindings.java` | `@Bindgen(world = "rc-x509")` — the Typewire annotation processor generates the typed `Guest` API (in `…exports.datadog.x509.client`) from `lib/rc-x509-wasm/wit` |
| `…/X509ComponentHost.java` | Loads the component: `ComponentParser` + `WasiPreview2` (the wasip2 target embeds the full WASI 0.2 import set) + `ComponentInstance`, validation off |
| `…/E2E.java` | The driver: websocket + the inverted loop; `send` → `ws.send`, `sleep` → `ScheduledExecutorService` → `complete(timer)`, `dispatch` → protobuf-decoded Ping answered via `complete(dispatch-response)`, `connected` → prints the connection ID. AOT by default; `RC_X509_INTERPRETER=1` selects the engine default path |
| `extract-component-core.mjs` | Extracts the guest reactor's core module from the component binary (id-1 section) — the Endive AOT compiler parses core modules only |
| `src/test/java/…/GoldenTest.java` | The Java port of the `bindings/wasm/rc-x509` golden test (no staging): create → protocol error before open → ClientHello wire format asserted → unknown completions ignored → reconnect cycle → invalid-handle after shutdown |

Dependencies are all Maven Central: `io.roastedroot:typewire-{runtime,parser,wasi-p2}:0.0.1`,
`run.endive:runtime:1.3.0`, `com.google.protobuf:protobuf-java`, and
`org.java-websocket:Java-WebSocket:1.6.0` for the transport (see the note
below). Protobuf classes are generated from the repo's protos — no checked-in
generated code.

## The AOT pipeline

Mirroring the libdatadog remote-config component POC's AOT chain (no Endive
publishing — this is the build-side only):

1. `extractCoreModule` runs `extract-component-core.mjs` on the component
   from `bindings/wasm/rc-x509/build.sh`, extracting the reactor core module.
2. `componentAotCompile` runs the Endive build-time compiler CLI
   (`run.endive:build-time-compiler-cli-experimental:1.3.0`) over it with
   `--method-splitting` (keeps oversized wasm functions AOT-compiled rather
   than demoted) and `--interpreter-fallback FAIL` (a silent demotion cannot
   ship). Output: the generated `RcX509Component` wrapper (a
   `run.endive.runtime.CompiledModule`), the machine classes, and the
   stripped `.meta` wasm — all wired into the main source set and resources.
3. `X509ComponentHost.load(path, new RcX509Component())` pairs the machine
   classes with the reactor by function count; the small wasip2 adapter
   modules stay on the interpreter.

Measured on a 10-dispatch staging loop with full dispatch signature
verification (clean build, one connection, host-side dispatch frame-in to
response frame-out): warm dispatch handling is 9 ms p50 under AOT vs 477 ms
interpreted. Every warm dispatch verifies the dispatch signature, and
interpreted ECDSA is the entire gap: at roughly half a second per dispatch
the interpreter cannot serve real Magic Tunnel traffic, so the AOT pipeline
is required on the JVM. The first dispatch on a fresh connection adds the
ChainFetch to CertificatePush round trip (300-530 ms, server-dominated).
The full four-host comparison (Node wasm-bindgen, Node WIT component,
Java AOT, Java interpreter) is on the R&D Confluence page
"2026-11 R&D: X509-RC on WASM" (Measurements).

## Running

```sh
# 1. build the component + node glue (also runs the import check):
bindings/wasm/rc-x509/build.sh

# 2. golden test (JVM only, no staging):
cd bindings/wasm/rc-x509/hosts/java && gradle test

# 3. staging e2e (dd-auth provides DD_API_KEY; stays up until the socket closes):
dd-auth --domain ddstaging.datadoghq.com -- \
  env DD_SITE=datad0g.com bindings/wasm/rc-x509/hosts/java/build/install/rc-x509-wit-java-e2e/bin/rc-x509-wit-java-e2e
#   (or `gradle run` from this directory)

# 4. push, using the connection id the connected event printed:
dd-auth --domain ddstaging.datadoghq.com -- \
  rc-x509-cli --datacenter us1.staging.dog debug ping \
    --connection-id <UUID> --reason wit-java-e2e --payload "hello from wasm"
```

Expected on the clean build: handshake completes, the `connected` event
delivers the connection ID, and the ping round-trips. The first dispatch
defers verification (the signer cert is not cached yet), the client sends
the cert fetch, staging answers with a certificate push, and the dispatch
event reaches the handler once verification completes. The first dispatch
therefore includes the cert-fetch round trip; see the performance note.

## JDK websocket note

The JDK's built-in `java.net.http.WebSocket` does not work against this
backend: handshake replies arrive, but anything the delivery edge pushes
later never surfaces in the listener (verified with the JDK's own transport
debug output — bytes reach the SSL layer but the websocket parser never runs —
on JDK 21 and 25, with and without client keepalive pings, while the Node `ws`
package receives the same pushes fine). The sample therefore uses the small
standalone Java-WebSocket client, with which the dispatch frame (and the pong
round trip) works immediately.
