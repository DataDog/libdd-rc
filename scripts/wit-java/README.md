# rc-x509 component — Java e2e sample

A minimal Gradle project that runs the `datadog:x509/client` WebAssembly
component (built by `scripts/wit/build.sh`) on the JVM against the staging RC
x509 platform, driving the inverted events/complete protocol from Java. It is
the counterpart of `scripts/wit/e2e.mjs` (Node) and follows the Typewire
component pattern from the libdatadog `ban-wit` POC and dd-trace-java's
`ban-java-wit-rc` worktree — minus the Endive AOT publishing pipeline, which a
sample host does not need.

## Pieces

| File | Role |
|---|---|
| `src/main/java/…/Bindings.java` | `@Bindgen(world = "rc-x509")` — the Typewire annotation processor generates the typed `Guest` API (in `…exports.datadog.x509.client`) from `lib/rc-x509-wasm/wit` |
| `…/X509ComponentHost.java` | Loads the component: `ComponentParser` + `WasiPreview2` (the wasip2 target embeds the full WASI 0.2 import set) + `ComponentInstance`, validation off |
| `…/E2E.java` | The driver: websocket + the inverted loop; `send` → `ws.send`, `sleep` → `ScheduledExecutorService` → `complete(timer)`, `dispatch` → protobuf-decoded Ping answered via `complete(dispatch-response)`, `connected` → prints the connection ID |
| `src/test/java/…/GoldenTest.java` | The Java port of the `scripts/wit` golden test (no staging): create → protocol error before open → ClientHello wire format asserted → unknown completions ignored → reconnect cycle → invalid-handle after shutdown |

Dependencies are all Maven Central: `io.roastedroot:typewire-{runtime,parser,wasi-p2}:0.0.1`,
`run.endive:runtime:1.3.0`, `com.google.protobuf:protobuf-java`, and
`org.java-websocket:Java-WebSocket:1.6.0` for the transport (see the note
below). Protobuf classes are generated from the repo's protos — no checked-in
generated code.

## Running

```sh
# 1. build the component + node glue (also runs the import check):
scripts/wit/build.sh

# 2. golden test (JVM only, no staging):
cd scripts/wit-java && gradle test

# 3. staging e2e (dd-auth provides DD_API_KEY; stays up until the socket closes):
dd-auth --domain ddstaging.datadoghq.com -- \
  env DD_SITE=datad0g.com scripts/wit-java/build/install/rc-x509-wit-java-e2e/bin/rc-x509-wit-java-e2e
#   (or `gradle run` from this directory)

# 4. push, using the connection id the connected event printed:
dd-auth --domain ddstaging.datadoghq.com -- \
  rc-x509-cli --datacenter us1.staging.dog debug ping \
    --connection-id <UUID> --reason wit-java-e2e --payload "hello from wasm"
```

Expected on the clean build: handshake completes, the `connected` event
delivers the connection ID, the ping's dispatch is received and deferred, the
client sends the cert fetch — and the staging delivery backend resets the
connection (`SEND_ERROR_ACTOR_STOPPED`, close code 1006), because staging does
not yet serve `ClientToServer::ChainFetch` (see
`CHAINFETCH_STAGING_FINDING.md`). Everything up to and including dispatch
delivery is proven; the pong round trip is demonstrable with the same
uncommitted deferred-verification bypass used for the Node hosts.

## JDK websocket note

The JDK's built-in `java.net.http.WebSocket` does not work against this
backend: handshake replies arrive, but anything the delivery edge pushes
later never surfaces in the listener (verified with the JDK's own transport
debug output — bytes reach the SSL layer but the websocket parser never runs —
on JDK 21 and 25, with and without client keepalive pings, while the Node `ws`
package receives the same pushes fine). The sample therefore uses the small
standalone Java-WebSocket client, with which the dispatch frame (and the pong
round trip) works immediately.
