# Plan: Java e2e sample for the x509 WIT component

**Target:** a standalone, simple Gradle project in this worktree at
`scripts/wit-java/` — the Java counterpart of `scripts/wit/e2e.mjs`, driving the
`datadog:x509/client@0.1.0` component (built by `scripts/wit/build.sh`) against
staging over a real websocket.

**Pattern sources** (both read for this plan):
- libdatadog `ban-wit`, `bindings/wasm/remote-config-poc/hosts/java` — the
  Typewire component host: `@Bindgen` annotation-generated typed bindings,
  `ComponentParser` + `WasiPreview2` + `ComponentInstance` loading, and the
  `ComponentClient` events/complete loop (`CompletableFuture` pending map).
- dd-trace-java `ban-java-wit-rc` (`WIT-COMPONENT-WIRING.md` +
  `remote-config/remote-config-wasm`) — how a published component jar is
  consumed in a tracer, and that Typewire 0.0.1 + Endive 1.3.0 on Maven
  Central load a component standalone with no libddadog toolchain.

Deliberately **skipped** from the ban-wit machinery (it exists for publishing,
not hosting a sample): the Endive build-time AOT compile (core-module
extraction, `wasm-opt -O1` JVM-method-size constraints, `componentAotCompile`
gradle task, provenance records). The sample runs the component on the
engine's default (interpreter) path — plenty for an e2e; the AOT pipeline
becomes interesting only if the sample graduates into a tracer integration.

---

## Project layout

```
scripts/wit-java/
├── settings.gradle.kts            # rootProject.name = "rc-x509-wit-e2e"
├── build.gradle.kts               # application plugin; deps below
├── gradle.properties              # org.gradle.configuration-cache, toolchain pin
├── README.md                      # build + run instructions (mirrors scripts/wit/)
└── src/main/java/com/datadoghq/rcx509/wit/
    ├── Bindings.java             # @Bindgen(world = "rc-x509") — typed API
    ├── X509ComponentHost.java     # loader (adapted from ban-wit ComponentHost)
    └── E2E.java                  # main(): websocket + inverted event loop
```

`artifacts/` and `build/` are git-ignored (same convention as `scripts/wit/`).

## Dependencies (all Maven Central — verified by the ban-wit Java host)

```kotlin
val typewireVersion = "0.0.1"   // io.roastedroot, matches ban-wit
val endiveVersion = "1.3.0"     // resolves typewire's 1.2.0 up, per ban-wit note

dependencies {
    implementation("io.roastedroot:typewire-runtime:$typewireVersion")
    implementation("io.roastedroot:typewire-parser:$typewireVersion")
    implementation("io.roastedroot:typewire-wasi-p2:$typewireVersion")
    annotationProcessor("io.roastedroot:typewire-bindgen-processor:$typewireVersion")
    implementation("run.endive:runtime:$endiveVersion")   // typewire engine dep
    implementation("com.google.protobuf:protobuf-java:4.32.1") // dispatch path only
}
```

No websocket dependency: the JDK's built-in `java.net.http.WebSocket` supports
custom headers (`DD-API-KEY`), unlike Node's — the same reason the JS hosts
need the `ws` package does not apply here. Java 21 toolchain (matches ban-wit's
host and dd-trace-java's baseline).

## Component pieces

### 1. `Bindings.java` — generated typed API

```java
@Bindgen(world = "rc-x509")
final class Bindings {}
```

The processor generates `…wit.exports.datadog.x509.client.*` from
`lib/rc-x509-wasm/wit/rc-x509.wit` (the annotation reads the world from the
classpath — the build wires `wit/` into the processor inputs, or points
`@Bindgen` at the file; check the ban-wit build for the exact mechanism — its
`ComponentBindings` uses only `world = "remote-config"` with the wit directory
on the processor path). Generated shapes (from the remote-config precedent):
variants as sealed-style subclasses (`HostEvent.Send` with `value()` returning
`byte[]`, `HostEvent.Sleep` → `SleepEvent` record, `HostEvent.Dispatch` →
`DispatchEvent`, `HostEvent.Connected` → `String`), records as Java records,
and the `Guest` interface with `create/open/frame/closed/events/complete/
connectionId/shutdown`.

**Open detail to resolve at first build:** how Typewire surfaces
`result<_, x509-error>` — thrown (like jco's ComponentError) or returned.
The remote-config world also returns `result`s, so its generated bindings
hold the answer; adapt `E2E` accordingly.

### 2. `X509ComponentHost.java` — loader (interpreter mode)

Adapted from ban-wit's `ComponentHost.load(Path)`:

- `WasmComponent` via `ComponentParser`, imports linked through
  `WasiPreview2` (the wasip2 target embeds the full WASI 0.2 import set —
  more than the `wasi:random` our world names — and Typewire's wasi-p2
  implements the whole set, resolving compatible revisions),
- `ComponentStore`/`ComponentInstance` with **validation off** (same reason
  as ban-wit: WASI instance types reference resource shapes a standalone
  component does not carry),
- returns the typed `Guest`.

Drop everything AOT/provenance/classpath-embedded (no jar mode, no
`CompiledModule`, no sha records). Component path: `-Pwasm=` gradle property
overriding the default `../scripts/wit/artifacts/rc-x509.component.wasm`
produced by `scripts/wit/build.sh`.

### 3. `E2E.java` — the host driver

Direct Java translation of `scripts/wit/e2e.mjs`, structured after
`ComponentClient`'s pending-operations machinery:

- **Single-threaded guest access.** The pump executor means the guest only
  progresses inside host calls; all calls (`frame`, `events`, `complete`)
  funnel through one `Executors.newSingleThreadExecutor()` "driver" thread.
  The JDK websocket listener and timer callbacks post `Runnable`s onto it.
  (Typewire's `ComponentInstance` thread-affinity is the same constraint the
  remote-config Java host handles with its single poll thread.)
- **Inverted loop** (`drain()`, called after every guest call): `events()`
  until empty —
  - `Send` → `webSocket.send(ByteString.copyFrom(value()))`,
  - `Connected` → print the connection ID + the `rc-x509-cli debug ping`
    command line (this is the e2e's primary observable; in Java, like JS, no
    log scraping),
  - `Sleep` → `ScheduledExecutorService.schedule(() -> complete(id,
    new Completion.Timer()), ms)`,
  - `Dispatch` → decode + answer (below), post back via the driver thread,
  - `Cancel` → drop the pending entry if any.
- **Dispatch handler:** protobuf-java against the repo's protos. Compile at
  build time with the protobuf-gradle-plugin, `srcDirs` pointing at
  `../../../../lib/rc-x509-proto/protos` (include paths resolve the `rc/...`
  imports naturally). Decode
  `DispatchRequestPayload{magicTunnel{uri, request}}` → `PingRequest`; assert
  the uri is `rc.x509.magic_tunnel.remote_config.v1.DebugService/Ping`; answer
  `PingResponse{now}` wrapped in `DispatchResponsePayload` →
  `complete(id, new Completion.DispatchResponse(bytes))`. Handler failures →
  `Completion.DispatchError(detail)`.
- **Websocket:** `HttpClient.newWebSocketBuilder().header("DD-API-KEY", …)`
  on `wss://config.datad0g.com/api/v2/ws`; `onOpen` → `open(handle, host)`;
  `onText` (binary arrives as `ByteBuffer` fragments — accumulate until
  `Last`) → `frame` + drain; `onClose` → `closed` + summary + exit code.
- **Lifecycle mapping** identical to the JS driver: create → open on ws
  open → per-frame pump → closed on ws close. No reconnect (one session, as
  with the Node e2e).

## Build & run (the README content)

```sh
# 1. build the component + manifest (idempotent):
scripts/wit/build.sh

# 2. host (needs a Gradle ≥ 8.5 with Java 21 — or generate a wrapper):
cd scripts/wit-java && ./gradlew run

# 3. staging keys + ping, same as the Node e2e:
dd-auth --domain ddstaging.datadoghq.com -- \
  env DD_API_KEY=… DD_SITE=datad0g.com ./gradlew run
dd-auth --domain ddstaging.datadoghq.com -- \
  rc-x509-cli --datacenter us1.staging.dog debug ping \
    --connection-id <from the Connected event> --reason wit-java-e2e --payload "hello from wasm"
```

Expected results — same as the Node driver on the clean build:
handshake + `connected` event + dispatch delivery to the wire, then the
documented staging reset on `ChainFetch` (`SEND_ERROR_ACTOR_STOPPED` at the
CLI; see `CHAINFETCH_STAGING_FINDING.md`). A full pong round-trip is
demonstrable with the same uncommitted deferred-verification bypass.

## Implementation order

1. **Skeleton:** settings/build/gradle.properties + `Bindings.java` +
   `X509ComponentHost`; first `./gradlew compileJava` proves the bindgen
   processor runs and reveals the generated `result`-error shape and variant
   accessors (adjust `E2E` design accordingly).
2. **`E2E` driver:** websocket + driver thread + drain loop + sleep/timer
   completion; smoke against the component with a local echo-less run
   (create → open → expect exactly one `Send` ClientHello — a Java port of
   `scripts/wit/test.mjs`'s golden case, as a JUnit test next to the sample).
3. **Dispatch path:** protobuf wiring + handler + `complete`.
4. **Staging run + README**; document the ChainFetch caveat.

## Risks / open questions

- **Typewire 0.0.1 maturity** (pre-1.0, renamed from endive-cm days ago):
  the ban-wit typewire-status notes are the tracker; the remote-config Java
  host proves the exact load pattern works for a wasip2 component with our
  dependency shape, and our world is strictly simpler (one export, no
  resources, no async).
- **`result` error surfacing in generated Java** (thrown vs returned) —
  resolved by inspection after step 1.
- **JDK websocket binary framing**: `onText(ByteBuffer, last)` fragment
  assembly is manual; low risk, just bookkeeping.
- **Interpreter performance**: Endive's default path interprets the core
  module. Fine for an e2e sample; the crypto (ring) is inside the wasm — a
  staging handshake does ECDSA verification per dispatch, which the
  interpreter handles (the ban-wit conformance suite exercises full TUF
  verification through the same path).
- **Java 21 / Gradle availability** on the reviewer's machine — the README
  should document the toolchain requirements; consider committing the Gradle
  wrapper for reproducibility.
- The **staging `ChainFetch` reset** affects this identically to every other
  wasm target; nothing Java-specific.
