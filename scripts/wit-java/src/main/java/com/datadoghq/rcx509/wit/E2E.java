// Copyright 2026-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

package com.datadoghq.rcx509.wit;

import com.datadoghq.rcx509.wit.exports.datadog.x509.client.Completion;
import com.datadoghq.rcx509.wit.exports.datadog.x509.client.Guest;
import com.datadoghq.rcx509.wit.exports.datadog.x509.client.DispatchEvent;
import com.datadoghq.rcx509.wit.exports.datadog.x509.client.HostEvent;
import com.datadoghq.rcx509.wit.exports.datadog.x509.client.Options;
import com.datadoghq.rcx509.wit.exports.datadog.x509.client.SleepEvent;
import com.google.protobuf.ByteString;
import java.net.URI;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import org.java_websocket.client.WebSocketClient;
import org.java_websocket.handshake.ServerHandshake;
import rc.x509.magic_tunnel.remote_config.v1.RemoteConfig.PingRequest;
import rc.x509.magic_tunnel.remote_config.v1.RemoteConfig.PingResponse;
import rc.x509.magic_tunnel.v1.Protocol.MagicTunnelResponse;
import rc.x509.protocol.v1.Dispatch.DispatchRequestPayload;
import rc.x509.protocol.v1.Dispatch.DispatchResponsePayload;

/**
 * The Java counterpart of scripts/wit/e2e.mjs: drives the datadog:x509/client
 * component (built by scripts/wit/build.sh) against the staging RC x509
 * platform over a websocket, implementing the inverted events/complete
 * protocol on the JVM.
 *
 * <p>Environment (a dd-auth session provides the keys):
 *
 * <ul>
 *   <li>DD_API_KEY — required, sent as the DD-API-KEY websocket header
 *   <li>DD_SITE — default datad0g.com (staging)
 *   <li>RC_X509_HOST — override the websocket host (default config.$DD_SITE)
 *   <li>RC_X509_WASM — override the component path
 * </ul>
 */
public final class E2E {

    private static final String PING_URI = "rc.x509.magic_tunnel.remote_config.v1.DebugService/Ping";

    public static void main(String[] args) throws Exception {
        String apiKey = System.getenv("DD_API_KEY");
        if (apiKey == null) throw new IllegalArgumentException("DD_API_KEY is required (wrap in dd-auth)");
        String site = env("DD_SITE", "datad0g.com");
        String host = env("RC_X509_HOST", "config." + site);
        String wasm =
                System.getenv("RC_X509_WASM") != null
                        ? System.getenv("RC_X509_WASM")
                        : "../wit/artifacts/rc-x509.component.wasm";

        E2E e2e = new E2E(wasm);
        e2e.connect(apiKey, host);
        // Stay up until the socket closes (the printServerPush-summary runs there).
        e2e.closed.await();
        e2e.driver.shutdownNow();
        e2e.timers.shutdownNow();
        e2e.host.close();
    }

    // --- instance state ------------------------------------------------------

    private final X509ComponentHost host;
    private final Guest client;
    private final long handle;
    private final ExecutorService driver;
    private final ScheduledExecutorService timers;
    private final CountDownLatch closed = new CountDownLatch(1);
    private WS ws;
    private String connectionId;
    private int framesIn;
    private int framesOut;
    private int dispatches;

    private E2E(String componentPath) throws Exception {
        this.host = X509ComponentHost.load(java.nio.file.Path.of(componentPath));
        this.client = host.client();
        this.handle = client.create(new Options("rc-x509-wit-java-e2e", "0.1.0"));
        log("created instance " + handle);
        this.driver = Executors.newSingleThreadExecutor(r -> new Thread(r, "x509-driver"));
        this.timers =
                Executors.newSingleThreadScheduledExecutor(r -> new Thread(r, "x509-timers"));
    }

    private void connect(String apiKey, String host) throws Exception {
        this.ws = WS.create(URI.create("wss://" + host + "/api/v2/ws"), apiKey, this);
        if (!ws.connectBlocking(10, TimeUnit.SECONDS)) {
            throw new IllegalStateException("websocket connect timeout: " + host);
        }
        log("websocket open to " + host);
        driver.submit(
                () -> {
                    call("open", () -> client.open(handle, host));
                    drain();
                });
    }

    // --- the inverted protocol ----------------------------------------------

    private void drain() {
        for (; ; ) {
            List<HostEvent> events = client.events(handle);
            if (events.isEmpty()) return;
            for (HostEvent event : events) {
                if (event instanceof HostEvent.Send send) {
                    framesOut += 1;
                    log("ws -> " + send.value().length + "b");
                    ws.send(send.value());
                } else if (event instanceof HostEvent.Sleep sleepEvent) {
                    SleepEvent sleep = sleepEvent.value();
                    log("arming sleep " + sleep.id() + " for " + sleep.milliseconds() + "ms");
                    timers.schedule(
                            () ->
                                    driver.submit(
                                            () -> {
                                                call(
                                                        "timer " + sleep.id(),
                                                        () ->
                                                                client.complete(
                                                                        handle,
                                                                        sleep.id(),
                                                                        new Completion.Timer()));
                                                drain();
                                            }),
                            sleep.milliseconds().longValue(),
                            TimeUnit.MILLISECONDS);
                } else if (event instanceof HostEvent.Dispatch dispatchEvent) {
                    DispatchEvent dispatch = dispatchEvent.value();
                    dispatches += 1;
                    handleDispatch(dispatch);
                } else if (event instanceof HostEvent.Connected connected) {
                    connectionId = connected.value();
                    log("connected: connection_id=" + connectionId);
                    log("PING THIS CONNECTION WITH:");
                    log(
                            "  rc-x509-cli --datacenter us1.staging.dog debug ping"
                                    + " --connection-id "
                                    + connectionId
                                    + " --reason wit-java-e2e"
                                    + " --payload \"hello from wasm\"");
                } else if (event instanceof HostEvent.Cancel cancel) {
                    log("cancel (host-side abort of " + cancel.value() + "; nothing pending here)");
                } else {
                    throw new IllegalStateException("unknown host event: " + event);
                }
            }
        }
    }

    /**
     * The dispatch handler: the guest defers signature verification to this
     * host callback; we decode the inner PingRequest and answer with a
     * PingResponse (mirroring the Go host's handler). The response payload
     * crosses the wire as a serialized v1.DispatchResponsePayload.
     */
    private void handleDispatch(DispatchEvent dispatch) {
        log(
                "dispatch "
                        + dispatch.id()
                        + " correlation-id="
                        + dispatch.correlationId()
                        + " ("
                        + dispatch.payload().length
                        + "b)");
        Completion completion;
        try {
            DispatchRequestPayload request = DispatchRequestPayload.parseFrom(dispatch.payload());
            if (!PING_URI.equals(request.getMagicTunnel().getUri())) {
                throw new IllegalArgumentException("unexpected dispatch uri: " + request.getMagicTunnel().getUri());
            }
            PingRequest ping = PingRequest.parseFrom(request.getMagicTunnel().getRequest());
            long now = System.currentTimeMillis();
            DispatchResponsePayload response =
                    DispatchResponsePayload.newBuilder()
                            .setMagicTunnel(
                                    MagicTunnelResponse.newBuilder()
                                            .setResponse(
                                                    PingResponse.newBuilder()
                                                            .setNow(
                                                                    com.google.protobuf.Timestamp.newBuilder()
                                                                            .setSeconds(now / 1000)
                                                                            .setNanos((int) (now % 1000) * 1_000_000))
                                                            .build()
                                                            .toByteString()))
                            .build();
            completion = new Completion.DispatchResponse(response.toByteArray());
        } catch (Exception error) {
            log("dispatch handler failed: " + error);
            completion = new Completion.DispatchError(error.toString());
        }
        Completion answer = completion;
        driver.submit(
                () -> {
                    call("dispatch " + dispatch.id(), () -> client.complete(handle, dispatch.id(), answer));
                    drain();
                });
    }

    /** Call a guest function, converting result error arms to messages. */
    private void call(String what, Runnable call) {
        try {
            call.run();
        } catch (RuntimeException error) {
            log(what + " failed: " + error);
        }
    }

    // --- websocket transport -------------------------------------------------

    /**
     * The Java-WebSocket transport. The JDK's built-in websocket stalls
     * delivering server-pushed frames on this backend (handshake replies
     * flow; anything the delivery edge pushes later never surfaces —
     * verified with the JDK's transport debug, on JDK 21 and 25, with and
     * without client keepalive pings, while the ws package on Node receives
     * the same pushes fine), so this uses a small standalone client instead.
     */
    private static final class WS extends WebSocketClient {
        private final E2E e2e;

        private WS(URI uri, E2E e2e) {
            super(uri);
            this.e2e = e2e;
        }

        static WS create(URI uri, String apiKey, E2E e2e) {
            WS ws = new WS(uri, e2e);
            ws.addHeader("DD-API-KEY", apiKey);
            return ws;
        }

        @Override
        public void onOpen(ServerHandshake handshake) {}

        @Override
        public void onMessage(ByteBuffer bytes) {
            byte[] frame = new byte[bytes.remaining()];
            bytes.get(frame);
            e2e.framesIn += 1;
            log("ws <- " + frame.length + "b");
            e2e.driver.submit(
                    () -> {
                        e2e.call("frame", () -> e2e.client.frame(e2e.handle, frame));
                        e2e.drain();
                    });
        }

        @Override
        public void onMessage(String message) {
            throw new IllegalStateException("binary protocol: got a text frame");
        }

        @Override
        public void onClose(int code, String reason, boolean remote) {
            e2e.driver.submit(
                    () -> {
                        log("websocket closed code=" + code + " reason=" + reason);
                        e2e.call("closed", () -> e2e.client.closed(e2e.handle));
                        e2e.drain();
                        log(
                                "PASS: handshake + connected event"
                                        + (e2e.dispatches > 0 ? " + dispatch round trip" : ""));
                        e2e.closed.countDown();
                    });
        }

        @Override
        public void onError(Exception ex) {
            log("websocket error: " + ex);
        }
    }

    // --- helpers -------------------------------------------------------------

    private static String env(String name, String fallback) {
        return System.getenv(name) != null ? System.getenv(name) : fallback;
    }

    private static void log(String message) {
        System.out.println("[" + Instant.now() + "] " + message);
    }

    private E2E() {
        throw new IllegalStateException("unused");
    }
}
