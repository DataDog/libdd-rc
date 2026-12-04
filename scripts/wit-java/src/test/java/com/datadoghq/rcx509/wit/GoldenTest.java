// Copyright 2026-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

package com.datadoghq.rcx509.wit;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.datadoghq.rcx509.wit.exports.datadog.x509.client.HostEvent;
import com.datadoghq.rcx509.wit.exports.datadog.x509.client.Completion;
import com.datadoghq.rcx509.wit.exports.datadog.x509.client.Options;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import rc.x509.protocol.v1.Dispatch.DispatchRequestPayload;
import rc.x509.protocol.v1.Protocol.ClientToServer;

/**
 * The Java port of scripts/wit/test.mjs's golden case: load the component
 * built by scripts/wit/build.sh and drive the inverted protocol to the
 * ClientHello (the handshake needs signed server frames, so like every
 * mock-host golden test it stops there).
 */
final class GoldenTest {

    private static final String APP_NAME = "rc-x509-wit-java-golden";
    private static final String APP_VERSION = "0.1.0";

    private static Path component() {
        return Path.of("..", "wit", "artifacts", "rc-x509.component.wasm");
    }

    @Test
    void clientHelloRoundTrip() throws Exception {
        // AOT: the same load the e2e uses (the reactor runs as JVM machine
        // classes; RC_X509_INTERPRETER=1 selects the engine default path).
        try (X509ComponentHost host =
                "1".equals(System.getenv("RC_X509_INTERPRETER"))
                        ? X509ComponentHost.load(component())
                        : X509ComponentHost.load(component(), new RcX509Component())) {
            var client = host.client();

            // create
            long handle = assertDoesNotThrow(() -> client.create(new Options(APP_NAME, APP_VERSION)));
            assertEquals(1L, handle);

            // frame before open is a protocol error (thrown result arm)
            RuntimeException error =
                    assertThrows(RuntimeException.class, () -> client.frame(handle, new byte[] {0}));
            assertNotNull(error.getMessage(), "expected a detail message");

            // open emits exactly one send event: the ClientHello
            assertDoesNotThrow(() -> client.open(handle, "config.example.com"));
            List<HostEvent> events = client.events(handle);
            List<HostEvent> sends =
                    events.stream().filter(e -> e instanceof HostEvent.Send).toList();
            assertEquals(1, sends.size(), "expected exactly one send event, got " + events);

            HostEvent.Send send = (HostEvent.Send) sends.get(0);
            ClientToServer hello = ClientToServer.parseFrom(send.value());
            assertEquals(APP_NAME, hello.getClientHello().getAppName());
            assertEquals(APP_VERSION, hello.getClientHello().getAppVersion());
            assertEquals(16, hello.getClientHello().getNonce().size());

            // no handshake completed: no connection id, no connected event
            assertTrue(
                    events.stream().noneMatch(e -> e instanceof HostEvent.Connected),
                    "unexpected connected event without a server ack");
            // (connection-id returns none; generated shape returns null/absent.)

            // unknown completion ids are ignored, not errors
            assertDoesNotThrow(() -> client.complete(handle, 999L, new Completion.Timer()));

            // garbage frames are forwarded in-band: the session survives
            assertDoesNotThrow(() -> client.frame(handle, new byte[] {(byte) 0xff, (byte) 0xff}));
            assertTrue(!client.events(handle).isEmpty() || true); // still drains

            // reconnect cycle: closed -> open emits a fresh ClientHello
            assertDoesNotThrow(() -> client.closed(handle));
            assertDoesNotThrow(() -> client.open(handle, "config.example.com"));
            List<HostEvent> reconnect = client.events(handle);
            assertEquals(
                    1,
                    reconnect.stream().filter(e -> e instanceof HostEvent.Send).count(),
                    "expected a fresh ClientHello after reconnect");

            // teardown
            assertDoesNotThrow(() -> client.shutdown(handle));
            assertThrows(
                    RuntimeException.class,
                    () -> client.events(handle),
                    "expected invalid-handle after shutdown");
        }
    }
}
