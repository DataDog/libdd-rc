// Copyright 2026-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

// W1 golden test for the rc-x509 Component-Model artifact, mirroring the
// wasm-bindgen golden tests (lib/rc-x509-wasm/tests/web.rs):
//
//  1. create -> handle 1
//  2. frame before open -> protocol error (lifecycle contract)
//  3. open -> the guest emits exactly one send event carrying a
//     protobuf-valid ClientHello with the app name and version
//  4. connection-id -> none (no handshake completed)
//  5. closed + shutdown -> clean
//
// No staging dependency: the mock host drives the inverted protocol only
// until the ClientHello, which the wasm-bindgen tests also stop at (the
// handshake needs signed server frames).

import path from "node:path";
import { fileURLToPath } from "node:url";
import protobuf from "protobufjs";
import * as rcx509 from "./out/rcx509.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PROTOS = path.resolve(HERE, "../../../lib/rc-x509-proto/protos");
const APP_NAME = "rc-x509-wit-test";
const APP_VERSION = "0.1.0";

// Decode the ClientToServer wire type for assertions (same resolver
// approach as scripts/e2e).
import fs from "node:fs";
const root = new protobuf.Root();
const defaultResolvePath = root.resolvePath;
root.resolvePath = (origin, target) => {
  if (target.startsWith("rc/")) return path.join(PROTOS, target);
  if (target.startsWith("google/protobuf/")) {
    const bundled = path.join(HERE, "node_modules/protobufjs", target);
    if (fs.existsSync(bundled)) return bundled;
  }
  return defaultResolvePath.call(root, origin, target);
};
await root.load(path.join(PROTOS, "rc/x509/protocol/v1/protocol.proto"), { recursive: true });
const ClientToServerWire = root.lookupType("rc.x509.protocol.v1.ClientToServer");

const client = rcx509.client ?? rcx509["datadog:x509/client@0.1.0"];
if (!client) throw new Error(`no client export; got ${Object.keys(rcx509).join(", ")}`);

const failures = [];
function expect(condition, detail) {
  if (!condition) failures.push(detail);
}
// wit result<_, x509-error>: the jco bindings throw error arms as
// ComponentError with the payload on `.payload` ({ tag, val } for
// variants).
function toError(call) {
  try {
    call();
    return null;
  } catch (e) {
    return e?.payload ?? { tag: "unknown", val: String(e) };
  }
}

// 1. create
const handle = client.create({ appName: APP_NAME, appVersion: APP_VERSION });
expect(handle === 1, `create: expected handle 1, got ${handle}`);

// 2. frame without a session is a protocol error
const frameErr = toError(() => client.frame(handle, new Uint8Array([0])));
expect(
  frameErr?.tag === "protocol",
  `frame before open: expected protocol error, got ${JSON.stringify(frameErr)}`,
);

// 3. open: expect one send event carrying the ClientHello
expect(client.open(handle, "config.example.com") === undefined, "open: unexpected error");

const events = client.events(handle);
const sends = events.filter((e) => e.tag === "send");
expect(sends.length === 1, `open: expected exactly one send event, got ${sends.length} of ${events.length}`);
if (sends.length >= 1) {
  const hello = ClientToServerWire.decode(sends[0].val);
  expect(
    hello.clientHello?.appName === APP_NAME,
    `hello: expected appName ${APP_NAME}, got ${JSON.stringify(hello.clientHello?.appName)}`,
  );
  expect(
    hello.clientHello?.appVersion === APP_VERSION,
    `hello: expected appVersion ${APP_VERSION}, got ${JSON.stringify(hello.clientHello?.appVersion)}`,
  );
  expect(
    hello.clientHello?.nonce?.length === 16,
    `hello: expected a 16-byte nonce, got ${hello.clientHello?.nonce?.length}`,
  );
}

// 4. no handshake completed: no connection id, no connected event
expect(
  client.connectionId(handle) === undefined || client.connectionId(handle) === null,
  `connection-id: expected none, got ${JSON.stringify(client.connectionId(handle))}`,
);
expect(
  !events.some((e) => e.tag === "connected"),
  "open: unexpected connected event before a handshake",
);

// 4b. garbage frames while connected are forwarded in-band: the decoding
// error goes to the client library, the session survives.
client.frame(handle, new Uint8Array([0xff, 0xff, 0xff]));
const afterGarbage = client.events(handle);
expect(Array.isArray(afterGarbage), "garbage frame: events still drain");

// 4c. an unknown completion id is ignored (not a protocol error)
client.complete(handle, 999, { tag: "timer" });

// 4d. reconnect cycle: open -> closed -> open emits a fresh ClientHello
expect(client.closed(handle) === undefined, "closed (before reconnect): unexpected error");
client.open(handle, "config.example.com");
const reconnectEvents = client.events(handle);
expect(
  reconnectEvents.filter((e) => e.tag === "send").length === 1,
  "reconnect: expected a fresh ClientHello send event",
);
expect(
  !reconnectEvents.some((e) => e.tag === "connected"),
  "reconnect: no connected event without a server ack",
);

// 5. session teardown + shutdown
expect(client.closed(handle) === undefined, "closed: unexpected error");
expect(client.shutdown(handle) === undefined, "shutdown: unexpected error");
const afterShutdown = toError(() => client.events(handle));
expect(
  afterShutdown?.tag === "invalid-handle",
  `events after shutdown: expected invalid-handle, got ${JSON.stringify(afterShutdown)}`,
);

for (const line of failures) console.error(`FAIL ${line}`);
if (failures.length === 0) console.log("component golden PASS");
else process.exitCode = 1;
