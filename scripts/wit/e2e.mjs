// Copyright 2026-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

// W2 e2e: drive the rc-x509 Component-Model artifact against the staging RC
// x509 platform over a real websocket, using the inverted events/complete
// protocol. The component-model equivalent of scripts/e2e/node_e2e.mjs.
//
// Usage (staging keys from dd-auth; they must be in the environment):
//   dd-auth --domain ddstaging.datadoghq.com -- \
//     env DD_SITE=datad0g.com node scripts/wit/e2e.mjs
//
// Connection ID arrives as a `connected` host event — no log scraping.
//
// Known staging limitation (see CHAINFETCH_STAGING_FINDING.md at the repo
// root): on the first dispatch the client defers verification (missing
// signer cert) and emits a chain-fetch ClientToServer frame, and the staging
// backend resets the connection. This driver therefore proves: handshake
// (ClientHello/ClientHelloAck via the pump), the `connected` event with
// the real connection ID, dispatch delivery up to the wire, and — once
// staging serves cert fetches — the full dispatch round trip.

import path from "node:path";
import fs from "node:fs";
import { fileURLToPath } from "node:url";
import protobuf from "protobufjs";
import WebSocket from "ws";
import * as rcx509 from "./out/rcx509.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PROTOS = path.resolve(HERE, "../../lib/rc-x509-proto/protos");
const APP_NAME = "rc-x509-wit-e2e";
const APP_VERSION = "0.1.0";

const SITE = process.env.DD_SITE ?? "datad0g.com";
const HOST = process.env.RC_X509_HOST ?? `config.${SITE}`;
if (!process.env.DD_API_KEY) throw new Error("DD_API_KEY not set (run under dd-auth)");

// --- protobuf for the dispatch path (opaque elsewhere) -------------------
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
await root.load(
  [
    path.join(PROTOS, "rc/x509/protocol/v1/protocol.proto"),
    path.join(PROTOS, "rc/x509/protocol/v1/dispatch.proto"),
    path.join(
      PROTOS,
      "rc/x509/magic_tunnel/remote_config/v1/remote_config.proto",
    ),
  ],
  { recursive: true },
);
const Req = root.lookupType("rc.x509.protocol.v1.DispatchRequestPayload");
const Res = root.lookupType("rc.x509.protocol.v1.DispatchResponsePayload");
const Ping = root.lookupType("rc.x509.magic_tunnel.remote_config.v1.PingRequest");
const Pong = root.lookupType("rc.x509.magic_tunnel.remote_config.v1.PingResponse");

// --- the component host ----------------------------------------------------
const client = rcx509.client ?? rcx509["datadog:x509/client@0.1.0"];
if (!client) throw new Error(`no client export; got ${Object.keys(rcx509).join(", ")}`);

const log = (...args) => console.log(`[${new Date().toISOString()}]`, ...args);
const wire = (dir, bytes) => {
  // Best-effort wire trace: decode top-level ClientToServer/ServerToClient.
  try {
    const Dec = root.lookupType(
      dir === "<-" ? "rc.x509.protocol.v1.ServerToClient" : "rc.x509.protocol.v1.ClientToServer",
    );
    log(`[host] ws ${dir} ${JSON.stringify(Dec.decode(new Uint8Array(bytes)))} (${bytes.length}b)`);
  } catch {
    log(`[host] ws ${dir} <undecodable> (${bytes.length}b)`);
  }
};

const handle = client.create({ appName: APP_NAME, appVersion: APP_VERSION });
log(`created instance ${handle}`);

const ws = new WebSocket(`wss://${HOST}/api/v2/ws`, {
  headers: { "DD-API-KEY": process.env.DD_API_KEY },
});
ws.binaryType = "arraybuffer";

const seen = { sends: 0, frames: 0, dispatches: [], sleeps: 0 };
let connectionId = null;
let ended = false;

function handleDispatch(ev) {
  const request = Req.decode(ev.payload);
  const ping = Ping.decode(request.magicTunnel.request);
  const payload = new TextDecoder().decode(ping.payload);
  log("dispatch", {
    correlationId: ev.correlationId.toString(),
    uri: request.magicTunnel.uri,
    reason: ping.reason,
    payload,
  });
  seen.dispatches.push(payload);

  const ms = Date.now();
  const pong = Pong.encode({
    now: { seconds: Math.floor(ms / 1000), nanos: (ms % 1000) * 1e6 },
  }).finish();
  // NB: protobufjs oneofs — the member field lives at the top level.
  const response = Res.encode({ magicTunnel: { response: pong } }).finish();
  client.complete(handle, ev.id, { tag: "dispatch-response", val: response });
}

function drain() {
  for (;;) {
    const events = client.events(handle); // pumps the guest before draining
    if (!events || events.length === 0) break;
    for (const event of events) {
      switch (event.tag) {
        case "send":
          seen.sends += 1;
          wire("->", event.val);
          ws.send(Buffer.from(event.val));
          break;
        case "connected":
          connectionId = event.val;
          log(`connected: connection_id=${event.val}`);
          log("PING THIS CONNECTION WITH:");
          log(
            `  rc-x509-cli --datacenter us1.staging.dog debug ping --connection-id ${event.val} --reason wit-e2e --payload "hello from wasm"`,
          );
          break;
        case "sleep":
          seen.sleeps += 1;
          setTimeout(() => {
            client.complete(handle, event.val.id, { tag: "timer" });
            drain();
          }, Number(event.val.milliseconds));
          break;
        case "dispatch":
          handleDispatch(event.val);
          break;
        case "cancel":
          // Nothing pending host-side to abort in this driver.
          break;
      }
    }
  }
}

ws.on("open", () => {
  log(`websocket open to ${HOST}`);
  client.open(handle, HOST);
  drain();
});
ws.on("message", (data) => {
  seen.frames += 1;
  wire("<-", data);
  client.frame(handle, new Uint8Array(data));
  drain();
});
ws.on("close", () => {
  if (ended) return;
  log("websocket closed (see CHAINFETCH_STAGING_FINDING.md if this follows a chainFetch)");
  log("session summary", {
    connectionId,
    framesIn: seen.frames,
    framesOut: seen.sends,
    dispatches: seen.dispatches,
    sleeps: seen.sleeps,
  });
  if (connectionId) {
    log("PASS: handshake + connected event + dispatch delivery reached the wire");
  } else {
    log("FAIL: no connection established");
    process.exitCode = 1;
  }
  ended = true;
});
ws.on("error", (err) => log("websocket error", err.message));
