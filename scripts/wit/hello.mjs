// W0 spike: load the transpiled rc-x509 component (jco output instantiates
// itself, pulling out/rcx509.core.wasm relative to import.meta.url) and call
// `create` through the exported datadog:x509/client@0.1.0 interface.
import * as rcx509 from "./out/rcx509.js";

const client = rcx509.client ?? rcx509["datadog:x509/client@0.1.0"];
if (!client) throw new Error(`no client export; got ${Object.keys(rcx509).join(", ")}`);

const handle = client.create({
  appName: "rc-x509-wit-spike",
  appVersion: "0.1.0",
});
console.log(`create() -> handle ${handle}`);
if (handle !== 1) throw new Error(`expected handle 1, got ${handle}`);
console.log("W0 PASS");
