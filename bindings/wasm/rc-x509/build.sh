#!/usr/bin/env bash
# Build the datadog:x509/client Component-Model artifact (WIT path) and its
# Node host bindings. See WIT_MIGRATION_PLAN.md for the wider plan; this
# mirrors the libdatadog remote-config component POC's build (worktree
# ban-wit, bindings/wasm/remote-config-poc/scripts/build.mjs).
#
# Requirements:
#   - rustup target wasm32-wasip2 (for the pinned toolchain)
#   - LLVM clang + llvm-ar (wasm objects; E2E_LLVM_DIR overrides the
#     homebrew default) — needed by the ring web crypto backend
#   - wasm-tools 1.258.0 (the import check is the gate, not a nicety)
#   - Node (jco transpiles the component; npx fetches jco 1.42.0 on demand)
#
# Notable finding carried over from the libdatadog spike: cargo-component is
# NOT required — wasm32-wasip2 emits a Component-Model binary directly.

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$HERE/../../.." && pwd)"
TARGET=wasm32-wasip2
JCO="npx -y @bytecodealliance/jco@1.42.0"

command -v wasm-tools >/dev/null 2>&1 || {
  echo "error: wasm-tools not found (need 1.258.0)" >&2
  exit 1
}

# A wasm-capable ar is required (macOS: the system ar rejects wasm objects,
# producing an empty ring archive). On Linux the distribution llvm works via
# E2E_LLVM_DIR; on macOS the default is homebrew.
if [ "$(uname -s)" = "Darwin" ]; then
  LLVM_BIN="${E2E_LLVM_DIR:-/opt/homebrew/opt/llvm/bin}"
  if [ ! -x "$LLVM_BIN/llvm-ar" ]; then
    echo "error: $LLVM_BIN/llvm-ar not found — install homebrew llvm or set E2E_LLVM_DIR" >&2
    exit 1
  fi
else
  LLVM_BIN="${E2E_LLVM_DIR:-$(dirname "$(command -v llvm-ar || echo /usr/bin/llvm-ar)")}"
  if [ ! -x "$LLVM_BIN/llvm-ar" ] || [ ! -x "$LLVM_BIN/clang" ]; then
    echo "error: $LLVM_BIN/{llvm-ar,clang} not found — install clang+llvm or set E2E_LLVM_DIR" >&2
    exit 1
  fi
fi
export CC_wasm32_wasip2="$LLVM_BIN/clang"
export AR_wasm32_wasip2="$LLVM_BIN/llvm-ar"

echo "==> building rc-x509-wasm ($TARGET, component feature)"
(cd "$REPO_ROOT" && cargo build -p rc-x509-wasm --release --target "$TARGET" --features component)

component="$REPO_ROOT/target/$TARGET/release/rc_x509_wasm.wasm"

echo "==> import check (export datadog:x509/client@0.1.0; WASI-only imports)"
wit_dump="$(wasm-tools component wit "$component")"
printf '%s\n' "$wit_dump" | grep -qE '^  export datadog:x509/client@0\.1\.0;$' || {
  echo "error: component does not export datadog:x509/client@0.1.0" >&2
  exit 1
}
non_wasi="$(printf '%s\n' "$wit_dump" | grep -E '^  import ' | grep -v 'wasi:' || true)"
if [ -n "$non_wasi" ]; then
  echo "error: component imports non-WASI interfaces:$non_wasi" >&2
  exit 1
fi

echo "==> jco transpile (node host bindings)"
rm -rf "$HERE/out"
# shellcheck disable=SC2086
(cd "$HERE" && $JCO transpile "$component" -o out --name rcx509)

echo "==> npm install"
(cd "$HERE" && npm install --no-fund --no-audit)

echo "==> smoke"
node "$HERE/hello.mjs"

echo "==> artifacts + manifest"
ART="$HERE/artifacts"
mkdir -p "$ART"
cp "$component" "$ART/rc-x509.component.wasm"
python3 - "$component" "$ART" "$REPO_ROOT/lib/rc-x509-wasm" "$TARGET" <<'PYART'
import hashlib, json, subprocess, sys

component, art, crate, target = sys.argv[1:5]
component_bytes = open(component, "rb").read()

# The license list covers exactly the registry-sourced dependencies of the
# component feature set (mirrors the libdatadog remote-config build).
metadata = json.loads(subprocess.run(
    ["cargo", "metadata", "--locked", "--format-version", "1", "--features", "component"],
    capture_output=True, text=True, check=True, cwd=crate,
).stdout)
rows = ["name,version,license,repository"]
for pkg in sorted(
    (p for p in metadata["packages"] if p.get("source")),
    key=lambda p: (p["name"], p["version"]),
):
    rows.append(",".join(json.dumps(x or "") for x in
        [pkg["name"], pkg["version"], pkg.get("license"), pkg.get("repository")]))
open(f"{art}/LICENSE-3rdparty.csv", "w").write("\n".join(rows) + "\n")

manifest = {
    "world": "datadog:x509@0.1.0",
    "target": target,
    "sourceRev": subprocess.run(["git", "rev-parse", "HEAD"],
        capture_output=True, text=True, check=True, cwd=crate).stdout.strip(),
    "sha256": hashlib.sha256(component_bytes).hexdigest(),
    "bytes": len(component_bytes),
}
open(f"{art}/manifest.json", "w").write(json.dumps(manifest, indent=2) + "\n")
print(f"component {manifest['sha256']} ({manifest['bytes']} bytes)")
PYART

echo "==> done: $HERE/out/rcx509.js (artifacts: $ART)"
