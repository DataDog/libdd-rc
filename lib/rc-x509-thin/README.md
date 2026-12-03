# rc-x509-thin: a no_std verify core for `TrustStore::verify`

Status: prototype. It is not ready to merge. See [What is not done](#what-is-not-done).

This directory has two verify cores with the same API scope. Use `ddrc-webpki`
(option A). `ddrc-thin` (the hand port) is here for comparison, and option A
uses some of its modules.

## What the core does

`ddrc_webpki::verify` verifies a Remote Config detached signature over a
payload. It gives the same accept or reject verdict as libdd-rc commit
`15f78ce`, in the same order:

1. Setup: each trusted root must load, and the hostname must be a valid
   `ServerName` (DNS name or IP address).
2. Envelope: the `DetachedSignature` protobuf, with the prost decode rules.
   The signature must be 1 to 120 bytes, and `cert_id` 16 to 64 bytes
   (`rc-x509-client` `Active::handle_dispatch`).
3. Leaf: the certificate whose SKI is `cert_id`.
4. Chain: the AKI-to-SKI walk to a trusted root, with at most 6
   intermediates (`rc-x509-trust` `build_unverified_chain_for`).
5. Chain rules: webpki `EndEntityCert::verify_for_usage` (EKU codeSigning if
   present) and `verify_is_valid_for_subject_name`. These are the same calls
   with the same arguments as `rc-x509-trust` `verify_chain`.
6. Payload: ECDSA P-256 with SHA-256 over the payload, with the leaf key.

The API scope is `TrustStore::verify` only. The core does not fetch, store or
rotate certificates. It does not do the RC client state machine.

## How the crypto goes in

The core does no crypto. The caller gives it:

- `algs: &[&dyn SignatureVerificationAlgorithm]`: the certificate signature
  algorithms. This is the rustls-pki-types trait that webpki uses. A mobile
  build gives one implementation, ECDSA P-256 with SHA-256, that calls the
  platform crypto. webpki rejects a chain that uses another algorithm.
- `payload_ok: &mut dyn FnMut(key, message, signature) -> bool`: the payload
  signature check.
- The certificates, through the `CertSource` trait of `ddrc-thin`, and the
  clock as Unix seconds.

`size/webpki/src/lib.rs` shows a C callback that implements both.
`webpki-adapter/` uses the webpki aws-lc-rs algorithms, which are the
algorithms of libdd-rc.

## Why the core does not need rc-crypto

libdd-rc loads certificates with `rc-crypto` (x509-parser and aws-lc-rs).
These crates are not `no_std`, and most of the size of a full libdd-rc
build comes from them. The core does not use them:

- webpki 0.103 and rustls-pki-types are `no_std`. `verify_for_usage` does
  not need the `alloc` feature.
- The certificate load rules that libdd-rc takes from x509-parser (SKI, AKI,
  serial, validity range) come from `ddrc-thin` `cert::parse`.
- The crypto comes from the caller (see above).

RSA in webpki needs `alloc`. The mobile builds do not use RSA.

## Layout

| Path | Content |
| --- | --- |
| `webpki/` | `ddrc-webpki`, option A. `no_std`, no `alloc`. |
| `core/` | `ddrc-thin`, the hand port. Option A uses its envelope decode, `cert::parse`, `CertSource` and `Kind`. |
| `size/` | Two `cdylib` crates with the same C entry point and callback, one on each core. They measure the size in the same way. Own workspace. |
| `webpki-adapter/` | The `diff-run` adapter for option A (host only). Own workspace, because it turns on the webpki `aws-lc-rs` and `alloc` features. |
| `adapter/`, `jni/`, `capi/` | The `diff-run` adapter and the Android and iOS entry points of the hand port. |

## Test results

The tests use the rc-detached corpus. It is not in this repository:

- Corpus: ffe-system-test-data `response-signing/rc-detached`, commit `85fba72`, 1,442 cases.
- Harness: `ci/rc-detached-vectors` `diff-run`, with the libdd-rc `15f78ce` adapter as ground truth.
- Probes: 11 inputs made for the review with the harness PKI builder. The
  generator and the inputs are not published yet, and they are not in the
  corpus.

A verdict difference is a different accept or reject. An error-kind
difference is a different reason for the same reject.

| Check | Option A | Hand port, with the review fixes |
| --- | --- | --- |
| Corpus, verdict / error-kind differences | 0 / 33 | 0 / 33 |
| Fuzz, 60,000 inputs, seed 1 | 0 verdict differences | 0 verdict differences |
| Fuzz, 60,000 inputs, seed 2 | 2 wrong rejects | 2 wrong rejects (the same inputs) |
| Probes | 11 of 11 match libdd-rc | 9 of 11: the K5 chain is rejected, and the K8 root is accepted |

The two builds have the same 33 error-kind differences and the same 2 fuzz
rejects. They come from `cert::parse`, which both builds use. The chain
rules are not the cause.

## Size

Measured on 2026-12-03 with the `size/` crates: target
`aarch64-unknown-linux-gnu`, stable Rust 1.97.0, profile `release-small`
(`opt-level = "z"`, fat LTO, one codegen unit, `panic = "abort"`, symbols
stripped), `-Cforce-unwind-tables=no`, linked with rust-lld.

| Core | `.so` | `.so` after `gzip -9` |
| --- | ---: | ---: |
| Option A (`ddrc-webpki`) | 42,800 B | 25,596 B |
| Hand port (`ddrc-thin`) | 15,528 B | 9,344 B |

Notes:

- Option A is larger because of webpki. In the x86_64 host build of option
  A, webpki is 25.6 KB of the code. Of this, `RevocationOptions::check` (the
  CRL check) is 7.3 KB, and the core never uses it. `cert::parse` is 4.4 KB
  and repeats some webpki checks.
- Not measured: nightly `-Zbuild-std` with `panic=immediate-abort`, because
  the standard library sources need 22 crates that are not in the local
  cache. In an earlier size study this changed the Android size by 0.9 KiB.
- Not measured: Android and iOS. The build host has no NDK and no Xcode. The
  hand port on Android arm64 was 15,208 B (9,304 B gzip), close to its
  aarch64 Linux size above.
- Estimate, not measured: option A adds about +30 KiB to an Android download
  and about +28 KiB to an iOS IPA. The hand port measured +16.3 to 17.2 KiB
  and +14.4 to 14.5 KiB. The smallest full libdd-rc build measured +379 KiB
  and +434 KiB.

## Build and test

Run these commands in `lib/rc-x509-thin`. The repository pins Rust 1.97.1.

```bash
# Option A.
cargo build --release -p ddrc-webpki

# The hand port and its core group test (20 cases from the corpus).
THIN_FIXTURES_DIR=<ffe-system-test-data>/response-signing/rc-detached \
  cargo test --release -p ddrc-thin

# Size: install the target, then build the two size crates.
rustup target add aarch64-unknown-linux-gnu
cd size
PATH="$(dirname "$(find "$(rustc --print sysroot)" -name rust-lld | head -1)"):$PATH" \
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=rust-lld \
RUSTFLAGS="-Clinker-flavor=ld.lld -Cforce-unwind-tables=no" \
  cargo build --profile release-small --target aarch64-unknown-linux-gnu
cd ..

# Parity: build the option A adapter, then run diff-run in ffe-system-test-data.
(cd webpki-adapter && cargo build --release)
```

```bash
# In ffe-system-test-data:
T=ci/rc-detached-vectors/target/release
A=<this directory>/webpki-adapter/target/release/webpki-adapter
cargo build --release --manifest-path ci/rc-detached-vectors/Cargo.toml --bin diff-run --bin adapter-libdd-rc
$T/diff-run corpus response-signing/rc-detached \
  --adapter "libdd-rc=$T/adapter-libdd-rc" \
  --adapter "optA=$A" --adapter "optA-p256=$A --p256-only" --profile optA-p256=mobile-p256
$T/diff-run fuzz response-signing/rc-detached --iterations 60000 --seed 2 --adapter "optA=$A"
```

Build each crate with `-p`, or in its own directory. A plain
`cargo build --release` in this directory also builds `adapter/`, and Cargo
then turns on the `all-algs` and `ip-hosts` features of `ddrc-thin` for every
crate.

## What is not done

- In-repository tests: option A has no test in this repository. The parity
  evidence is in ffe-system-test-data. A differential test against
  `rc_x509_trust::TrustStore::verify` and a cargo-fuzz target are needed.
- CI: the root `Cargo.toml` excludes this directory, so no CI job builds or
  tests it. The `ddrc-thin` files have no license header, and `cargo fmt`
  and `cargo clippy -D warnings` fail on them.
- Load-layer differences: `cert::parse` causes the 2 fuzz rejects and the 33
  error-kind differences.
- Protobuf depth: the envelope decode uses the prost limit 100, as a
  standalone `DetachedSignature` decode. A production client decodes the
  envelope inside `ServerToClient`, where the limit is 98.
- Size: the CRL code (7.3 KB) and the checks in `cert::parse` that webpki
  repeats.
- Mobile entry points: `jni/` and `capi/` call the hand port. They do not
  call option A yet.
