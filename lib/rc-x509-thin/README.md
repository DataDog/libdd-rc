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
| `webpki-ffi/capi/` | `ddrc-webpki-capi`: the C entry point `ddrc_webpki_verify` (`include/ddrc_webpki.h`), a static library for iOS. |
| `webpki-ffi/jni/` | `ddrc-webpki-jni`: the JNI entry point (`RustVerifier.nativeVerify`) for Android, the R8 rules (`consumer-rules.pro`) and a host JVM test. |
| `../rc-x509-thin-diff/` | A member of the libdd-rc workspace: the differential tests of option A against `rc_x509_trust::TrustStore::verify`, and the C entry point tests. |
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

## Entry points

Both entry points take the same inputs as `ddrc_webpki::verify` and return a
`Kind` number (0 is accepted). The host checks each signature through a
callback: ECDSA P-256 with SHA-256, an uncompressed SEC1 key and an ASN.1 DER
signature.

- C: `ddrc_webpki_verify` in `webpki-ffi/capi/include/ddrc_webpki.h`.
- JNI: `static native int nativeVerify(byte[] roots, byte[] certs, byte[] host,
  long nowUnixSeconds, byte[] payload, byte[] envelope)` and the Java callback
  `static boolean p256Verify(byte[], byte[], byte[])` in
  `com.datadog.android.flags.internal.signing.RustVerifier`.

### Result codes

`ddrc_webpki::verify`, `ddrc_webpki_verify` and `nativeVerify` return one of
these values. The values do not change. 0 is the only accept. The SDKs map
each value to their FFE reason and rule code.

| Value | Name (`DDRC_WEBPKI_*`) | Meaning | Where it comes from |
| ---: | --- | --- | --- |
| 0 | `ACCEPTED` | The payload signature is valid, and the chain is valid for the hostname. | All checks pass. |
| 1 | `MALFORMED_ENVELOPE` | The envelope is not a valid `DetachedSignature`: a protobuf error, a signature of 0 or more than 120 bytes, or a `cert_id` that is not 16 to 64 bytes. | Envelope decode. |
| 2 | `MISSING_LEAF_CERT` | No certificate in `certs` has the SKI `cert_id`. A leaf that does not load (bad DER, no SKI or AKI) gives this value too. | Leaf lookup. |
| 3 | `CHAIN_BUILD` | The AKI-to-SKI walk does not reach a trusted root: an issuer is not in `certs` or does not load, or the path has more than 6 intermediates. | Chain walk. |
| 4 | `CERT_MALFORMED` | A certificate on the path has bad DER, a bad time, a bad extension value, a duplicate extension, an empty EKU, a bad name constraint, or a signature algorithm that is not the same in the TBS and the outer certificate. | webpki. |
| 5 | `CERT_SIGNATURE_INVALID` | A certificate signature on the path is not valid for the issuer key. | webpki, through the host callback. |
| 6 | `SIGNER_IS_CA` | The leaf is a CA certificate. | webpki. |
| 7 | `INTERMEDIATE_NOT_CA` | An intermediate is not a CA certificate. | webpki. |
| 8 | `CERT_EXPIRED` | `now` is after notAfter of a certificate on the path. | webpki. |
| 9 | `CERT_FUTURE_VALIDITY` | `now` is before notBefore of a certificate on the path. | webpki. |
| 10 | `LEAF_NAME_MISMATCH` | The hostname is not in the leaf SAN. | webpki `verify_is_valid_for_subject_name`. |
| 11 | `CHAIN_NAME_CONSTRAINT` | A name of a certificate breaks the name constraints of an issuer. | webpki. |
| 12 | `PATH_LEN` | A pathLenConstraint is broken. | webpki. |
| 13 | `REQUIRED_EKU` | A certificate on the path has an EKU without codeSigning. | webpki (`KeyUsage::required_if_present`). |
| 14 | `CHAIN_BUILDING_MISMATCH` | The certificates of the walk do not chain by name and signature (webpki `UnknownIssuer`). | webpki. |
| 15 | `UNSUPPORTED` | A feature that the verifier does not support: a signature algorithm that is not in the given set (mobile: only ECDSA P-256 with SHA-256), an unknown critical extension, a certificate version other than 3, or an unsupported name type. | webpki. |
| 16 | `CHAIN_WALK_LIMITS` | A webpki budget is used up: signature checks, path build calls, path depth or name-constraint comparisons. | webpki. |
| 17 | `SIGNATURE` | The payload signature is not valid for the leaf key. | Host callback. |
| 18 | `INVALID_ARGUMENT` | A bad argument at the entry point: a NULL pointer with a nonzero length, a NULL Java array, or a clock outside 0 to 253,402,300,799 s. | Entry point. |
| 19 | `SETUP_ROOT_REJECTED` | A trusted root does not load, or webpki cannot use it as a trust anchor. A root needs an SKI. Its AKI can be absent (see below). | Setup. |
| 20 | `SETUP_HOSTNAME` | The hostname is not a valid DNS name or IP address. | Setup. |
| 21 | `INTERNAL_ERROR` | The verifier panicked. The panic does not cross the entry point. | Entry point (panic boundary). |
| 22 | `CALLBACK_MISSING` | The C callback is NULL, or the Java method `p256Verify` is not found (for example, R8 removed it). | Entry point. |

**One difference from libdd-rc on purpose:** a trusted root without an
authorityKeyIdentifier is accepted (RFC 5280 4.2.1.1 lets a self-signed root
omit it, and webpki accepts it). libdd-rc rejects such a root, because
`rc-crypto` `Certificate` needs an AKI. Every certificate below the root still
needs an SKI and an AKI, as in libdd-rc. The hand port (`ddrc-thin::verify`)
keeps the libdd-rc rule. `tests/root_without_aki.rs` checks this difference.

The order of the checks is: entry point arguments, setup, envelope, leaf,
chain walk, webpki chain rules, hostname, payload signature. The first check
that fails gives the value. Values 18, 21 and 22 come only from the entry
points. The Rust API `ddrc_webpki::verify` does not return them.

Rules at the boundary:

- A NULL pointer with a nonzero length, a NULL Java array, or a clock outside
  0 to 253,402,300,799 (for example a clock in milliseconds) gives
  `INVALID_ARGUMENT` (18).
- A NULL C callback, or a Java `p256Verify` that R8 removed, gives
  `CALLBACK_MISSING` (22). `consumer-rules.pro` keeps both Java methods.
- A panic in the verifier gives `INTERNAL_ERROR` (21). The panic does not
  cross the boundary (`std::panic::catch_unwind`).
- JNI: `jvalue` is an 8-byte union, with a compile-time size check, so the
  callback arguments are correct on 32-bit ABIs. After a failed JNI
  allocation the code makes no more JNI calls.

The panic boundary needs `std` and `panic = "unwind"`. This is its size cost
on the x86_64 host (profile `release-small`):

| Build | `.so` | `.so` after `gzip -9` |
| --- | ---: | ---: |
| `webpki-ffi/jni`, `std`, panic boundary | 377,800 B | 184,595 B |
| `size/webpki`, `no_std`, a panic aborts | 51,696 B | 26,841 B |

The `std` backtrace code is about 178 KB of the difference. A nightly
`-Zbuild-std` build without the `backtrace` feature removes it. This was not
measured, because the standard library sources need crates that are not in
the local cargo cache. A panic is reachable: an LTO build keeps the panic
handler, because of `unwrap` and index checks in webpki and in `ddrc-thin`.

## Tests in this repository

`lib/rc-x509-thin-diff` is a member of the libdd-rc workspace, so the
`rust.yml` jobs build, lint and test it.

- `tests/differential.rs`: chains from `rc-x509-test-helpers` with every chain
  mutator, the EKU, name-constraint and leaf SAN scenarios, wrong payloads,
  envelope lengths and bytes, and the prost edge cases. Each case must have the
  `TrustStore::verify` verdict through `ddrc_webpki::verify` and through
  `ddrc_webpki_verify`, and also the same stage, except for random hostnames.
- `tests/capi.rs`: argument checks, the callback count, a callback that
  accepts every signature (it must not accept a broken chain), and the header
  values.
- `webpki-ffi`: a unit test of the panic boundary in each crate.
- `webpki-ffi/jni/tests/run-jvm.sh`: the JNI entry point on a host JVM, with
  `java.security` as the callback.

Five mutants of `ddrc-webpki` fail these tests: no hostname check, a wrong
EKU OID, 7 intermediates, no payload signature check, and no prost depth
limit.

## What is not done

- A cargo-fuzz target: it is not done.
- CI for the other crates: the root `Cargo.toml` excludes this directory, so
  CI builds only the crates that `rc-x509-thin-diff` uses (`core`, `webpki`,
  `webpki-ffi/capi`). No CI job builds `webpki-ffi/jni` or runs
  `run-jvm.sh`, and no job builds for Android or iOS.
- Load-layer differences: `cert::parse` causes the 2 fuzz rejects and the 33
  error-kind differences.
- Protobuf depth: the envelope decode uses the prost limit 100, as a
  standalone `DetachedSignature` decode. A production client decodes the
  envelope inside `ServerToClient`, where the limit is 98.
- Size: the CRL code (7.3 KB) and the checks in `cert::parse` that webpki
  repeats.
- Mobile entry points: `jni/` and `capi/` call the hand port. They do not
  call option A yet.
