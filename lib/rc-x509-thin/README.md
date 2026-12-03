# ddrc-thin: a no_std verify core for `TrustStore::verify`

Status: spike. This crate is not part of the libdd-rc workspace and is not
for release.

## What the core does

`ddrc-thin` verifies a Remote Config detached signature. It does the same
checks as libdd-rc commit `15f78ce`:

- `rc_x509_trust::TrustStore::verify`: the leaf lookup by SKI, the AKI-to-SKI
  chain to a trusted root, the webpki 0.103 chain rules, the codeSigning EKU
  rule and the DNS SAN pin.
- The envelope checks of `rc-x509-client` `Active::handle_dispatch`: the
  `DetachedSignature` protobuf rules of prost and the signature length.
- The payload signature: ECDSA P-256 with SHA-256, ASN.1 DER.

The API scope is `TrustStore::verify` only. The core does not fetch, store
or rotate certificates. It does not do the RC client state machine.

## Properties

- `#![no_std]`. The core does not allocate. It has no dependencies.
- The core has no `unsafe` code and no platform code.
- The core has 1,410 lines of Rust (`core/src`).
- The release build has no `core::fmt` symbols and no allocator symbols.

## How the crypto goes in

The caller gives the crypto through the `Crypto` trait:

```rust
pub trait Crypto {
    fn verify(&mut self, alg: Algorithm, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool;
    fn p256_only(&self) -> bool { false }
}
```

The core parses the DER and selects the algorithm. The `Crypto`
implementation does the math and the key checks. The caller also gives the
certificates through the `CertSource` trait, and the clock as Unix seconds.

The implementations in this tree:

| Crate | Crypto |
| --- | --- |
| `adapter` | aws-lc-rs, the crypto of libdd-rc. Host only. |
| `jni` | A callback into `java.security` (Android). |
| `capi` | A C function pointer, `ddthin_verify_fn` (iOS: CryptoKit). |
| `core/tests` | The RustCrypto `p256` crate. Test only. |

## Why the core does not need rc-crypto

`rc-crypto` and its crypto providers are not `no_std`. This is the size of a
full libdd-rc build. webpki 0.103 is `no_std` and does not need `alloc` for
`verify_for_usage` (see `webpki/`, option A). The core does not call them. It does the
X.509 and DER rules itself and calls `Crypto::verify` for each signature.
Thus the core needs no crypto crate. The platform crypto is already in the
app.

## Features

- Default: ECDSA P-256 with SHA-256 only (the mobile builds).
- `all-algs`: the other algorithms of libdd-rc
  `ALLOWED_SIGNATURE_ALGORITHMS`.
- `ip-hosts`: IP address hostnames and iPAddress name constraints.

## Test results

The test corpus is ffe-system-test-data `response-signing/rc-detached`,
commit `85fba72` (1,442 cases). The harness is `ci/rc-detached-vectors`
`diff-run`, with libdd-rc `15f78ce` as ground truth.

| Build | Profile | Corpus: verdict / error-kind differences | Fuzz, 60,000 inputs, seed 1 |
| --- | --- | ---: | ---: |
| `thin-adapter` (`all-algs`, `ip-hosts`) | `libdd-rc` | 0 / 33 | 0 / 1,965 |
| `thin-adapter --p256-only` | `mobile-p256` | 0 / 33 | 0 / 1,965 |
| mobile build (`--no-default-features`) | `mobile-p256` | 0 / 169 | 0 / 2,651 |

The verdict (accept or reject) is the same as libdd-rc for all inputs. An
error-kind difference is a different reject reason for the same reject. The
mobile build has more of them, because it rejects IP address hostnames as
`Setup:Hostname`. The core group (`vectors.json`, 20 cases) passes with and
without the features.

## Size

These are the results of the 2026-12-01 size study (Rust 1.97.1, NDK 28.2,
arm64):

- Android `libddthin.so`: 15,208 B (9,304 B gzip). `.text`: 11,172 B.
- App delta, with the Kotlin or Swift wrapper and the platform crypto calls:
  +16.3 to 17.2 KiB Android download, +14.4 to 14.5 KiB iOS IPA.
- For comparison, the smallest full libdd-rc build is +379 KiB (Android) and
  +434 KiB (iOS).

The device sizes were not measured again for this tree. The build host has
no Android NDK and no Xcode. On the host (x86_64 Linux, Rust 1.97.0,
`release-small`), the JNI `.so` is 22,264 B (11,506 B gzip).

## Build and test

```bash
cargo build --release
THIN_FIXTURES_DIR=<ffe-system-test-data>/response-signing/rc-detached \
  cargo test --release -p ddrc-thin
cargo build --release -p ddrc-thin-adapter
```
