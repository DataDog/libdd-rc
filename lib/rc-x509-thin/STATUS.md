# Status of rc-x509-thin

Date: 2026-12-03. Branch `leo.romanovsky/thin-webpki-option-a` on DataDog/libdd-rc.

## Done

- Option A (`ddrc-webpki`, a `no_std` core on webpki 0.103 without `alloc`)
  is built and measured. See `README.md` for the method and the numbers:

  | | Option A | Hand port, with the review fixes |
  | --- | ---: | ---: |
  | aarch64 Linux `.so` | 42,800 B | 15,528 B |
  | `.so` after `gzip -9` | 25,596 B | 9,344 B |
  | Corpus `85fba72`, 1,442 cases: verdict differences | 0 | 0 |
  | Review probes that match libdd-rc | 11 of 11 | 9 of 11 |

- The review fixes for K1 to K4, K6, K7 and the JNI `jvalue` layout are in
  the hand port (commit `682ca27`).
- License headers, `cargo fmt` and `cargo clippy -D warnings` pass in the
  thin, `size` and `webpki-adapter` workspaces (commit `2c3ba5d`).
- Production entry points for option A in `webpki-ffi/`: C (`ddrc_webpki_verify`,
  `include/ddrc_webpki.h`) and JNI (`RustVerifier.nativeVerify`), with the
  32-bit `jvalue` layout, a panic boundary (`INTERNAL_ERROR` = 21), a code for
  a missing callback (`CALLBACK_MISSING` = 22) and R8 keep rules.
- In-repository tests in `lib/rc-x509-thin-diff` (a libdd-rc workspace
  member): option A against `TrustStore::verify` on `rc-x509-test-helpers`
  chains, and the C entry point. The JNI entry point passes on a host JVM
  (`webpki-ffi/jni/tests/run-jvm.sh`).

## Fuzz differences (seed 2)

Fuzz seed 1 (60,000 inputs) gives 0 verdict differences. Fuzz seed 2
(60,000 inputs) gives 2 wrong rejects, for option A and for the hand port:

| Input | libdd-rc | Option A and hand port |
| --- | --- | --- |
| `fuzz-58447` | accept | reject, `ChainBuild` |
| `fuzz-43328` | accept | reject, `MissingLeafCert` |

Both cores use `ddrc-thin` `cert::parse` to load certificates. The cause is
in that load layer, not in the chain rules.

## Not done

- A cargo-fuzz target for option A.
- Size: the `std` panic boundary adds about 158 KB gzip on the x86_64 host,
  mostly the `std` backtrace code. A nightly `-Zbuild-std` build without
  `backtrace` is not measured. Android and iOS sizes come from the SDK
  sessions.
- The FFE profile question: option A verifies the libdd-rc RC envelope, not
  the FFE RFC 9421 response-signing profile of the SDKs.
- Not run here: the FIPS build (`aws-lc-fips-sys`), `cargo deny` and the
  third-party license check (`cargo-deny` is not installed).
- The other review findings, for example: CI does not build
  `webpki-ffi/jni` or the hand-port crates, the K5 chain in the hand port,
  the load-layer differences, the protobuf depth limit (100 or 98), the
  unused CRL code in option A, and the ISC notice for the code ported from
  webpki. The hand-port entry points (`jni/`, `capi/`) stay for comparison.
