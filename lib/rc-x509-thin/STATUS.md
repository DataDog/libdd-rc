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

## Learnings from the SDK and E2E sessions

### Android sizes (Android session, 2026-12-03)

`size/webpki` (option A with the C callback, `no_std`, no JNI) at `851dcb1`,
Rust 1.97.1, NDK 28.0.13004108, API 23, profile `release-small`,
`-Cforce-unwind-tables=no`:

| ABI | `.so` | `.so` after `gzip -9` |
| --- | ---: | ---: |
| arm64-v8a | 43,920 B | 26,093 B |
| armeabi-v7a | 30,200 B | 22,024 B |
| x86_64 | 51,200 B | 26,928 B |
| x86 | 53,248 B | 29,011 B |

The production JNI entry (`webpki-ffi/jni`) adds the `std` panic boundary, so
it is larger (see `README.md`, Entry points). Its Android size is not
measured yet.

32-bit JNI check of the hand-port entry (`jni/`): the `jvalue` size check
builds for armv7-linux-androideabi and i686-linux-android, and the libraries
import only libc symbols (and `__aeabi_memcpy*` on arm). Not run on a 32-bit
device: no 32-bit system image is installed.

### Android rerun on fb5bacc (Android session, 2026-12-03)

The root fix clears 90 of the 130 gaps. 40 remain, all wrong rejects (no
wrong accept):

| Kind | Cases | Cause |
| --- | ---: | --- |
| 13 `REQUIRED_EKU` | 19 | FFE EKU `1.3.6.1.4.1.99999.1.1` (placeholder), or anyEKU on issuers |
| 4 `CERT_MALFORMED` | 8 | pathLenConstraint above 255 (webpki reads a u8) |
| 1 `MALFORMED_ENVELOPE` | 5 | Leaf SKI missing or not 16 to 64 bytes |
| 2 `MISSING_LEAF_CERT` | 4 | Leaf AKI or intermediate SKI missing or not 16 to 64 bytes |
| 6 `SIGNER_IS_CA` | 2 | Leaf and intermediate with the same SKI |
| 19 `SETUP_ROOT_REJECTED` | 2 | Roots with no extensions (no SKI) |

Production JNI entry (`webpki-ffi/jni`, `std` panic boundary) at `fb5bacc`:
Rust 1.97.1, NDK 28.0.13004108, API 23, `release-small`. The builds are
reproducible (the same SHA-256 after a clean rebuild).

| ABI | `.so` | `.so` after `gzip -9` |
| --- | ---: | ---: |
| arm64-v8a | 363,576 B | 187,912 B |
| x86_64 | 399,184 B | 194,729 B |
| armeabi-v7a (not shipped) | 251,136 B | 163,522 B |
| x86 (not shipped) | 405,076 B | 214,319 B |

The optional `dd-sdk-android-flags-rust` AAR is 387,848 B. The default flags
AAR grows by 12,337 B (Kotlin only). The size is near the SDK limit of 200 KB
gzip, and most of it is the `std` backtrace code of the panic boundary.

Runtime: on an API 36 arm64-v8a emulator, `System.loadLibrary`,
`nativeVerify` and the `p256Verify` callback work, and the corpus results
match the list above. The macOS aarch64 host library works in the JVM tests.
32-bit was not run (the SDKs ship arm64-v8a and x86_64 only).

### Resolved: the FFE profile follows libdd-rc (Android session, 2026-12-03)

The FFE profile and the corpus were changed (ffe-system-test-data #95 at
`60f8276`) so that the profile follows libdd-rc and webpki:

- The leaf EKU contains codeSigning. An intermediate EKU is absent or
  contains codeSigning. (The placeholder FFE EKU is gone.)
- The leaf and each intermediate have an SKI and an AKI of 16 to 64 bytes,
  with AKI = issuer SKI. The root has an SKI. The leaf SKI is unique in the
  chain.
- A pathLenConstraint is at most 255.

Result at libdd-rc `fb5bacc`, Android #4049 head `07c6e0ac1a`: 0 differences
between the Rust core and the native verifier on 1,060 ffe-v1 cases and 264
RFC 9421 response cases, also on an API 36 arm64-v8a emulator. No change in
the Rust core was needed. The earlier gap lists below are out of date.

### iOS rerun on fb5bacc (iOS session, 2026-12-03)

`ddrc_webpki_verify` (production C entry, `std` panic boundary), with Swift
running every FFE profile rule first:

- 40 divergences, the same causes as Android: ffe-v1 22 of 1,041 cases are
  wrong rejects; RFC 9421 18 of 248 (17 wrong rejects, so the core accepts 40
  of 57 accept cases, and `chain-differs-from-signed-chain` gives code 13 in
  place of the signature mismatch). No wrong accept.
- The root fix took the code-19 cases from 100 to 2 (the two roots with no
  extensions).
- Size, minimal arm64 app (`-dead_strip`, `strip -x`): IPA +180,694 B, binary
  after `gzip -9` +181,201 B. The `__text` of the core is about 242 KB. Most of
  it is `std` for `catch_unwind`. The `no_std` build without the panic
  boundary was +23,594 B.

### iOS size and FFE corpus run (iOS session, 2026-12-03)

`size/webpki` (`no_std`, no panic boundary) at `851dcb1`, in a minimal arm64
iOS 15 app (`-dead_strip`, `strip -x`, `-force_load`): IPA +23,594 B, binary
+33,456 B (+23,425 B after `gzip -9`). The production C entry
(`webpki-ffi/capi`, with the `std` panic boundary) is not measured yet.

FFE corpus at ffe-system-test-data `69afe5b` (iOS and Android give the same
causes; all are wrong rejects, no wrong accept):

| Cause | Cases | Status |
| --- | ---: | --- |
| Root without AKI (Kind 19) | about 100 | Fixed in `fb5bacc` |
| FFE EKU `1.3.6.1.4.1.99999.1.1` (placeholder) or anyEKU on issuers (Kind 13) | 16 | Open: drop the FFE EKU from the profile, or add it to the Rust EKU rule |
| SKI or AKI missing or not 16 to 64 bytes (Kind 1, 2) | 9 to 10 | Open: needs an ordered-chain entry (no key-ID lookup) |
| Leaf and intermediate with the same SKI (Kind 6) | 2 | Open: same fix |
| pathLenConstraint above 255 (Kind 4) | 8 | webpki limitation (u8) |

The FFE profile (`response-signing/v1/PROFILE.md`) allows absent key IDs and
takes the chain in header order. The Rust core finds certificates by SKI and
AKI, as libdd-rc does. The native SDK checks run first, so the Rust core is
not required to apply the FFE-only rules.

### Roots without an authorityKeyIdentifier (E2E session, 2026-12-03)

- Option A rejects a trusted root that has no AKI keyIdentifier
  (`Setup:RootRejected`). This is the libdd-rc invariant: rc-crypto
  `Certificate` needs an SKI and an AKI, and libdd-rc roots are a
  `Certificate`.
- The production roots R1 and R2 (`lib/rc-x509-roots`) have AKI = SKI, so
  this does not reject them.
- A test root without AKI (Dom's test chain of 2026-12-03, SHA-256
  `ea20c429…`) was rejected by option A and accepted by the native SDK
  verifiers and the edge.
- Fixed: option A now accepts a trusted root without AKI
  (`cert::parse_anchor`). It still needs an SKI. libdd-rc rejects such a
  root, so this is a difference from libdd-rc on purpose, for roots only.
  On the rc-detached corpus the verdicts do not change (0 differences). One
  error kind changes: `limbo/webpki__aki__root-with-aki-missing-keyidentifier`
  is still a reject, now with `ChainVerify:RequiredEKU`.
- The same issue is in the corpus at ffe-system-test-data `69afe5b`:
  `response-signing/v1` has 9 anchors with an SKI and no AKI (Synthetic
  Attestation Root A, B and EKU), and `rc-detached/ffe-v1` has the
  Synthetic Attestation Root R1 (2 variants). The fix covers them. Two v1
  anchors have no extensions at all (SYNTHETIC ISOLATED ROOT, SYNTHETIC
  NESTED DER ROOT): option A finds a root by its SKI, so it cannot use them.
- With a root reissued with AKI = SKI, the E2E harness gives the expected
  results: a valid case accepts, one changed byte gives `Signature`, another
  hostname gives `ChainVerify:LeafNameMismatch`, another root gives
  `ChainBuild`.
- A staging leaf with only a private EKU gives `ChainVerify:RequiredEKU` in
  option A and `invalid-certificate` (SAN rule) in the SDKs: the same
  verdict, a different rule. The FFE rule codes depend on the scope choice.

## Not done

- A cargo-fuzz target for option A.
- Size: the `std` panic boundary adds about 158 KB gzip on the x86_64 host,
  mostly the `std` backtrace code. A nightly `-Zbuild-std` build without
  `backtrace` is not measured. Android and iOS sizes come from the SDK
  sessions.
- The FFE profile question is resolved: the SDKs check the RFC 9421 layer and
  the FFE profile natively, then call the Rust core, and the FFE profile now
  follows libdd-rc for the chain (see "Resolved" above). iOS has not yet
  reported a run on the corpus at `60f8276`.
- Not run here: the FIPS build (`aws-lc-fips-sys`), `cargo deny` and the
  third-party license check (`cargo-deny` is not installed).
- The other review findings, for example: CI does not build
  `webpki-ffi/jni` or the hand-port crates, the K5 chain in the hand port,
  the load-layer differences, the protobuf depth limit (100 or 98), the
  unused CRL code in option A, and the ISC notice for the code ported from
  webpki. The hand-port entry points (`jni/`, `capi/`) stay for comparison.
