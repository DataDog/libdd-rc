# Status of rc-x509-thin

Date: 2026-12-03. Local branch `leo.romanovsky/thin-webpki-option-a`. It is
not pushed. The Rust verify core is a separate, later project.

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

- In-repository tests: a differential test against
  `rc_x509_trust::TrustStore::verify` and a cargo-fuzz target. They need
  crates that are not in the local cargo cache (`rustls-pki-types` 1.14 or
  later, `proptest`, `libfuzzer-sys`). Nothing was downloaded.
- The other review findings, for example: CI does not build this
  directory, the K5 chain in the hand port, the load-layer differences, the
  protobuf depth limit (100 or 98), the unused CRL code in option A, the
  ISC notice for the code ported from webpki, and the mobile entry points
  (`jni/`, `capi/`), which call the hand port.
