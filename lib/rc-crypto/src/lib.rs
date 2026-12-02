// Copyright 2026-Present Datadog, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#![doc = include_str!("../README.md")]
#![allow(
    clippy::field_reassign_with_default, // Default values, plus a field override.
    clippy::default_constructed_unit_structs // Unit structs do not appear as values.
)]
#![warn(
    missing_docs,
    missing_debug_implementations, // Frequently used bound on data structures
    unreachable_pub, // Visibility is part of communicating with humans
    unused_crate_dependencies, // Warn for unused dependencies
    clippy::clone_on_ref_ptr, // A ref +1 is not the same as a deep copy
    clippy::future_not_send, // Required for multithreaded runtimes
    clippy::dbg_macro, // Used for debugging, should not be in committed code
    clippy::todo, // Should not be in committed code - use unreachable!("reason")
)]

// False-positive lint for dev dependencies.
#[cfg(test)]
use criterion as _;

/// The crypto backend in use: `aws_lc_rs` on native (FIPS or non-FIPS, per
/// the `fips`/`non-fips` features) or `ring` for the web (`web` feature,
/// targeting `wasm32-unknown-unknown`).
///
/// The two backends expose mirrored APIs for the operations this crate needs
/// (SHA-256, ECDSA P-256 sign/verify, and system randomness), allowing the
/// call sites to be backend-agnostic.
#[cfg(not(feature = "web"))]
pub(crate) use aws_lc_rs as crypto_backend;

#[cfg(feature = "web")]
pub(crate) use ring as crypto_backend;

mod cached_string_repr;
pub mod certificate;
pub mod connection_id;
pub mod hash;
mod hex;
pub mod issuer;
pub mod keys;
mod signature;
mod signer;

pub use signature::*;
pub use signer::*;

#[cfg(feature = "fuzzing")]
pub(crate) mod fuzzing {
    use arbitrary::Arbitrary;
    use bytes::Bytes;

    /// Generate arbitrary [`Bytes`] for fuzzing byte payloads.
    pub(crate) fn arbitrary_bytes(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Bytes> {
        Ok(Vec::<u8>::arbitrary(u)?.into())
    }
}
