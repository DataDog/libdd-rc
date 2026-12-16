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

mod abort_on_drop;
mod app_info;
mod build_version;
pub mod codec;
pub mod connection;
pub mod dispatch;
pub mod entrypoint;
mod host_metadata;
pub mod host_runtime;
mod instance_state;
mod payload;
mod prod_sealed;
mod shutdown_signal;

pub use abort_on_drop::*;
pub use app_info::*;
pub use host_metadata::*;
pub use payload::*;
pub use prod_sealed::*;
pub use shutdown_signal::*;

/// Re-export the `EndpointHostname` for use by crates that depend on this
/// client, without forcing them to depend on the trust store directly (an
/// internal detail).
pub use rc_x509_trust::EndpointHostname;

#[cfg(test)]
mod mocks;

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use std::time::Duration;

    use rc_crypto::{
        certificate::id::CertId,
        hash::{HashAlgo, Sha256},
    };
    use rc_x509_proto_helpers::CertFuseFilter;
    use rc_x509_trust::crl::CrlState;
    use rustls_pki_types::UnixTime;
    use tokio_util::bytes::Bytes;

    pub(crate) fn arbitrary_bytes(
        size: impl Into<prop::collection::SizeRange>,
    ) -> impl Strategy<Value = Bytes> {
        prop::collection::vec(any::<u8>(), size).prop_map(Bytes::from)
    }

    /// Generate an arbitrary set of host tags.
    pub(crate) fn arbitrary_tags()
    -> impl Strategy<Value = std::sync::Arc<std::collections::BTreeSet<String>>> {
        prop::collection::btree_set(
            any::<String>().prop_filter("normalised tags are never empty", |v| !v.is_empty()),
            0..8,
        )
        .prop_map(std::sync::Arc::new)
    }

    /// Generate an arbitrary, valid-length [`CertId`].
    pub(crate) fn arbitrary_cert_id() -> impl Strategy<Value = CertId> {
        prop::collection::vec(any::<u8>(), CertId::MIN_LENGTH..=CertId::MAX_LENGTH)
            .prop_map(|v| CertId::try_from(v).expect("valid length cert ID"))
    }

    /// Generate an arbitrary set of [`CrlState`].
    pub(crate) fn arbitrary_crl_states() -> impl Strategy<Value = Vec<CrlState>> {
        prop::collection::vec(
            (arbitrary_cert_id(), arbitrary_bytes(0..64), any::<u32>()).prop_map(
                |(issuer_cert_id, der, this_update)| {
                    CrlState::new(
                        issuer_cert_id,
                        Sha256::hash(&der),
                        UnixTime::since_unix_epoch(Duration::from_secs(this_update.into())),
                    )
                },
            ),
            0..4,
        )
    }

    /// Generate an optional [`CertFuseFilter`] containing an arbitrary set of
    /// distinct [`CertId`].
    pub(crate) fn arbitrary_cert_fuse_filter()
    -> impl Strategy<Value = Option<std::sync::Arc<CertFuseFilter>>> {
        prop::option::of(
            prop::collection::hash_set(any::<u128>(), 0..50).prop_map(|ids| {
                let ids = ids
                    .into_iter()
                    .map(|v| CertId::try_from(v.to_be_bytes().as_slice()).unwrap())
                    .collect::<Vec<_>>();
                std::sync::Arc::new(CertFuseFilter::new(&ids).expect("filter construction"))
            }),
        )
    }
}

#[cfg(feature = "fuzzing")]
mod fuzzing {
    use arbitrary::Arbitrary;
    use tokio_util::bytes::Bytes;

    /// Generate arbitrary [`Bytes`] for fuzzing byte payloads.
    ///
    /// While similarly named, this is a distinct trait / impl from proptest
    /// `Arbitrary` impls.
    pub(crate) fn arbitrary_bytes(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Bytes> {
        Ok(Vec::<u8>::arbitrary(u)?.into())
    }
}
