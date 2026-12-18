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

use std::{collections::HashMap, sync::Arc};

use rc_crypto::{Signature, certificate::id::CertId, keys::SignatureVerifyErr};
use rc_x509_proto_helpers::CertFuseFilter;
use rc_x509_roots::RootCertificate;
use rustls_pki_types::UnixTime;
use thiserror::Error;
use tracing::{debug, error, trace};

use crate::{
    AsLogValue, EndpointHostname,
    cert::UntrustedCert,
    chain::{
        ChainBuildError, ChainVerifyError, EKUPolicy, build_unverified_chain_for, verify_chain,
    },
    crl::{CrlAcceptError, RevocationStore, UntrustedCrl},
    trust_store::{CertCache, RootSet},
};

/// Errors during signature verification.
#[derive(Debug, Error)]
pub enum VerificationError {
    /// A certificate identified as the signing certificate is not in the local
    /// cache.
    #[error("no local leaf certificate for cert ID: {0}")]
    MissingLeafCert(CertId),

    /// Building a chain to a known root has failed (notably including: missing
    /// intermediate in the local cache).
    #[error("chain building error: {0}")]
    ChainBuild(#[from] ChainBuildError),

    /// The candidate chain cannot be trusted and the payload should be
    /// discarded.
    #[error("chain verify error for cert ID {}: {error}", leaf_cert.cert_id())]
    ChainVerify {
        /// The root used for verification.
        root_cert: Box<RootCertificate>, // Boxed due to size.

        /// The intermediates used for verification (ordered from leaf to root).
        intermediates: Vec<Arc<UntrustedCert>>,

        /// The claimed signer certificate.
        leaf_cert: Arc<UntrustedCert>,

        /// The underlying verification error.
        #[source]
        error: ChainVerifyError,
    },

    /// The chain was valid and trusted, but the signature did not originate
    /// from the indicated leaf / signer certificate.
    #[error("signature verify error: {0}")]
    Signature(#[from] SignatureVerifyErr),
}

/// Two certificates passed to one [`TrustStore::add_certs()`] call have the
/// same [`CertId`] (SKI) but different fingerprints.
///
/// The cache holds one certificate for each [`CertId`]. Keeping either one would
/// make the verdict depend on the order of the certificates.
#[derive(Debug, Error)]
#[error("different certificates with the same cert ID: {0}")]
pub struct DuplicateCertId(pub CertId);

/// A [`TrustStore`] provides payload signature verification using a cache of
/// known, but untrusted, local X509 certificates.
#[derive(Debug)]
pub struct TrustStore<const N: usize, T> {
    roots: RootSet<N>,

    /// A cache of known (untrusted) certificates.
    cache: T,

    /// Storage for revocations pushed via any connection.
    revocations: RevocationStore,
}

impl<const N: usize, T> TrustStore<N, T>
where
    T: CertCache,
{
    /// Initialise a [`TrustStore`] to verify any payload signature chains to
    /// `root`, using certificates in `cache`.
    pub fn new(roots: [RootCertificate; N], cache: T) -> Self {
        Self {
            roots: RootSet::new(roots),
            cache,
            revocations: Default::default(),
        }
    }

    /// Perform a batch insertion of all the provided (untrusted) certificates
    /// to the certificate cache.
    ///
    /// Calling this method requires locking the cache.
    ///
    /// # Errors
    ///
    /// Returns [`DuplicateCertId`] and adds no certificate if two of `certs`
    /// have the same [`CertId`] and different fingerprints. The same
    /// certificate sent more than once is accepted.
    ///
    /// The check covers one call only. A certificate in a later call replaces
    /// a cached certificate with the same [`CertId`].
    pub fn add_certs<U>(&self, certs: U) -> Result<(), DuplicateCertId>
    where
        U: Iterator<Item = UntrustedCert>,
    {
        let certs = certs.collect::<Vec<_>>();

        #[allow(clippy::mutable_key_type)] // string repr only
        let mut seen = HashMap::with_capacity(certs.len());
        for cert in &certs {
            let cert_id = cert.cert_id().as_dangerous_comparable();
            match seen.insert(cert_id, cert.fingerprint()) {
                Some(fingerprint) if fingerprint != cert.fingerprint() => {
                    debug!(
                        cert = cert.as_log_value(),
                        "different certificates with the same cert ID"
                    );
                    return Err(DuplicateCertId(cert.cert_id().to_owned()));
                }
                _ => {}
            }
        }

        for cert in certs {
            debug!(
                cert = cert.as_log_value(),
                "adding new certificate to local cache"
            );

            self.cache.insert(cert);
        }

        Ok(())
    }

    /// Construct a [`CertFuseFilter`] summarising the certificates currently
    /// held in the certificate cache.
    ///
    /// Returns [`None`] if the filter cannot be constructed.
    pub fn cert_cache_filter(&self) -> Option<Arc<CertFuseFilter>> {
        self.cache.fingerprint()
    }

    /// Merge the provided (untrusted) CRLs into the set of accepted CRLs,
    /// resolving each CRL issuer (and the chain to it) from the known roots and
    /// the certificate cache.
    ///
    /// The chain to each CRL issuer is not verified, but the full chain MUST be
    /// known locally.
    ///
    /// If any CRL appears invalid (see protocol docs) then an error is returned
    /// and no CRLs in this call are applied.
    pub fn add_crls<U>(&self, crls: U) -> Result<(), CrlAcceptError>
    where
        U: Iterator<Item = UntrustedCrl>,
    {
        self.revocations
            .add_crls(crls, &self.roots, &self.cache, UnixTime::now())
    }

    /// Verify that `signature` was generated by `signing_cert_id` for
    /// `payload`, and that it chains to a known root, returning an error if
    /// this cannot be proven.
    ///
    /// Asserts the signer certificate is allowed to sign payloads for the DC
    /// hostname specified in `endpoint`.
    ///
    /// # Logging
    ///
    /// This method only logs at DEBUG, it is the callers responsibility to log
    /// success / failure.
    pub fn verify(
        &self,
        signing_cert_id: &CertId,
        signature: &Signature,
        payload: &[u8],
        endpoint: &EndpointHostname,
    ) -> Result<(), VerificationError> {
        let leaf = self
            .cache
            .get(signing_cert_id)
            .ok_or_else(|| VerificationError::MissingLeafCert(signing_cert_id.clone()))?;

        // Build a candidate chain, that may be completely untrustworthy.
        //
        // Because the X509 platform has an design security invariant of "no
        // keys have their validity extended" / "no keys are reused", there is
        // only ever one chain to a given leaf certificate to consider, because
        // signatures are generated by keys - therefore a single key has a
        // single cert, which has a single issuer keypair + cert, and so on to
        // the root, thus a single chain.
        let candidate_chain = build_unverified_chain_for(&self.roots, &leaf, &self.cache)?;

        trace!(
            %endpoint,
            candidate_chain = candidate_chain.as_log_value(),
            "unverified chain built for signature verification"
        );

        // Verify the chain is valid - see `verify_chain()` for the specifics.
        let cert = match verify_chain(
            &leaf,
            &candidate_chain,
            EKUPolicy::RequireCodeSigning,
            endpoint,
        ) {
            Ok(cert) => {
                // Success - the chain is valid and trusted for use in this
                // function call only, continue to signature checks.

                debug!(
                    %signature,
                    %endpoint,
                    signer_cert = cert.as_log_value(),
                    "chain verified as trusted"
                );

                cert
            }
            Err(e) => {
                // The chain is invalid, and not because of a missing
                // certificate.

                debug!(
                    error=%e,
                    %signature,
                    %endpoint,
                    signer_cert = leaf.as_log_value(),
                    "chain verification failed"
                );

                return Err(VerificationError::ChainVerify {
                    root_cert: Box::new(candidate_chain.root().to_owned()),
                    intermediates: candidate_chain.as_slice().to_vec(),
                    leaf_cert: leaf,
                    error: e,
                });
            }
        };

        // Finally, verify the signature against the known-valid chain, which
        // may or may not have produced the signature.
        match cert.public_key().verify(payload, signature) {
            Ok(()) => {
                // Success - this signature is valid.

                debug!(
                    %signature,
                    %endpoint,
                    signer_cert = cert.as_log_value(),
                    "signature verified"
                );

                Ok(())
            }
            Err(e) => {
                // This signature was not produced by the `signing_cert_id`.

                error!(
                    error=%e,
                    %signature,
                    %endpoint,
                    signer_cert = leaf.as_log_value(),
                    "signature verification failure"
                );

                Err(VerificationError::Signature(e))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::iter;

    use assert_matches::assert_matches;
    use proptest::prelude::*;

    use rc_x509_test_helpers::test_issuer::{
        CertBuilder, MissingIntermediate, TestCA, TestChain, ValidChain, arbitrary_chain,
    };

    use crate::{
        chain::tests::{ChainError, InvalidChain, arbitrary_invalid_chain},
        trust_store::{cache::MemoryCertCache, tests::arbitrary_ordered_root_set},
    };

    use super::*;

    static CA: TestCA = TestCA::new();
    static CA2: TestCA = TestCA::new();

    /// The SAN of the leaf certificate in a [`TestChain`].
    const DEFAULT_LEAF_SAN: &str = "leaf.itsallbroken.com";

    proptest! {
        /// Generate a random, valid chain with 0 to 5 intermediates between the
        /// root and the leaf and ensure it can be used to verify a payload.
        #[test]
        fn prop_verify(
            roots in arbitrary_ordered_root_set(&CA, &CA2),
            input in arbitrary_chain(&CA, 0..=5_u8, ValidChain::default()),
            data in crate::tests::arbitrary_bytes(0..1025),
        ) {
            test_prop_verify(roots, input, &data);
        }

        /// Process a chain that is missing a random certificate in the local
        /// cache, which must be correctly identified in the returned error.
        ///
        /// An intermediate is always missing, but if `drop_leaf` is true, then
        /// a leaf is also left out from the local cache, and the error is
        /// expected to identify the leaf as the missing certificate.
        #[test]
        fn prop_missing_local_certificate(
            roots in arbitrary_ordered_root_set(&CA, &CA2),
            rnd in any::<u8>(),
            (input, mutator) in (1..=5_u8, any::<u8>())
                .prop_map(|(n, seed)| {
                    let mutator = MissingIntermediate::new(seed);
                    (TestChain::build(&CA, n, &mutator), mutator)
            }),
        ) {
            // 1-in-10 chance of dropping the leaf, all other runs drop a
            // randomly selected intermediate.
            let drop_leaf = rnd % 10 == 0;

            test_prop_missing_local_certificate(roots, input, mutator, drop_leaf);
        }

        /// Generate an invalid chain, by applying a random ChainMutator, each
        /// of which manipulates the chain to produce an invalid input chain.
        #[test]
        fn prop_invalid_chain(
            roots in arbitrary_ordered_root_set(&CA, &CA2),
            input in arbitrary_invalid_chain(&CA, 2..=5_u8),
        ) {
            test_prop_invalid_chain(roots, input);
        }

        /// Assert a valid chain paired with an invalid signature causes an
        /// error to be returned.
        #[test]
        fn prop_bad_signature(
            roots in arbitrary_ordered_root_set(&CA, &CA2),
            input in arbitrary_chain(&CA, 0..=5_u8, ValidChain::default()),
            data in crate::tests::arbitrary_bytes(0..1025),
            sig in crate::tests::arbitrary_bytes(1..=120),
        ) {
            let sig = Signature::try_from(&*sig).unwrap();
            test_prop_bad_signature(roots, input, &data, sig);
        }

        /// Assert a payload signed by a different leaf is not accepted when
        /// claiming it is from another cert.
        #[test]
        fn prop_valid_mismatched_signature(
            roots in arbitrary_ordered_root_set(&CA, &CA2),
            chain in arbitrary_chain(&CA, 0..=5_u8, ValidChain::default()),
            unrelated_chain in arbitrary_chain(&CA, 0..=5_u8, ValidChain::default()),
            data in crate::tests::arbitrary_bytes(0..1025),
        ) {
            // Sign the payload using "unrelated_chain", which produces a valid
            // signature, just not from the leaf we're going to claim is the
            // signer.
            let sig = unrelated_chain.leaf.sign(&data);
            drop(unrelated_chain);

            test_prop_bad_signature(roots, chain, &data, sig);
        }

        /// Assert a valid signature over a payload that is modified causes a
        /// signature verification failure.
        #[test]
        fn prop_signature_over_modified_payload(
            roots in arbitrary_ordered_root_set(&CA, &CA2),
            chain in arbitrary_chain(&CA, 0..=5_u8, ValidChain::default()),
            data in crate::tests::arbitrary_bytes(1..1025),
            modify_idx in any::<proptest::sample::Index>(),
        ) {
            // Generate a valid signature over data.
            let sig = chain.leaf.sign(&data);

            // Modify a byte in the payload.
            let mut data = data.to_vec();
            {
                let value = modify_idx.get_mut(&mut data);
                *value = value.wrapping_add(1);
            }

            test_prop_bad_signature(roots, chain, &data, sig);
        }
    }

    /// Two sent certificates with the same cert ID (SKI) and different
    /// fingerprints must be rejected in both orders, rather than the later
    /// certificate silently replacing the earlier one.
    #[test]
    fn test_duplicate_cert_id_rejected_in_both_orders() {
        let data = b"payload";

        let signer = CertBuilder::new_leaf("Signer", CA.root())
            .san(DEFAULT_LEAF_SAN)
            .build();

        // A different key and certificate that claims the signer's cert ID.
        let mut impostor = CertBuilder::new_leaf("Impostor", CA.root()).san(DEFAULT_LEAF_SAN);
        impostor.set_cert_id(
            signer
                .cert()
                .cert_id()
                .as_dangerous_comparable()
                .as_bytes()
                .to_vec(),
        );
        let impostor = impostor.build();
        assert_ne!(signer.cert().fingerprint(), impostor.cert().fingerprint());

        let signature = signer.sign(data);
        let endpoint = EndpointHostname::try_from(DEFAULT_LEAF_SAN.to_owned()).unwrap();

        for order in [[&signer, &impostor], [&impostor, &signer]] {
            let store = TrustStore::new([CA.root_cert()], MemoryCertCache::new(1024 * 1024));

            let err = store
                .add_certs(order.iter().map(|v| UntrustedCert::from(v.cert().clone())))
                .expect_err("duplicate cert ID must be rejected");
            assert_eq!(
                err.0.as_dangerous_comparable(),
                signer.cert().cert_id().as_dangerous_comparable()
            );

            // No certificate of the rejected call is cached.
            assert_matches!(
                store.verify(signer.cert().cert_id(), &signature, data, &endpoint),
                Err(VerificationError::MissingLeafCert(_))
            );
        }
    }

    /// The same certificate sent twice is accepted.
    #[test]
    fn test_identical_duplicate_cert_accepted() {
        let data = b"payload";

        let signer = CertBuilder::new_leaf("Signer", CA.root())
            .san(DEFAULT_LEAF_SAN)
            .build();

        let store = TrustStore::new([CA.root_cert()], MemoryCertCache::new(1024 * 1024));
        store
            .add_certs(
                [&signer, &signer]
                    .iter()
                    .map(|v| UntrustedCert::from(v.cert().clone())),
            )
            .expect("identical duplicate must be added");

        store
            .verify(
                signer.cert().cert_id(),
                &signer.sign(data),
                data,
                &EndpointHostname::try_from(DEFAULT_LEAF_SAN.to_owned()).unwrap(),
            )
            .expect("identical duplicate must be accepted");
    }

    fn test_prop_verify(roots: RootSet<2>, chain: TestChain, data: &[u8]) {
        let cache = MemoryCertCache::new(1024 * 1024);
        let store = TrustStore::new(roots.into_array(), cache);

        // Populate the trust store with all the intermediates & leaf
        // certificate.
        store
            .add_certs(
                chain
                    .intermediates
                    .iter()
                    .chain(iter::once(&chain.leaf))
                    .map(|v| UntrustedCert::from(v.cert().clone())),
            )
            .expect("unique cert IDs");

        // Generate a valid signature for the random payload data.
        let signature = chain.leaf.sign(data);

        // verify!
        store
            .verify(
                chain.leaf.cert().cert_id(),
                &signature,
                data,
                &EndpointHostname::try_from(DEFAULT_LEAF_SAN.to_owned()).unwrap(),
            )
            .expect("valid chain")
    }

    fn test_prop_invalid_chain(roots: RootSet<2>, chain: InvalidChain) {
        let cache = MemoryCertCache::new(1024 * 1024);
        let store = TrustStore::new(roots.into_array(), cache);

        // Populate the trust store with all the intermediates & leaf
        // certificate.
        store
            .add_certs(
                chain
                    .intermediates
                    .iter()
                    .chain(iter::once(&chain.leaf))
                    .map(|v| UntrustedCert::from(v.cert().clone())),
            )
            .expect("unique cert IDs");

        // verify!
        let err = store
            .verify(
                chain.leaf.cert().cert_id(),
                &Signature::try_from(&[42_u8][..]).expect("well formed"),
                Default::default(),
                &EndpointHostname::try_from(DEFAULT_LEAF_SAN.to_owned()).unwrap(),
            )
            .expect_err("invalid chain");

        // Assert the expected error for this invalid chain mutator was returned
        // in the wrapped store error.
        chain.assert_err(match err {
            VerificationError::MissingLeafCert(_) => unreachable!(),
            VerificationError::ChainBuild(e) => ChainError::Build(e),
            VerificationError::ChainVerify {
                root_cert,
                intermediates,
                leaf_cert,
                error,
            } => {
                // The indicated failed chain must match the bad input chain.
                assert_eq!(root_cert.fingerprint(), chain.root().fingerprint());
                assert_eq!(leaf_cert.fingerprint(), chain.leaf.cert().fingerprint());
                // The returned intermediates are ordered from leaf -> root,
                // whereas chain.intermediates is ordered from root -> leaf.
                assert!(
                    intermediates.iter().map(|v| v.fingerprint()).eq(chain
                        .intermediates
                        .iter()
                        .rev()
                        .map(|v| v.cert().fingerprint()))
                );

                ChainError::Verify(error)
            }
            VerificationError::Signature(_) => unreachable!(), // Fails before this
        });
    }

    fn test_prop_missing_local_certificate(
        roots: RootSet<2>,
        chain: TestChain,
        mutator: MissingIntermediate,
        drop_leaf: bool,
    ) {
        let cache = MemoryCertCache::new(1024 * 1024);
        let store = TrustStore::new(roots.into_array(), cache);

        // Maybe include the leaf in the iterator that adds to the local cache.
        let maybe_leaf: Box<dyn Iterator<Item = _>> = match drop_leaf {
            true => Box::from(iter::empty()),
            false => Box::from(iter::once(&chain.leaf)),
        };

        // Populate the trust store with all the intermediates & leaf
        // certificate, if included.
        store
            .add_certs(
                chain
                    .intermediates
                    .iter()
                    .chain(maybe_leaf)
                    .map(|v| UntrustedCert::from(v.cert().clone())),
            )
            .expect("unique cert IDs");

        // verify!
        let err = store
            .verify(
                chain.leaf.cert().cert_id(),
                &Signature::try_from(&[42_u8][..]).expect("well formed"),
                Default::default(),
                &EndpointHostname::try_from(DEFAULT_LEAF_SAN.to_owned()).unwrap(),
            )
            .expect_err("has missing cert");

        // Extract the cert ID from the error and the expected value - this
        // value is used to query the backend for the missing cert.
        let (want, got) = match drop_leaf {
            true => {
                let want = chain.leaf.cert().cert_id().clone();
                let got = assert_matches!(
                    err,
                    VerificationError::MissingLeafCert(id) => id
                );

                (want, got)
            }
            false => {
                let want = mutator.take_dropped().unwrap().cert().cert_id().clone();

                let got = assert_matches!(
                    err,
                    VerificationError::ChainBuild(ChainBuildError::MissingIntermediate(id)) => id
                );

                (want, got.as_cert_id().clone())
            }
        };

        // It must match the missing certificate's identifier.
        assert_eq!(
            want.as_dangerous_comparable(),
            got.as_dangerous_comparable()
        );
    }

    fn test_prop_bad_signature(roots: RootSet<2>, chain: TestChain, data: &[u8], sig: Signature) {
        let cache = MemoryCertCache::new(1024 * 1024);
        let store = TrustStore::new(roots.into_array(), cache);

        // Populate the trust store with all the intermediates & leaf
        // certificate.
        store
            .add_certs(
                chain
                    .intermediates
                    .iter()
                    .chain(iter::once(&chain.leaf))
                    .map(|v| UntrustedCert::from(v.cert().clone())),
            )
            .expect("unique cert IDs");

        // verify!
        let err = store
            .verify(
                chain.leaf.cert().cert_id(),
                &sig,
                data,
                &EndpointHostname::try_from(DEFAULT_LEAF_SAN.to_owned()).unwrap(),
            )
            .expect_err("invalid signature");

        assert_matches!(err, VerificationError::Signature(SignatureVerifyErr));
    }
}
