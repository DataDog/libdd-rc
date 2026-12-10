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

use std::{
    collections::HashMap,
    iter,
    sync::{Arc, PoisonError, RwLock},
};

use rc_crypto::certificate::{
    Certificate,
    id::{CertId, DangerousComparableId},
};
use rustls_pki_types::UnixTime;
use tracing::{debug, info};

use crate::{
    AsLogValue,
    cert::UntrustedCert,
    chain::{UntrustedChain, build_unverified_chain_for},
    crl::{AcceptedCrl, CrlAcceptError, CrlRejectReason, CrlState, UntrustedCrl},
    trust_store::{CertCache, RootSet},
};

/// The set of accepted CRLs, holding at most one CRL per issuer.
#[derive(Debug, Default)]
pub(crate) struct RevocationStore {
    /// Accepted CRLs, keyed by the cert ID of the CRL issuer.
    ///
    /// This is read during every signature verification, and written only when
    /// a CRL push is accepted.
    crls: RwLock<HashMap<DangerousComparableId<'static, CertId>, Arc<AcceptedCrl>>>,
}

impl RevocationStore {
    /// Atomically merge `crls` into the set of accepted CRLs, using `roots` and
    /// the certificates in `cache` to resolve the CRL issuers, at time `now`.
    ///
    /// For a CRL to be accepted:
    ///
    ///   * The full chain to the issuer MUST be available in `cache` (or the
    ///     issuer MUST be a root).
    ///   * The CRL MUST be signed by the issuer.
    ///   * The issuer certificate MUST have the `cRLSign` key usage bit set.
    ///   * The CRL MUST NOT be an indirect CRL - only the issuer of a
    ///     certificate can revoke it.
    ///   * The CRL `thisUpdate` MUST be less than or equal to `now`, and the
    ///     `nextUpdate` MUST be greater than `now`.
    ///   * If a CRL is already held for the issuer, the new CRL MUST either
    ///     have a strictly greater `thisUpdate`, or be byte-identical to the
    ///     existing CRL.
    ///
    /// The chain to the issuer is NOT verified - all chain validation is
    /// delegated to [`webpki`] when the CRL is used during signature
    /// verification.
    ///
    /// If an issuer appears more than once in `crls`, the last CRL for the
    /// issuer is used and all others are discarded.
    ///
    /// Batches are applied atomically - if any CRL is rejected, no CRLs in
    /// `crls` are applied.
    #[allow(clippy::mutable_key_type)] // string repr only
    pub(crate) fn add_crls<const N: usize, T, I>(
        &self,
        crls: I,
        roots: &RootSet<N>,
        cache: &T,
        now: UnixTime,
    ) -> Result<(), CrlAcceptError>
    where
        T: CertCache,
        I: Iterator<Item = UntrustedCrl>,
    {
        // Apply last-write-wins semantics to duplicate issuers.
        let mut batch = HashMap::new();
        for crl in crls {
            let issuer_cert_id = CertId::try_from(&*crl.issuer_cert_id)?;
            batch.insert(
                issuer_cert_id.as_dangerous_comparable().into_owned(),
                (issuer_cert_id, crl),
            );
        }

        // Verify all CRLs before acquiring the write lock, as this is
        // relatively expensive.
        let verified = batch
            .into_values()
            .map(|(issuer_cert_id, crl)| {
                resolve_crl_issuer(roots, cache, &issuer_cert_id)
                    .and_then(|issuer| AcceptedCrl::try_accept(&issuer, crl.crl_der, now))
                    .map(Arc::new)
                    .map_err(|reason| CrlAcceptError::Rejected {
                        issuer_cert_id,
                        reason: Box::new(reason),
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;

        let mut crls = self.crls.write().unwrap_or_else(PoisonError::into_inner);

        // Validate the batch against the existing state while holding the
        // write lock, as it may have been modified concurrently.
        let mut updates = Vec::with_capacity(verified.len());
        for crl in verified {
            let key = crl.issuer_cert_id().as_dangerous_comparable().into_owned();

            match crls.get(&key) {
                // Byte-identical redelivery is idempotent no-op:
                Some(existing) if existing.der() == crl.der() => continue,
                // Monotonic update:
                Some(existing) if crl.this_update() > existing.this_update() => {}
                // Non-monotonic updates are errors:
                Some(existing) => {
                    return Err(CrlAcceptError::Rejected {
                        issuer_cert_id: crl.issuer_cert_id().clone(),
                        reason: Box::new(CrlRejectReason::NotNewer {
                            existing_this_update: existing.this_update(),
                            this_update: crl.this_update(),
                        }),
                    });
                }
                // First CRL for this issuer:
                None => {}
            }

            updates.push((key, crl));
        }

        for (key, crl) in updates {
            info!(
                issuer_cert_id = %crl.issuer_cert_id(),
                this_update = crl.this_update().as_secs(),
                next_update = crl.next_update().as_secs(),
                "accepted CRL"
            );

            crls.insert(key, crl);
        }

        debug!(n_crls = crls.len(), "CRL push applied");

        Ok(())
    }

    /// Return the CRL issued by `issuer_cert_id`, if any.
    pub(crate) fn get(&self, issuer_cert_id: &CertId) -> Option<Arc<AcceptedCrl>> {
        self.crls
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&issuer_cert_id.as_dangerous_comparable().into_owned())
            .map(Arc::clone)
    }

    /// Return the CRLs issued by the root and intermediates in `chain`,
    /// identified by their cert IDs.
    pub(crate) fn crls_for_chain(&self, chain: &UntrustedChain<'_>) -> Vec<Arc<AcceptedCrl>> {
        let crls = self.crls.read().unwrap_or_else(PoisonError::into_inner);

        iter::once(chain.root().cert_id())
            .chain(chain.as_slice().iter().map(|v| v.cert_id()))
            .filter_map(|id| crls.get(&id.as_dangerous_comparable().into_owned()))
            .map(Arc::clone)
            .collect()
    }

    /// Return a [`CrlState`] summary of every CRL currently held.
    pub(crate) fn state(&self) -> Vec<CrlState> {
        self.crls
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .map(|v| v.state())
            .collect()
    }
}

/// Resolve the (untrusted) certificate identified by `issuer_cert_id`.
///
/// The issuer is either one of the `roots`, or a certificate in `cache` that
/// MUST have a chain to one of the `roots` built from certificates also in
/// `cache`.
///
/// The chain to the issuer is NOT verified - it is verified by [`webpki`] when
/// the CRL is used during signature verification, which only considers a CRL
/// issued by a certificate in the verified chain.
fn resolve_crl_issuer<const N: usize, T>(
    roots: &RootSet<N>,
    cache: &T,
    issuer_cert_id: &CertId,
) -> Result<Arc<UntrustedCert>, CrlRejectReason>
where
    T: CertCache,
{
    // Roots may directly issue CRLs (revoking intermediates).
    //
    // Roots are checked first so that a cached certificate with a duplicate
    // cert ID cannot shadow a root.
    if let Some(root) = roots.find_by_cert_id(issuer_cert_id.as_dangerous_comparable()) {
        return Ok(Arc::new(UntrustedCert::from(Certificate::clone(root))));
    }

    let issuer = cache
        .get(issuer_cert_id)
        .ok_or(CrlRejectReason::MissingIssuer)?;

    assert_eq!(
        issuer.cert_id().as_dangerous_comparable(),
        issuer_cert_id.as_dangerous_comparable()
    );

    // The full chain to the issuer MUST be available locally.
    let chain = build_unverified_chain_for(roots, &issuer, cache)?;

    debug!(
        issuer = issuer.as_log_value(),
        root = chain.root().as_log_value(),
        intermediates = chain.as_log_value(),
        "resolved unverified chain for CRL issuer"
    );

    Ok(issuer)
}

#[cfg(test)]
mod tests {
    use std::{iter, time::Duration};

    use assert_matches::assert_matches;
    use bytes::Bytes;
    use jiff::{SignedDuration, Timestamp};
    use proptest::prelude::*;
    use rc_crypto::hash::{HashAlgo, Sha256};
    use rc_x509_test_helpers::test_issuer::{
        CertBuilder, CrlBuilder, ExpiredIntermediate, Identity, TestCA, TestChain, ValidChain,
        arbitrary_chain,
    };
    use rustls_pki_types::CertificateDer;
    use webpki::{
        ALL_VERIFICATION_ALGS, CertRevocationList, EndEntityCert, RevocationOptionsBuilder,
        UnknownStatusPolicy, anchor_from_trusted_cert,
    };

    use crate::{
        cert::UntrustedCert,
        chain::{ChainBuildError, EKUPolicy},
        // The CRL issuers generated by arbitrary_invalid_crl() chain to CA.
        crl::accepted_crl::tests::{CA, arbitrary_invalid_crl},
        trust_store::MemoryCertCache,
    };

    use super::*;

    static CA2: TestCA = TestCA::new();

    /// A [`RevocationStore`] with a single trusted root ([`CA`]) and a
    /// certificate cache.
    #[derive(Debug)]
    struct Fixture {
        roots: RootSet<1>,
        cache: MemoryCertCache,
        store: RevocationStore,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                roots: RootSet::new([CA.root_cert()]),
                cache: MemoryCertCache::new(1024 * 1024),
                store: RevocationStore::default(),
            }
        }

        /// Initialise a [`Fixture`] with all the intermediates and the leaf of
        /// `chain` in the certificate cache.
        fn with_chain(chain: &TestChain) -> Self {
            let fixture = Self::new();
            fixture.add_certs(chain.intermediates.iter().chain(iter::once(&chain.leaf)));
            fixture
        }

        fn add_certs<'a>(&self, certs: impl IntoIterator<Item = &'a Identity>) {
            for v in certs {
                self.cache.insert(UntrustedCert::from(v.cert().clone()));
            }
        }

        fn add_crls(
            &self,
            crls: impl IntoIterator<Item = UntrustedCrl>,
        ) -> Result<(), CrlAcceptError> {
            self.store
                .add_crls(crls.into_iter(), &self.roots, &self.cache, UnixTime::now())
        }

        /// Return the DER of the CRL held for `issuer`, if any.
        fn get(&self, issuer: &Identity) -> Option<Bytes> {
            self.store
                .get(issuer.cert().cert_id())
                .map(|v| v.der().clone())
        }
    }

    /// Wrap `der` in an [`UntrustedCrl`] claiming to be issued by `issuer`.
    fn crl_from_bytes(issuer: &Identity, der: impl Into<Bytes>) -> UntrustedCrl {
        UntrustedCrl {
            issuer_cert_id: Vec::<u8>::from(issuer.cert().cert_id().clone()).into(),
            crl_der: der.into(),
        }
    }

    /// Generate a CRL issued by `issuer` with the specified `thisUpdate`, valid
    /// for one day.
    fn valid_crl_at_timestamp(issuer: &Identity, this_update: Timestamp) -> UntrustedCrl {
        crl_from_bytes(
            issuer,
            CrlBuilder::new(issuer)
                .this_update(this_update)
                .build()
                .as_der()
                .to_vec(),
        )
    }

    /// Generate a currently valid CRL issued by `issuer`.
    fn valid_crl(issuer: &Identity) -> UntrustedCrl {
        crl_from_bytes(issuer, CrlBuilder::new(issuer).build().as_der().to_vec())
    }

    /// Assert `got` is a rejection of the CRL issued by `issuer`, returning the
    /// rejection reason.
    #[track_caller]
    fn assert_rejection(got: Result<(), CrlAcceptError>, issuer: &Identity) -> CrlRejectReason {
        let (issuer_cert_id, reason) = assert_matches!(
            got,
            Err(CrlAcceptError::Rejected { issuer_cert_id, reason }) => (issuer_cert_id, *reason)
        );
        assert_eq!(
            issuer_cert_id.as_dangerous_comparable(),
            issuer.cert().cert_id().as_dangerous_comparable()
        );
        reason
    }

    proptest! {
        /// A CRL with a defect is rejected with the error specific to the
        /// defect, attributed to the claimed issuer, and the batch containing
        /// it is not applied (update atomicity).
        ///
        /// This reuses the generators in the AcceptedCrl tests, as the store
        /// applies no additional validation - just storage!
        #[test]
        fn prop_reject_invalid(input in arbitrary_invalid_crl(&CA)) {
            let valid = CertBuilder::new_intermediate("Valid Intermediate", CA.root()).build();

            let fixture = Fixture::new();
            fixture.add_certs([input.issuer(), &valid]);

            let got = fixture.add_crls([
                valid_crl(&valid),
                crl_from_bytes(input.issuer(), input.crl().as_der().to_vec()),
            ]);

            input.assert_outcome(got.map_err(|e| assert_rejection(Err(e), input.issuer())));
            prop_assert_eq!(fixture.get(&valid), None);
            prop_assert_eq!(fixture.get(input.issuer()), None);
        }

        /// A valid CRL issued by any CA in a valid chain is accepted.
        #[test]
        fn prop_accept(
            chain in arbitrary_chain(&CA, 0..=5_u8, ValidChain::default()),
            idx in any::<prop::sample::Index>(),
        ) {
            let fixture = Fixture::with_chain(&chain);

            let issuers = iter::once(&*chain.root)
                .chain(chain.intermediates.iter())
                .collect::<Vec<_>>();
            let issuer = *idx.get(&issuers);

            let crl = valid_crl(issuer);
            let der = crl.crl_der.clone();
            fixture.add_crls([crl]).expect("valid CRL");

            assert_eq!(fixture.get(issuer), Some(der));
        }
    }

    /// Redelivery of a byte-identical CRL is idempotent.
    #[test]
    fn test_idempotent_redelivery() {
        let chain = TestChain::build(&CA, 1, &ValidChain::default());
        let fixture = Fixture::with_chain(&chain);
        let issuer = &chain.intermediates[0];

        let crl = valid_crl(issuer);
        let der = crl.crl_der.clone();

        fixture.add_crls([crl.clone()]).expect("valid CRL");
        fixture.add_crls([crl]).expect("duplicate delivery");

        assert_eq!(fixture.get(issuer), Some(der));
    }

    /// A CRL with a newer thisUpdate replaces the existing CRL, and an older
    /// CRL, or a different CRL with the same thisUpdate, is rejected.
    #[test]
    fn test_monotonic_update() {
        let chain = TestChain::build(&CA, 1, &ValidChain::default());
        let fixture = Fixture::with_chain(&chain);
        let issuer = &chain.intermediates[0];

        let t = Timestamp::now() - SignedDuration::from_hours(1);

        let older = valid_crl_at_timestamp(issuer, t - SignedDuration::from_mins(1));
        let current = valid_crl_at_timestamp(issuer, t);
        let newer = valid_crl_at_timestamp(issuer, t + SignedDuration::from_mins(1));

        // Same thisUpdate as "current", different nextUpdate (and bytes).
        let same_this_update = crl_from_bytes(
            issuer,
            CrlBuilder::new(issuer)
                .this_update(t)
                .next_update(t + SignedDuration::from_hours(48))
                .build()
                .as_der()
                .to_vec(),
        );

        let current_der = current.crl_der.clone();
        fixture.add_crls([current]).expect("valid CRL");

        for crl in [older, same_this_update] {
            let reason = assert_rejection(fixture.add_crls([crl]), issuer);
            assert_matches!(reason, CrlRejectReason::NotNewer { .. });
            assert_eq!(fixture.get(issuer), Some(current_der.clone()));
        }

        let newer_der = newer.crl_der.clone();
        fixture.add_crls([newer]).expect("newer CRL");
        assert_eq!(fixture.get(issuer), Some(newer_der));
    }

    /// The CRL state reports one entry per issuer, reflecting the most recently
    /// accepted CRL for each.
    #[test]
    fn test_crl_state() {
        let chain = TestChain::build(&CA, 1, &ValidChain::default());
        let fixture = Fixture::with_chain(&chain);
        let intermediate = &chain.intermediates[0];

        // A new store holds no CRLs, and reports an empty state.
        assert!(fixture.store.state().is_empty());

        // Generate a CRL for the root, and two CRLs for the intermediate, the
        // second of which supersedes the first.
        let now = Timestamp::now() - SignedDuration::from_hours(1);
        let root_crl = valid_crl_at_timestamp(&chain.root, now);
        let intermediate_1 = valid_crl_at_timestamp(intermediate, now);
        let intermediate_2 =
            valid_crl_at_timestamp(intermediate, now + SignedDuration::from_mins(1));

        // Push the root CRL and the first intermediate CRL in one push:
        fixture
            .add_crls([root_crl.clone(), intermediate_1])
            .expect("valid CRLs");

        // Now UPDATE the intermediate CRL with the newer version:
        fixture
            .add_crls([intermediate_2.clone()])
            .expect("newer CRL");

        // Pull the reported CRL state from the trust store.
        let got = fixture.store.state();

        // The state contains exactly one entry for each issuer: the root CRL,
        // and the newer intermediate CRL (the older CRL is not reported).
        let want = |issuer: &Identity, crl: &UntrustedCrl, this_update: Timestamp| {
            CrlState::new(
                issuer.cert().cert_id().clone(),
                Sha256::hash(&crl.crl_der),
                UnixTime::since_unix_epoch(Duration::from_secs(this_update.as_second() as u64)),
            )
        };
        assert!(got.contains(&want(&chain.root, &root_crl, now)));
        assert!(got.contains(&want(
            intermediate,
            &intermediate_2,
            now + SignedDuration::from_mins(1)
        )));
        assert_eq!(got.len(), 2);
    }

    /// When an issuer appears more than once in a batch, the last CRL is used.
    #[test]
    fn test_duplicate_issuer_last_write_wins() {
        let chain = TestChain::build(&CA, 1, &ValidChain::default());
        let fixture = Fixture::with_chain(&chain);
        let issuer = &chain.intermediates[0];

        let t = Timestamp::now() - SignedDuration::from_hours(1);
        let newer = valid_crl_at_timestamp(issuer, t);
        let older = valid_crl_at_timestamp(issuer, t - SignedDuration::from_mins(1));
        let older_der = older.crl_der.clone();

        // The last entry is used even though it is older, and the invalid
        // entry is discarded.
        fixture
            .add_crls([crl_from_bytes(issuer, &b"bananas"[..]), newer, older])
            .expect("last CRL is valid");

        assert_eq!(fixture.get(issuer), Some(older_der));
    }

    #[test]
    fn test_invalid_issuer_cert_id() {
        let fixture = Fixture::new();

        let got = fixture.add_crls([UntrustedCrl {
            issuer_cert_id: Bytes::from_static(&[1, 2, 3]),
            crl_der: valid_crl(CA.root()).crl_der,
        }]);

        assert_matches!(got, Err(CrlAcceptError::InvalidIssuerCertId(_)));
    }

    /// The CRL issuer certificate must be locally available.
    #[test]
    fn test_missing_issuer() {
        let chain = TestChain::build(&CA, 1, &ValidChain::default());
        let fixture = Fixture::new();
        let issuer = &chain.intermediates[0];

        let got = fixture.add_crls([valid_crl(issuer)]);

        assert_matches!(
            assert_rejection(got, issuer),
            CrlRejectReason::MissingIssuer
        );
    }

    /// The full chain to the CRL issuer must be locally available.
    #[test]
    fn test_missing_intermediate() {
        let chain = TestChain::build(&CA, 2, &ValidChain::default());
        let fixture = Fixture::new();
        let issuer = &chain.intermediates[1];
        fixture.add_certs([issuer]);

        let got = fixture.add_crls([valid_crl(issuer)]);

        assert_matches!(
            assert_rejection(got, issuer),
            CrlRejectReason::IssuerChainBuild(ChainBuildError::MissingIntermediate(_))
        );
    }

    /// CRLs issued by an untrusted root, or a CA chaining to it, are rejected.
    #[test]
    fn test_untrusted_root() {
        let chain = TestChain::build(&CA2, 1, &ValidChain::default());
        let fixture = Fixture::with_chain(&chain);
        fixture.add_certs([&*chain.root]);

        let issuer = &chain.intermediates[0];
        let got = fixture.add_crls([valid_crl(issuer)]);
        assert_matches!(
            assert_rejection(got, issuer),
            CrlRejectReason::IssuerChainBuild(ChainBuildError::ExcessivelyLongChain)
        );

        // The untrusted root is self-signed, and in the cache.
        let issuer = &*chain.root;
        let got = fixture.add_crls([valid_crl(issuer)]);
        assert_matches!(
            assert_rejection(got, issuer),
            CrlRejectReason::IssuerChainBuild(ChainBuildError::ExcessivelyLongChain)
        );
    }

    /// The validity of the chain to the CRL issuer is not checked when
    /// accepting a CRL - it is delegated to webpki when the CRL is used.
    #[test]
    fn test_issuer_chain_not_verified() {
        let chain = TestChain::build(&CA, 2, &ExpiredIntermediate::new(0));
        let fixture = Fixture::with_chain(&chain);
        let issuer = &chain.intermediates[1];

        let crl = valid_crl(issuer);
        let der = crl.crl_der.clone();
        fixture.add_crls([crl]).expect("chain is not verified");

        assert_eq!(fixture.get(issuer), Some(der));
    }

    /// The CRL AKI is not required to identify the issuer certificate - the CRL
    /// is bound to the issuer by the issuer name and signature.
    #[test]
    fn test_crl_aki_not_checked() {
        let chain = TestChain::build(&CA, 1, &ValidChain::default());
        let fixture = Fixture::with_chain(&chain);
        let issuer = &chain.intermediates[0];

        let der = CrlBuilder::new(issuer)
            .authority_key_id(vec![42; 20])
            .build()
            .as_der()
            .to_vec();

        fixture
            .add_crls([crl_from_bytes(issuer, der.clone())])
            .expect("AKI is not checked");
        assert_eq!(fixture.get(issuer), Some(der.into()));
    }

    /// Two CAs with the same subject name (e.g. a key rotation) each have their
    /// own CRL, and each CRL is retrievable only by the cert ID of its issuer.
    ///
    /// Revocation checking MUST provide [`webpki`] with only the CRLs selected
    /// by issuer cert ID - see [`test_webpki_same_name_crl_selection`].
    #[test]
    fn test_same_name_issuers() {
        let a = CertBuilder::new_intermediate("Intermediate", CA.root()).build();
        let b = CertBuilder::new_intermediate("Intermediate", CA.root()).build();
        assert_eq!(a.cert().subject(), b.cert().subject());

        let fixture = Fixture::new();
        fixture.add_certs([&a, &b]);

        let crl_a = valid_crl(&a);
        let crl_b = valid_crl(&b);
        let der_a = crl_a.crl_der.clone();
        let der_b = crl_b.crl_der.clone();

        fixture.add_crls([crl_a, crl_b]).expect("valid CRLs");

        assert_eq!(fixture.get(&a), Some(der_a));
        assert_eq!(fixture.get(&b), Some(der_b));
    }

    /// [`webpki`] selects the CRL for a certificate by issuer name only, using
    /// the first matching CRL - when given the CRLs of two CAs with the same
    /// subject name, it may select the CRL of the wrong CA and fail the CRL
    /// signature check.
    ///
    /// This is why the [`RevocationStore`] selects CRLs by issuer cert ID,
    /// instead of passing all CRLs to [`webpki`]. If this test fails, the
    /// [`webpki`] CRL selection behaviour has changed.
    #[test]
    fn test_webpki_same_name_crl_selection() {
        let a = CertBuilder::new_intermediate("Intermediate", CA.root()).build();
        let b = CertBuilder::new_intermediate("Intermediate", CA.root()).build();
        let leaf = CertBuilder::new_leaf("Leaf", &a)
            .san("leaf.itsallbroken.com")
            .build();

        let fixture = Fixture::new();
        fixture.add_certs([&a, &b]);
        fixture
            .add_crls([valid_crl(&a), valid_crl(&b)])
            .expect("valid CRLs");

        let crl_a = fixture.store.get(a.cert().cert_id()).unwrap();
        let crl_b = fixture.store.get(b.cert().cert_id()).unwrap();

        let verify = |crls: &[&CertRevocationList<'_>]| {
            let root = CertificateDer::from(CA.root().cert().as_der_slice());
            let anchor = anchor_from_trusted_cert(&root).unwrap();
            let intermediates = [CertificateDer::from(a.cert().as_der_slice())];
            let leaf = CertificateDer::from(leaf.cert().as_der_slice());

            let revocation = RevocationOptionsBuilder::new(crls)
                .unwrap()
                .with_status_policy(UnknownStatusPolicy::Allow)
                .build();

            EndEntityCert::try_from(&leaf)
                .unwrap()
                .verify_for_usage(
                    ALL_VERIFICATION_ALGS,
                    &[anchor],
                    &intermediates,
                    UnixTime::now(),
                    EKUPolicy::RequireCodeSigning,
                    Some(revocation),
                    None,
                )
                .map(|_| ())
        };

        // Only the CRL selected by issuer cert ID is accepted.
        verify(&[crl_a.crl()]).expect("CRL selected by issuer cert ID");

        // Given the CRL of the same-name CA first, webpki selects it.
        assert_matches!(
            verify(&[crl_b.crl(), crl_a.crl()]),
            Err(webpki::Error::InvalidCrlSignatureForPublicKey)
        );
    }
}
