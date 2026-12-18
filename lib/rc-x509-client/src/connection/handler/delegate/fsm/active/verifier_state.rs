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

use hashbrown::{HashMap, hash_map::Entry};
use rc_crypto::{
    Signature,
    certificate::id::{CertId, DangerousComparableId},
    keys::SignatureVerifyErr,
};
use rc_x509_roots::RootCertificate;
use rc_x509_trust::{
    EndpointHostname,
    cert::{UntrustedCert, UntrustedCertBytes},
    chain::{ChainBuildError, ChainVerifyError},
    trust_store::VerificationError,
};
use std::{
    iter,
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio_util::bytes::Bytes;
use tracing::{debug, error, trace, warn};

use crate::{
    Payload,
    codec::{DispatchViolation, ProtocolError, VerifyChainFailed},
    connection::AttestationVerifier,
    host_runtime::CorrelationId,
};

/// A [`Deferred`] verification for a single payload.
///
/// This type captures all inputs necessary to retry verification in the future.
/// All fields are untrusted until successfully verified.
#[derive(Debug)]
pub(crate) struct Deferred {
    /// The raw connection ID this message is targetting.
    pub request_connection_id: Bytes,

    /// The message correlation ID that delivered this payload.
    pub correlation_id: CorrelationId,

    /// The signing / leaf [`CertId`] that is claimed to have produced
    /// `signature` over `payload`.
    pub signing_cert_id: CertId,

    /// The signature over `payload` the signer certificate claims to have
    /// generated.
    pub signature: Signature,

    /// The message payload content.
    pub payload: Payload,
}

/// A set of [`Deferred`] validation requests that have been identified as
/// retryable after previously missing certificates have been obtained.
///
/// This type holds the only copy of the deferred inputs - dropping this type
/// without processing the content causes the in-flight messages to be lost.
///
/// The payloads of entries held by this iterator count towards the
/// [`DeferredVerifierState`] pending limit until they are yielded (or this
/// iterator is dropped).
///
/// # Deferred Limit Interaction
///
/// When [`Self::next()`] is called, the in-flight [`DeferredVerifierState`]
/// payload bytes is decremented. This value is re-incremented once
/// [`DeferredVerifierState::verify_or_defer()`] is called.
///
#[derive(Debug)]
#[must_use = "dropping deferred validation iterator loses in-flight messages"]
pub(super) struct DeferredValidations {
    iter: iter::Flatten<std::vec::IntoIter<Vec<Deferred>>>,

    /// The number of entries in `iter` not yet yielded.
    remaining: usize,

    /// The total payload size (in bytes) of entries in `iter` not yet yielded.
    remaining_bytes: usize,

    /// The [`DeferredVerifierState`] pending byte count, decremented by the
    /// payload size of each entry as it leaves this iterator.
    pending_bytes: Arc<AtomicUsize>,
}

impl Iterator for DeferredValidations {
    type Item = Deferred;

    fn next(&mut self) -> Option<Self::Item> {
        let v = self.iter.next()?;
        let n = v.payload.len();
        self.remaining -= 1;
        self.remaining_bytes -= n;
        self.pending_bytes.fetch_sub(n, Ordering::Relaxed);
        Some(v)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl ExactSizeIterator for DeferredValidations {}

impl Drop for DeferredValidations {
    fn drop(&mut self) {
        if self.remaining > 0 {
            warn!(
                n_dropped = %self.remaining,
                n_bytes = %self.remaining_bytes,
                "dropping unprocessed deferred validations"
            );
        }

        // Any entries not yielded are lost, and no longer pending.
        self.pending_bytes
            .fetch_sub(self.remaining_bytes, Ordering::Relaxed);
    }
}

/// The reason for a verification failure.
///
/// If [`Self::MissingCert`] is returned, subsequent calls for the same signer
/// [`CertId`] will return [`Self::AlreadyMissingCert`] until the deferred
/// payloads are taken using [`DeferredVerifierState::add_certs()`].
#[derive(Debug)]
pub(super) enum VerifyFailure {
    /// The specified [`CertId`] is not known locally, so the verification
    /// cannot complete.
    ///
    /// Fetch this certificate and call [`DeferredVerifierState::add_certs()`]
    /// to complete verification.
    MissingCert {
        /// The certificate that is required for verification to complete.
        ///
        /// This may be a leaf or intermediate certificate. It may or may not
        /// exist (i.e. if an attacker injects a fraudulent dispatch request).
        missing_cert_id: CertId,

        /// The number of deferred payloads waiting for this [`CertId`] in order
        /// to complete verification.
        deferred_count: NonZeroUsize,

        /// True if this dispatch was the first verification to be deferred for
        /// `missing_cert_id`.
        ///
        /// This should be used to avoid sending repeated requests to the
        /// backend; the caller that receives a true value for this flag is
        /// responsible for submitting the cert fetch request.
        is_first_for_this_cert: bool,
    },

    /// Verification could not complete due to a missing certificate, but the
    /// maximum total payload size of pending [`Deferred`] verifications would
    /// be exceeded and the payload was dropped.
    ///
    /// The payload was not delivered.
    DeferredLimitReached {
        /// The certificate that is required for verification to complete.
        missing_cert_id: CertId,
    },

    /// The verification failed for a terminal reason and the included
    /// [`ProtocolError`] should be returned to the server.
    Rejected(Box<ProtocolError>),
}

/// A [`DeferredVerifierState`] adds stateful payload verification to an
/// underlying stateless [`AttestationVerifier`] for verification requests that
/// cannot complete due to missing local certificates.
///
/// In order for a (valid) [`DeferredVerifierState::verify_or_defer()`] call to
/// complete successfully, all certificates from root to leaf must be locally
/// available to the [`AttestationVerifier`]. If there are one or more missing
/// certificates, this type tracks the in-flight request state and returns it
/// for reprocessing once the missing certificate is fed into
/// [`DeferredVerifierState::add_certs()`] in the future.
///
/// # Bounds
///
/// ## Max Verification Attempts
///
/// This type does not constrain the number of attempts to validate a specific
/// [`Deferred`] payload. Instead this is bounded indirectly by the chain length
/// enforced within the [`AttestationVerifier`] itself, meaning any valid chain
/// will eventually be processed, and maliciously constructed requests will fail
/// with a chain length error after bounded validation attempts.
///
/// ## Max Pending Payload Bytes
///
/// The (approximate) total [`Payload`] size (in bytes) of [`Deferred`]
/// verifications pending at any one time is bounded by the limit passed to
/// [`Self::new()`]. A payload that would cause the limit to be
/// exceeded is rejected, returning [`VerifyFailure::DeferredLimitReached`].
///
/// Pending verifications include both those waiting on a missing certificate,
/// and those "in-flight" within a [`DeferredValidations`] returned by
/// [`Self::add_certs()`] that have not yet been yielded by the iterator.
///
/// # Concurrent Use
///
/// A previously deferred payload that is revalidated is never rejected under
/// single threaded workload, but limit enforcement is approximate under
/// concurrent use (i.e. with per-call mutex locks) and a previously deferred
/// payload MAY be rejected later during re-verification.
#[derive(Debug)]
pub(super) struct DeferredVerifierState {
    deferred: HashMap<DangerousComparableId<'static, CertId>, Vec<Deferred>>,

    /// The total payload size (in bytes) of [`Deferred`] entries in `deferred`
    /// plus those not yet yielded by any outstanding [`DeferredValidations`].
    pending_bytes: Arc<AtomicUsize>,

    /// The maximum value of `pending_bytes` permitted when deferring a new
    /// verification.
    max_pending_bytes: usize,
}

impl DeferredVerifierState {
    /// Initialise a new [`DeferredVerifierState`] that bounds the total payload
    /// size of pending [`Deferred`] verifications to `max_pending_bytes`.
    pub(super) fn new(max_pending_bytes: usize) -> Self {
        Self {
            deferred: HashMap::default(),
            pending_bytes: Arc::default(),
            max_pending_bytes,
        }
    }

    /// Add `unparsed_certs` to `verifier`, returning a set of
    /// [`DeferredValidations`] if one or more certificates have previously
    /// blocked a verification from proceeding.
    ///
    /// # Deferred Validations
    ///
    /// If this call returns [`Some`] with a set of [`DeferredValidations`], the
    /// caller MUST process them as soon as reasonably possible.
    ///
    /// Failing to process the [`DeferredValidations`] causes the in-flight
    /// message state to be lost, and any delay in processing manifests as
    /// message latency.
    ///
    /// # Errors
    ///
    /// If an error is returned, any deferred validations that could have
    /// continued are lost and the [`DeferredVerifierState`] should be
    /// considered poisoned and unusable (consistent with the client failure
    /// mode of "disconnect and reset" when a bad cert is sent by the server).
    #[must_use = "dropping deferred validation iterator loses in-flight messages"]
    pub(crate) fn add_certs<V>(
        &mut self,
        verifier: &V,
        unparsed_certs: Vec<UntrustedCertBytes>,
    ) -> Result<Option<DeferredValidations>, Box<ProtocolError>>
    where
        V: AttestationVerifier,
    {
        debug!(n = unparsed_certs.len(), "processing batched cert push");

        let mut to_verify = Vec::new();
        let mut deferred_count = 0;
        let mut deferred_payload_bytes = 0;

        let mut certs = Vec::with_capacity(unparsed_certs.len());
        for bytes in unparsed_certs {
            let cert = match UntrustedCertBytes::parse(bytes) {
                Ok(v) => v,
                Err(e) => {
                    error!(error=%e, "failed to parse certificate");

                    return Err(Box::new(ProtocolError::CertPush(
                        crate::codec::CertPushViolation::InvalidDer(e.to_string()),
                    )));
                }
            };

            let cert_id = cert.cert_id();

            trace!(
                %cert_id,
                "successfully parsed untrusted cert",
            );

            if let Some(v) = self.deferred.remove(cert_id) {
                let this_bytes = v.iter().map(|d| d.payload.len()).sum::<usize>();
                debug!(
                    %cert_id,
                    n_deferred = v.len(),
                    payload_bytes_deferred = %this_bytes,
                    "pushed cert will be used for deferred verification"
                );

                deferred_count += v.len();
                deferred_payload_bytes += this_bytes;
                to_verify.push(v);
            }

            certs.push(cert);
        }

        if let Err(e) = verifier.add(certs.into_iter()) {
            error!(error=%e, "duplicate cert ID in certificate push");

            return Err(Box::new(ProtocolError::CertPush(
                crate::codec::CertPushViolation::DuplicateCertId(
                    e.0.as_dangerous_comparable().as_bytes().to_vec(),
                ),
            )));
        }

        if to_verify.is_empty() {
            return Ok(None);
        }

        // Entries move from `deferred` into the returned iterator, so the
        // pending byte count is unchanged.
        Ok(Some(DeferredValidations {
            iter: to_verify.into_iter().flatten(),
            remaining: deferred_count,
            remaining_bytes: deferred_payload_bytes,
            pending_bytes: Arc::clone(&self.pending_bytes),
        }))
    }

    /// Attempt to authenticate `payload` using `verifier`.
    ///
    /// There are three high level outcomes to this call:
    ///
    ///  1. Payload is verified (happy path): the payload is valid and
    ///     authentic, and should be dispatched to the host application.
    ///
    ///  2. Payload is identified as invalid / untrusted: the client should
    ///     refuse to process this untrusted payload.
    ///
    ///  3. Local state is missing, preventing verification from completing. The
    ///     payload authenticity is unknown.
    ///
    /// This call only ever returns [`Ok`] when the payload is known to be
    /// trustworthy (outcome 1).
    ///
    /// If this call returns [`Err`] with [`VerifyFailure::MissingCert`] then
    /// the verification cannot complete until the referenced certificate is
    /// obtained, and the request (payload + verification inputs) is retained
    /// internally until the appropriate certificate is passed to
    /// [`Self::add_certs()`] (outcome 3).
    ///
    /// If this call returns [`Err`] with [`VerifyFailure::DeferredLimitReached`]
    /// then verification could not complete due to a missing certificate, but
    /// deferring it would exceed the maximum pending payload bytes (see
    /// [`Self::new()`]), so the payload was dropped.
    ///
    /// If this call returns [`Err`] with any other [`VerifyFailure`], then
    /// `payload` is untrusted (potentially proven as fraudulent) and must not
    /// be delivered to the host application (outcome 2).
    #[allow(clippy::too_many_arguments)] // Newtypes help
    pub(crate) fn verify_or_defer<V>(
        &mut self,
        verifier: &V,
        endpoint_hostname: &EndpointHostname,
        request_connection_id: Bytes,
        correlation_id: CorrelationId,
        signing_cert_id: CertId,
        signature: Signature,
        payload: Payload,
    ) -> Result<Payload, VerifyFailure>
    where
        V: AttestationVerifier,
    {
        match verifier.verify(&signing_cert_id, &signature, &payload, endpoint_hostname) {
            Ok(v) => v,
            Err(VerificationError::MissingLeafCert(missing_cert_id)) => {
                // The signing cert isn't in the local cache.
                //
                // Defer verification until the appropriate cert is pushed by
                // the server.
                return Err(self.add_deferred(
                    missing_cert_id,
                    Deferred {
                        request_connection_id,
                        correlation_id,
                        signing_cert_id,
                        signature,
                        payload,
                    },
                ));
            }
            Err(VerificationError::ChainBuild(ChainBuildError::MissingIntermediate(
                missing_cert_id,
            ))) => {
                // The specified intermediate cert isn't in the local cache.
                //
                // Defer verification until the appropriate cert is pushed by
                // the server.
                return Err(self.add_deferred(
                    missing_cert_id.as_cert_id().to_owned(),
                    Deferred {
                        request_connection_id,
                        correlation_id,
                        signing_cert_id,
                        signature,
                        payload,
                    },
                ));
            }
            Err(VerificationError::ChainBuild(ChainBuildError::ExcessivelyLongChain)) => {
                // No candidate chain could be built, because the number of
                // intermediates exceeds the maximum allowed chain length.
                return Err(VerifyFailure::Rejected(Box::new(ProtocolError::Dispatch(
                    correlation_id,
                    DispatchViolation::ExcessivelyLongChain {
                        leaf_cert_id: signing_cert_id.as_dangerous_comparable().as_bytes().into(),
                    },
                ))));
            }
            Err(VerificationError::ChainVerify {
                root_cert,
                intermediates,
                leaf_cert,
                error,
            }) => {
                // Verifying chain trust failed, and "error" describes why.
                return Err(VerifyFailure::Rejected(Box::new(
                    chain_verify_error_to_protocol_violation(
                        correlation_id,
                        root_cert,
                        intermediates,
                        leaf_cert,
                        error,
                    ),
                )));
            }
            Err(VerificationError::Signature(SignatureVerifyErr)) => {
                // The signature does not match the payload.
                return Err(VerifyFailure::Rejected(Box::new(ProtocolError::Dispatch(
                    correlation_id,
                    DispatchViolation::SignatureMismatch,
                ))));
            }
        };

        Ok(payload)
    }

    /// Private helper to register a [`Deferred`] to be processed once
    /// `missing_cert_id` is observed, if doing so does not exceed the maximum
    /// pending payload bytes.
    fn add_deferred(&mut self, missing_cert_id: CertId, params: Deferred) -> VerifyFailure {
        let max_pending_bytes = self.max_pending_bytes;
        let payload_bytes = params.payload.len();
        let pending_bytes = self.pending_bytes.load(Ordering::Relaxed);

        if pending_bytes.saturating_add(payload_bytes) > max_pending_bytes {
            warn!(
                %missing_cert_id,
                correlation_id=%params.correlation_id,
                pending_bytes,
                payload_bytes,
                max_pending_bytes,
                "deferred verification limit reached"
            );
            return VerifyFailure::DeferredLimitReached { missing_cert_id };
        }

        let total_pending_bytes = self
            .pending_bytes
            .fetch_add(payload_bytes, Ordering::Relaxed);

        debug!(
            %total_pending_bytes,
            %payload_bytes,
            cert_id = %params.signing_cert_id,
            correlation_id = %params.correlation_id,
            "deferred payload verification"
        );

        let entry = self
            .deferred
            .entry(missing_cert_id.as_dangerous_comparable().into_owned());

        let is_first_for_this_cert = matches!(entry, Entry::Vacant(_));

        let queue = entry.or_default();
        queue.push(params);

        VerifyFailure::MissingCert {
            missing_cert_id,
            deferred_count: NonZeroUsize::new(queue.len()).unwrap(),
            is_first_for_this_cert,
        }
    }
}

/// Convert a [`ChainVerifyError`] into a [`ProtocolError`] with the associated
/// reporting context.
fn chain_verify_error_to_protocol_violation(
    correlation_id: CorrelationId,
    root_cert: Box<RootCertificate>,
    intermediates: Vec<Arc<UntrustedCert>>,
    leaf_cert: Arc<UntrustedCert>,
    error: ChainVerifyError,
) -> ProtocolError {
    ProtocolError::Dispatch(
        correlation_id,
        DispatchViolation::VerifyChainFailed(VerifyChainFailed {
            root_cert_id: root_cert
                .cert_id()
                .as_dangerous_comparable()
                .as_bytes()
                .into(),
            intermediate_cert_id: intermediates
                .into_iter()
                .map(|v| v.cert_id().as_dangerous_comparable().as_bytes().into())
                .collect(),
            leaf_cert_id: leaf_cert
                .cert_id()
                .as_dangerous_comparable()
                .as_bytes()
                .into(),
            error,
        }),
    )
}

#[cfg(test)]
mod tests {
    use crate::{connection::mock_verifier::MockVerifier, tests::arbitrary_bytes};

    use super::*;

    use assert_matches::assert_matches;
    use hashbrown::HashSet;
    use proptest::{prelude::*, sample};
    use rc_crypto::certificate::Certificate;
    use rc_x509_test_helpers::test_issuer::{
        CertBuilder, TestCA, TestChain, ValidChain, arbitrary_chain,
    };
    use rc_x509_trust::trust_store::{MemoryCertCache, TrustStore};
    use tokio_util::bytes::Bytes;

    static CA: TestCA = TestCA::new();
    const CORRELATION_ID: CorrelationId = CorrelationId::new(42);
    const CONNECTION_ID: Bytes = Bytes::from_static(b"bananas");

    /// A happy-path test where the [`DeferredVerifierState`] has nothing to do;
    /// the payload is passed to the underlying [`AttestationVerifier`] which
    /// signals the payload is trusted.
    #[test]
    fn test_immediate_verify() {
        let mut verifier = DeferredVerifierState::new(usize::MAX);
        let hostname = EndpointHostname::try_from("itsallbroken.com".to_string()).unwrap();

        let mock = MockVerifier::default().with_verify_ret([Ok(())]);
        let chain = TestChain::default();
        let payload = vec![42; 100];

        let got = verifier
            .verify_or_defer(
                &mock,
                &hostname,
                CONNECTION_ID.clone(),
                CORRELATION_ID,
                chain.leaf.cert().cert_id().to_owned(),
                Signature::try_from([13_u8; 100].as_slice()).unwrap(),
                Payload::from(payload.clone()),
            )
            .expect("must succeed");

        assert_eq!(got.as_bytes(), payload.as_slice());
    }

    proptest! {
        /// Drive the expected "discover missing cert -> ask for cert -> repeat
        /// until success" process for deferred verifications, for every cert in
        /// a randomised chain, until verification success (as an integration
        /// test the real trust store verifier).
        #[test]
        fn prop_deferred_verify_integration(
            chain in arbitrary_chain(&CA, 0..=5_u8, ValidChain::default()),
            payload in arbitrary_bytes(0..257),
        ) {
            test_prop_deferred_verify_integration(chain, payload);
        }

        /// Pushing a batch of certificates containing one unparsable DER input
        /// causes an error to be returned.
        #[test]
        fn prop_add_bad_certs(
            chain in arbitrary_chain(&CA, 0..=5_u8, ValidChain::default()),
            bad_der in arbitrary_bytes(0..32),
            position in any::<prop::sample::Index>(),
        ) {
            test_prop_add_bad_certs(chain, bad_der, position);
        }

        /// Generates a random set of chains for the same root, and then derives
        /// a random set of "push cert" and "dispatch" operations to apply to
        /// the verifier state.
        ///
        /// This effectively randomises cert pushes and dispatch requests,
        /// ensuring all dispatches eventually complete (once all certs it asks
        /// for are delivered) and that the deferred payload limit is respected
        /// at all times; if a dispatch request would exceed the limit it is
        /// immediately rejected.
        ///
        /// This runs in conjunction with the real [`TrustStore`] verifier,
        /// ensuring they integrate correctly.
        #[test]
        fn prop_deferred_payload_limit(
            (certs, ops) in prop::collection::vec(
                arbitrary_chain(&CA, 0..=3_u8, ValidChain::default()).prop_map(Arc::new),
                1..=3,
            ).prop_flat_map(|chains| (
                Just(non_root_certs(&chains)),
                prop::collection::vec(arbitrary_op(chains), 0..64),
            )),
        ) {
            test_prop_deferred_payload_limit(certs, ops);
        }
    }

    fn test_prop_deferred_verify_integration(chain: TestChain, input_payload: Bytes) {
        // Init the deferred payload verifier, with a limit that allows exactly
        // one copy of the payload to be deferred - re-deferring the payload
        // yielded from a DeferredValidations must never hit this limit.
        let mut verifier = DeferredVerifierState::new(input_payload.len());
        let hostname = EndpointHostname::try_from("leaf.itsallbroken.com".to_string()).unwrap();

        // And init a real verifier with the test root to ensure the two work
        // together:
        let trust_store = TrustStore::new([chain.root()], MemoryCertCache::new(1024 * 1024));

        // Generate a valid signature from this chain:
        let sig = chain.leaf.sign(&input_payload);

        //
        // There are no certificates in the local cache. Attempting a
        // verification will fail, and ask for the first cert in the chain.
        //
        // When that first cert is provided, verification will fail on the
        // second cert in the chain (from leaf to the root) and so on.
        //

        // Attempt to verify the payload with no certs cached, causing the
        // verification to be retained as a "deferred" validation:
        let err = verifier
            .verify_or_defer(
                &trust_store,
                &hostname,
                CONNECTION_ID.clone(),
                CORRELATION_ID,
                chain.leaf.cert().cert_id().to_owned(),
                sig.clone(),
                Payload::from(input_payload.clone()),
            )
            .expect_err("must fail due to missing cert");

        assert_matches!(err, VerifyFailure::MissingCert {
            deferred_count,
            missing_cert_id,
            is_first_for_this_cert,
        } => {
            // There must be exactly one deferred payload to verify.
            assert_eq!(deferred_count.get(), 1);

            // The error should be asking for the expected cert:
            assert_eq!(
                missing_cert_id.as_dangerous_comparable(),
                chain.leaf.cert().cert_id().as_dangerous_comparable(),
            );

            assert!(is_first_for_this_cert);
        });

        // Add the leaf cert which allows the deferred verifications to be
        // resumed:
        let mut deferred = verifier
            .add_certs(
                &trust_store,
                vec![UntrustedCertBytes::new(chain.leaf.cert().as_der())],
            )
            .expect("adding valid cert bytes must succeed")
            .expect("pending deferred returned");

        // Now repeat the verification and observe that each intermediate from
        // leaf to root is asked for:

        for cert in chain.intermediates.iter().rev() {
            // There should be exactly one verification queued in the set of
            // deferred validations:
            let Deferred {
                request_connection_id,
                correlation_id,
                signing_cert_id,
                signature,
                payload,
            } = deferred.next().expect("deferred entry returned");
            assert!(deferred.next().is_none());

            // Verify the inputs are not modified:
            assert_eq!(request_connection_id, CONNECTION_ID);
            assert_eq!(correlation_id, CORRELATION_ID);
            assert_eq!(
                signing_cert_id.as_dangerous_comparable(),
                chain.leaf.cert().cert_id().as_dangerous_comparable()
            );
            assert_eq!(signature, sig);
            assert_eq!(payload, Payload::from(input_payload.clone()));

            // Attempting to re-verify the payload without the intermediate
            // "cert" causes an error to be returned asking for "cert" to be
            // resolved.
            let err = verifier
                .verify_or_defer(
                    &trust_store,
                    &hostname,
                    request_connection_id,
                    correlation_id,
                    signing_cert_id,
                    signature,
                    payload,
                )
                .expect_err("must fail due to missing cert");

            assert_matches!(err, VerifyFailure::MissingCert {
                missing_cert_id,
                deferred_count,
                is_first_for_this_cert,
            } => {
                // The error should be asking for the expected cert:
                assert_eq!(
                    missing_cert_id.as_dangerous_comparable(),
                    cert.cert().cert_id().as_dangerous_comparable(),
                );

                // There must be exactly one deferred payload to verify.
                assert_eq!(deferred_count.get(), 1);

                // Which means this is the first deferred payload for this cert.
                assert!(is_first_for_this_cert);
            });

            // Inserting this intermediate "cert" allows the verification to
            // succeed next step through the loop:
            deferred = verifier
                .add_certs(
                    &trust_store,
                    vec![UntrustedCertBytes::new(cert.cert().as_der())],
                )
                .expect("adding valid cert bytes must succeed")
                .expect("pending deferred returned");
        }

        // After asking for and having been given all the non-root certificates
        // in the chain, the final validation must succeed:
        let Deferred {
            request_connection_id,
            correlation_id,
            signing_cert_id,
            signature,
            payload,
        } = deferred.next().expect("deferred entry returned");
        assert!(deferred.next().is_none());

        // Attempting to re-verify the payload without the intermediate
        // "cert" causes an error to be returned asking for "cert" to be
        // resolved.
        let payload = verifier
            .verify_or_defer(
                &trust_store,
                &hostname,
                request_connection_id,
                correlation_id,
                signing_cert_id,
                signature,
                payload,
            )
            .expect("must succeed when all certs are known");

        assert_eq!(payload, Payload::from(input_payload));
    }

    fn test_prop_add_bad_certs(chain: TestChain, bad_der: Bytes, position: prop::sample::Index) {
        let mut verifier = DeferredVerifierState::new(usize::MAX);

        // Build a batch of otherwise valid certificates.
        let mut certs = chain
            .intermediates
            .iter()
            .chain(std::iter::once(&chain.leaf))
            .map(|v| UntrustedCertBytes::new(v.cert().as_der()))
            .collect::<Vec<_>>();

        // And insert the bad DER input at an arbitrary position within it
        // (including the end of the batch).
        let idx = position.index(certs.len() + 1);
        certs.insert(idx, UntrustedCertBytes::new(bad_der));

        // The verify() mock is never invoked - the error must be returned
        // before any verification is attempted.
        let mock = MockVerifier::default();

        let err = verifier
            .add_certs(&mock, certs)
            .expect_err("bad DER input must be rejected");

        assert_matches!(
            *err,
            ProtocolError::CertPush(crate::codec::CertPushViolation::InvalidDer(_))
        );
    }

    /// A cert push with two different certificates that have the same cert ID
    /// is a protocol error, in both orders.
    #[test]
    fn test_add_duplicate_cert_id() {
        let signer = CertBuilder::new_leaf("Signer", CA.root())
            .san("leaf.itsallbroken.com")
            .build();

        let mut impostor =
            CertBuilder::new_leaf("Impostor", CA.root()).san("leaf.itsallbroken.com");
        impostor.set_cert_id(
            signer
                .cert()
                .cert_id()
                .as_dangerous_comparable()
                .as_bytes()
                .to_vec(),
        );
        let impostor = impostor.build();

        for order in [[&signer, &impostor], [&impostor, &signer]] {
            let mut verifier = DeferredVerifierState::new(usize::MAX);
            let trust_store = TrustStore::new([CA.root_cert()], MemoryCertCache::new(1024 * 1024));

            let err = verifier
                .add_certs(
                    &trust_store,
                    order
                        .iter()
                        .map(|v| UntrustedCertBytes::new(v.cert().as_der()))
                        .collect(),
                )
                .expect_err("duplicate cert ID must be rejected");

            assert_matches!(
                *err,
                ProtocolError::CertPush(crate::codec::CertPushViolation::DuplicateCertId(id))
                    if id == signer.cert().cert_id().as_dangerous_comparable().as_bytes()
            );
        }
    }

    const DEFERRED_TEST_LIMIT_BYTES: usize = 256;

    /// A random operation to apply to the verifier state.
    #[derive(Debug, Clone)]
    enum Op {
        // Attempt to dispatch this payload.
        Dispatch(Bytes, CertId, Signature),

        // Push this certificate into the local state.
        CertPush(Certificate),
    }

    /// Return all the non-root certs across all `chains`.
    fn non_root_certs(chains: &[Arc<TestChain>]) -> Vec<Certificate> {
        chains
            .iter()
            .flat_map(|c| c.intermediates.iter().chain(iter::once(&c.leaf)))
            .map(|v| v.cert().clone())
            .collect()
    }

    fn arbitrary_op(chains: Vec<Arc<TestChain>>) -> impl Strategy<Value = Op> {
        let certs = non_root_certs(&chains);

        prop_oneof!(
            // Dispatch:
            2 => (
                sample::select(chains),
                arbitrary_bytes(0..=DEFERRED_TEST_LIMIT_BYTES / 2),
            ).prop_map(|(chain, payload)| {
                // Pick a random chain and produce a signature from the leaf.
                let signature = chain.leaf.sign(&payload);
                Op::Dispatch(payload, chain.leaf.cert().cert_id().to_owned(), signature)
            }),

            // Pick a random cert from the set of all certs and push it.
            1 => sample::select(certs).prop_map(Op::CertPush),
        )
    }

    fn test_prop_deferred_payload_limit(certs: Vec<Certificate>, ops: Vec<Op>) {
        let mut verifier = DeferredVerifierState::new(DEFERRED_TEST_LIMIT_BYTES);
        let hostname = EndpointHostname::try_from("leaf.itsallbroken.com".to_string()).unwrap();

        let trust_store = TrustStore::new([CA.root_cert()], MemoryCertCache::new(1024 * 1024));

        assert_eq!(DEFERRED_TEST_LIMIT_BYTES, verifier.max_pending_bytes);

        // Helper to assert expected invariants whenever a new payload is
        // verified, and update a model of the verification state.
        //
        // Returns the verification result.
        let mut deferred_bytes = 0;
        let mut missing_certs = HashSet::new();
        let process = |verifier: &mut DeferredVerifierState,
                       deferred_bytes: &mut usize,
                       missing_certs: &mut HashSet<DangerousComparableId<'static, CertId>>,
                       bytes: Payload,
                       cert_id: CertId,
                       signature: Signature| {
            let this_len = bytes.len();

            let ret = verifier.verify_or_defer(
                &trust_store,
                &hostname,
                CONNECTION_ID.clone(),
                CORRELATION_ID,
                cert_id,
                signature,
                bytes,
            );

            match &ret {
                Ok(_) => {
                    // Success! The payload was never pending, so the pending
                    // byte count is unchanged.
                    assert_eq!(
                        *deferred_bytes,
                        verifier.pending_bytes.load(Ordering::Relaxed)
                    );
                }

                Err(VerifyFailure::MissingCert {
                    missing_cert_id,
                    is_first_for_this_cert,
                    ..
                }) => {
                    *deferred_bytes += this_len;
                    let was_missing = missing_certs
                        .insert(missing_cert_id.as_dangerous_comparable().into_owned());

                    // This payload was queued for deferred validation.
                    assert!(*deferred_bytes <= DEFERRED_TEST_LIMIT_BYTES);
                    assert_eq!(
                        *deferred_bytes,
                        verifier.pending_bytes.load(Ordering::Relaxed)
                    );

                    // The return flag should identify this as the first
                    // deferred payload iff it has not previously asked for this
                    // cert.
                    assert_eq!(was_missing, *is_first_for_this_cert);
                }

                Err(VerifyFailure::DeferredLimitReached { .. }) => {
                    // The limit would be breached by deferring this payload.
                    assert!(*deferred_bytes + this_len > DEFERRED_TEST_LIMIT_BYTES);
                }

                Err(e) => unreachable!("{e:?}"),
            };

            ret
        };

        // Process the randomised operations to push certs / fire dispatch
        // requests.
        //
        // In some test runs, all the certs necessary will be selected for
        // pre-pushing covering the happy path, but in the majority of test
        // cases (probabilistically!) only some or none of the certs in a chain
        // will be pushed prior to a dispatch using that chain. This causes a
        // deferred validation to be enqueued until the required certs are
        // randomly selected to be pushed, or all pending certs are pushed at
        // the end of this test.
        for op in ops {
            // Invariants maintained by the client and test for every op.
            //
            // Zero-length payloads may be deferred, so missing certs do not
            // imply non-zero deferred bytes.
            if missing_certs.is_empty() {
                assert_eq!(deferred_bytes, 0);
            }
            assert!(deferred_bytes <= DEFERRED_TEST_LIMIT_BYTES);
            assert_eq!(
                deferred_bytes,
                verifier.pending_bytes.load(Ordering::Relaxed)
            );

            match op {
                Op::Dispatch(bytes, cert_id, signature) => {
                    let _ = process(
                        &mut verifier,
                        &mut deferred_bytes,
                        &mut missing_certs,
                        Payload::from(bytes),
                        cert_id,
                        signature,
                    );
                }

                Op::CertPush(cert) => {
                    let was_missing = missing_certs
                        .remove(&cert.cert_id().as_dangerous_comparable().into_owned());

                    let deferred = match verifier
                        .add_certs(&trust_store, vec![UntrustedCertBytes::new(cert.as_der())])
                        .expect("valid cert push infallible")
                    {
                        Some(v) => {
                            assert!(was_missing);
                            v
                        }
                        None => {
                            assert!(!was_missing);
                            continue;
                        }
                    };

                    for v in deferred {
                        // Yielded entries are no longer pending.
                        deferred_bytes -= v.payload.len();
                        assert_eq!(
                            deferred_bytes,
                            verifier.pending_bytes.load(Ordering::Relaxed)
                        );

                        let _ = process(
                            &mut verifier,
                            &mut deferred_bytes,
                            &mut missing_certs,
                            v.payload,
                            v.signing_cert_id,
                            v.signature,
                        );
                    }
                }
            }
        }

        // Complete all pending verifications by pushing each missing cert,
        // re-verifying the payloads it unblocks until all verifications
        // complete successfully.
        //
        // This specifically pushes only the certs that are asked for, not the
        // full set, which ensures that this is sufficient to complete verifications.
        while let Some(cert_id) = missing_certs.iter().next().cloned() {
            missing_certs.remove(&cert_id);

            let cert = certs
                .iter()
                .find(|c| c.cert_id().as_dangerous_comparable() == cert_id)
                .expect("missing cert must be from a test chain");

            let deferred = verifier
                .add_certs(&trust_store, vec![UntrustedCertBytes::new(cert.as_der())])
                .expect("valid cert push infallible")
                .expect("missing cert must have pending deferred verifications");

            for v in deferred {
                // Yielded entries are no longer pending.
                deferred_bytes -= v.payload.len();

                // Either verified, or re-deferred waiting on the next cert in
                // the chain - never dropped.
                assert_matches!(
                    process(
                        &mut verifier,
                        &mut deferred_bytes,
                        &mut missing_certs,
                        v.payload,
                        v.signing_cert_id,
                        v.signature,
                    ),
                    Ok(_) | Err(VerifyFailure::MissingCert { .. })
                );
            }
        }

        // No verifications remain pending.
        assert!(verifier.deferred.is_empty());
        assert_eq!(verifier.pending_bytes.load(Ordering::Relaxed), 0);
    }
}
