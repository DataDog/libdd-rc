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

//! Option A size prototype. Same API shape as `ddrc_thin::verify`.
#![no_std]

use core::time::Duration;
use ddrc_thin::{CertSource, Kind, cert};
use pki_types::{CertificateDer, ServerName, SignatureVerificationAlgorithm, UnixTime};
use webpki::{EndEntityCert, Error, KeyUsage};

const EKU_CODE_SIGNING: &[u8] = &[43, 6, 1, 5, 5, 7, 3, 3];
const MAX_INTERMEDIATES: usize = 6;

/// Finds the DER of the certificate with this SKI. Roots: the first match wins
/// (libdd-rc `RootSet`), and a root can have no AKI ([`cert::parse_anchor`]).
/// Other certificates: the last match wins (the cache replaces on insert).
fn find<'a>(s: &impl CertSource<'a>, ski: &[u8], root: bool) -> Option<(&'a [u8], cert::Cert<'a>)> {
    let load = if root {
        cert::parse_anchor
    } else {
        cert::parse
    };
    let mut found = None;
    s.for_each(&mut |d| {
        if let Ok(c) = load(d)
            && c.ski == ski
        {
            found = Some((d, c));
            return !root;
        }
        true
    });
    found
}

fn map(e: Error) -> Kind {
    match e {
        Error::BadDer
        | Error::BadDerTime
        | Error::EmptyEkuExtension
        | Error::ExtensionValueInvalid
        | Error::InvalidCertValidity
        | Error::InvalidSerialNumber
        | Error::InvalidNetworkMaskConstraint
        | Error::MalformedDnsIdentifier
        | Error::MalformedExtensions
        | Error::MalformedNameConstraint
        | Error::SignatureAlgorithmMismatch
        | Error::TrailingData(..) => Kind::CertMalformed,
        Error::InvalidSignatureForPublicKey => Kind::CertSignatureInvalid,
        Error::MaximumNameConstraintComparisonsExceeded
        | Error::MaximumPathBuildCallsExceeded
        | Error::MaximumPathDepthExceeded
        | Error::MaximumSignatureChecksExceeded => Kind::ChainWalkLimits,
        Error::CertExpired { .. } => Kind::CertExpired,
        Error::CertNotValidYet { .. } => Kind::CertFutureValidity,
        Error::UnknownIssuer => Kind::ChainBuildingMismatch,
        Error::NameConstraintViolation => Kind::ChainNameConstraint,
        Error::PathLenConstraintViolated => Kind::PathLen,
        Error::CaUsedAsEndEntity => Kind::SignerIsCa,
        Error::EndEntityUsedAsCa => Kind::IntermediateNotCa,
        Error::CertNotValidForName(..) => Kind::LeafNameMismatch,
        Error::RequiredEkuNotFoundContext(..) => Kind::RequiredEku,
        _ => Kind::Unsupported,
    }
}

/// The payload signature check: `(leaf key bits, payload, signature) -> valid`.
/// The key is an uncompressed SEC1 P-256 point and the signature is ASN.1 DER
/// (ECDSA P-256 with SHA-256), as libdd-rc `rc-crypto` uses.
pub type PayloadVerify<'a> = dyn FnMut(&[u8], &[u8], &[u8]) -> bool + 'a;

/// The libdd-rc order: setup (roots, hostname), envelope, leaf, chain, webpki, payload.
#[allow(clippy::too_many_arguments)]
pub fn verify<'a>(
    roots: &impl CertSource<'a>,
    certs: &impl CertSource<'a>,
    hostname: &[u8],
    now: u64,
    payload: &[u8],
    envelope: &[u8],
    algs: &[&dyn SignatureVerificationAlgorithm],
    payload_ok: &mut PayloadVerify<'_>,
) -> Kind {
    if !roots.for_each(&mut |d| cert::parse_anchor(d).is_ok()) {
        return Kind::SetupRootRejected;
    }
    let Some(name) = core::str::from_utf8(hostname)
        .ok()
        .and_then(|h| ServerName::try_from(h).ok())
    else {
        return Kind::SetupHostname;
    };
    let env = match ddrc_thin::decode_envelope(envelope) {
        Ok(e) => e,
        Err(k) => return k,
    };
    let Some((leaf_der, leaf)) = find(certs, env.cert_id, false) else {
        return Kind::MissingLeafCert;
    };

    // libdd-rc `build_unverified_chain_for`: AKI to SKI, roots first.
    let mut inter: [&[u8]; MAX_INTERMEDIATES] = [&[]; MAX_INTERMEDIATES];
    let mut len = 0;
    let mut aki = leaf.aki;
    let root_der = loop {
        if let Some((d, _)) = find(roots, aki, true) {
            break d;
        }
        if len >= MAX_INTERMEDIATES {
            return Kind::ChainBuild;
        }
        let Some((d, c)) = find(certs, aki, false) else {
            return Kind::ChainBuild;
        };
        inter[len] = d;
        len += 1;
        aki = c.aki;
    };

    let root = CertificateDer::from(root_der);
    let Ok(anchor) = webpki::anchor_from_trusted_cert(&root) else {
        return Kind::SetupRootRejected;
    };
    let ders: [CertificateDer<'_>; MAX_INTERMEDIATES] =
        core::array::from_fn(|i| CertificateDer::from(inter[i]));
    let leaf_cert = CertificateDer::from(leaf_der);
    let ee = match EndEntityCert::try_from(&leaf_cert) {
        Ok(e) => e,
        Err(e) => return map(e),
    };
    let time = UnixTime::since_unix_epoch(Duration::from_secs(now));
    if let Err(e) = ee.verify_for_usage(
        algs,
        &[anchor],
        &ders[..len],
        time,
        KeyUsage::required_if_present(EKU_CODE_SIGNING),
        None,
        None,
    ) {
        return map(e);
    }
    if let Err(e) = ee.verify_is_valid_for_subject_name(&name) {
        return map(e);
    }
    if !payload_ok(leaf.key, payload, env.signature) {
        return Kind::Signature;
    }
    Kind::Accepted
}
