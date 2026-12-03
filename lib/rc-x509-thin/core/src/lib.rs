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

//! `ddrc-thin`: a verify core for RC detached signatures.
//!
//! It implements libdd-rc `rc_x509_trust::TrustStore::verify` (commit
//! `15f78ce`) and the envelope checks of `rc-x509-client`
//! `Active::handle_dispatch`: the `DetachedSignature` envelope (prost rules),
//! the leaf lookup by SKI, the AKI-to-SKI chain to a trusted root, the webpki
//! 0.103 chain rules, the codeSigning EKU rule, the DNS SAN pin and the
//! payload signature (ECDSA P-256 with SHA-256, ASN.1 DER).
//!
//! The crate is `no_std`, does not allocate and has no dependencies. It has no
//! platform code. The caller gives:
//! - the certificates, through [`CertSource`] (for example a cache keyed by SKI),
//! - the crypto, through [`Crypto`],
//! - the clock, as Unix seconds.
//!
//! Certificate signature algorithms: ECDSA P-256 with SHA-256 by default.
//! The `all-algs` feature adds the other algorithms of libdd-rc
//! `ALLOWED_SIGNATURE_ALGORITHMS` (ECDSA P-256/P-384/P-521 with SHA-256/384/512,
//! Ed25519, RSA PKCS#1 with SHA-256/384/512). The core only selects the
//! algorithm. The [`Crypto`] implementation does the math and the key checks.

#![cfg_attr(not(test), no_std)]

pub mod cert;
pub mod der;
pub mod dns;
#[cfg(feature = "ip-hosts")]
pub mod ip;

use cert::Cert;
use der::{R, Reader};

/// The result of a verification. The numbers are part of the FFI contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum Kind {
    Accepted = 0,
    /// The envelope does not decode, the signature is empty or longer than
    /// 120 bytes, or `cert_id` is not 16 to 64 bytes (libdd-rc `Envelope:*`).
    MalformedEnvelope = 1,
    MissingLeafCert = 2,
    ChainBuild = 3,
    CertMalformed = 4,
    CertSignatureInvalid = 5,
    SignerIsCa = 6,
    IntermediateNotCa = 7,
    CertExpired = 8,
    CertFutureValidity = 9,
    LeafNameMismatch = 10,
    ChainNameConstraint = 11,
    PathLen = 12,
    RequiredEku = 13,
    ChainBuildingMismatch = 14,
    Unsupported = 15,
    ChainWalkLimits = 16,
    Signature = 17,
    /// A NULL pointer or a bad argument at the FFI boundary.
    InvalidArgument = 18,
    /// A trusted root does not load (libdd-rc `Setup:RootRejected`).
    SetupRootRejected = 19,
    /// The endpoint hostname is not a DNS name (libdd-rc `Setup:Hostname`).
    SetupHostname = 20,
    /// The verifier panicked. Only an FFI entry point with a panic boundary
    /// returns it. The result is a reject.
    InternalError = 21,
    /// The host crypto callback is not available (for example, a JNI method
    /// that R8 removed). The result is a reject.
    CallbackMissing = 22,
}

impl Kind {
    /// The libdd-rc error kind, in the format of `libdd_rc_error` in the vectors.
    pub fn libdd_rc_error(self) -> Option<&'static str> {
        Some(match self {
            Kind::Accepted => return None,
            Kind::MalformedEnvelope => "Envelope",
            Kind::MissingLeafCert => "MissingLeafCert",
            Kind::ChainBuild => "ChainBuild",
            Kind::CertMalformed => "ChainVerify:CertMalformed",
            Kind::CertSignatureInvalid => "ChainVerify:CertSignatureInvalid",
            Kind::SignerIsCa => "ChainVerify:SignerIsCa",
            Kind::IntermediateNotCa => "ChainVerify:IntermediateNotCa",
            Kind::CertExpired => "ChainVerify:CertExpired",
            Kind::CertFutureValidity => "ChainVerify:CertFutureValidity",
            Kind::LeafNameMismatch => "ChainVerify:LeafNameMismatch",
            Kind::ChainNameConstraint => "ChainVerify:ChainNameConstraint",
            Kind::PathLen => "ChainVerify:PathLen",
            Kind::RequiredEku => "ChainVerify:RequiredEKU",
            Kind::ChainBuildingMismatch => "ChainVerify:ChainBuildingMismatch",
            Kind::Unsupported => "ChainVerify:Unsupported",
            Kind::ChainWalkLimits => "ChainVerify:ChainWalkLimits",
            Kind::Signature => "Signature",
            Kind::InvalidArgument => "InvalidArgument",
            Kind::SetupRootRejected => "Setup:RootRejected",
            Kind::SetupHostname => "Setup:Hostname",
            Kind::InternalError => "InternalError",
            Kind::CallbackMissing => "CallbackMissing",
        })
    }
}

/// A signature algorithm, as webpki selects it from the AlgorithmIdentifiers.
/// The numbers are part of the FFI contract (`DDTHIN_ALG_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum Algorithm {
    EcdsaP256Sha256,
    EcdsaP256Sha384,
    EcdsaP256Sha512,
    EcdsaP384Sha256,
    EcdsaP384Sha384,
    EcdsaP384Sha512,
    EcdsaP521Sha256,
    EcdsaP521Sha384,
    EcdsaP521Sha512,
    Ed25519,
    /// RSA PKCS#1 v1.5. The key must have 2048 to 8192 bits.
    RsaPkcs1Sha256,
    RsaPkcs1Sha384,
    RsaPkcs1Sha512,
}

/// The crypto of the platform (or of libdd-rc: aws-lc-rs).
pub trait Crypto {
    /// Verifies `signature` over `message`. `public_key` is the content of the
    /// subjectPublicKey BIT STRING: an uncompressed SEC1 point for ECDSA, the
    /// 32-byte key for Ed25519, an RSAPublicKey for RSA. ECDSA signatures are
    /// ASN.1 DER. Returns false for a bad key or a bad signature encoding, and
    /// for an algorithm that the implementation does not support.
    fn verify(
        &mut self,
        alg: Algorithm,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> bool;

    /// The mobile policy (`mobile-p256` profile of the rc-detached corpus): each
    /// certificate on the path below the root (the leaf and each intermediate)
    /// has an ecdsa-with-SHA256 signature and an EC P-256 issuer key. When the
    /// chain passes every libdd-rc check and breaks this policy, the result is
    /// `ChainVerify:Unsupported`. The leaf key is never checked: the payload
    /// uses only the leaf key bits, as in libdd-rc. The default (false) is the
    /// libdd-rc behavior.
    fn p256_only(&self) -> bool {
        false
    }
}

/// A set of certificates, found by Subject Key Identifier.
pub trait CertSource<'a> {
    /// Returns the loaded certificate with this SKI, if any.
    fn find(&self, ski: &[u8]) -> Option<Cert<'a>>;
    /// Calls `f` for each certificate DER (used to check the trusted roots).
    fn for_each(&self, f: &mut dyn FnMut(&'a [u8]) -> bool) -> bool;
}

/// A list of DER certificates, each one after a 4-byte little-endian length.
/// For a duplicate SKI, the last certificate wins. A certificate that does not
/// load is skipped. This is the FFI format.
#[derive(Clone, Copy)]
pub struct CertList<'a>(pub &'a [u8]);

impl<'a> CertSource<'a> for CertList<'a> {
    fn find(&self, ski: &[u8]) -> Option<Cert<'a>> {
        find_in(self, ski)
    }

    fn for_each(&self, f: &mut dyn FnMut(&'a [u8]) -> bool) -> bool {
        let mut b = self.0;
        while let Some((n, rest)) = b.split_first_chunk::<4>() {
            let Some((d, rest)) = rest.split_at_checked(u32::from_le_bytes(*n) as usize) else {
                return false;
            };
            if !f(d) {
                return false;
            }
            b = rest;
        }
        b.is_empty()
    }
}

/// A slice of DER certificates. The same rules as [`CertList`].
#[derive(Clone, Copy)]
pub struct Slices<'a>(pub &'a [&'a [u8]]);

impl<'a> CertSource<'a> for Slices<'a> {
    fn find(&self, ski: &[u8]) -> Option<Cert<'a>> {
        find_in(self, ski)
    }

    fn for_each(&self, f: &mut dyn FnMut(&'a [u8]) -> bool) -> bool {
        self.0.iter().all(|d| f(d))
    }
}

fn find_in<'a>(s: &impl CertSource<'a>, ski: &[u8]) -> Option<Cert<'a>> {
    let mut found = None;
    s.for_each(&mut |d| {
        if let Ok(c) = cert::parse(d)
            && c.ski == ski
        {
            found = Some(c);
        }
        true
    });
    found
}

/// A decoded `rc.x509.signature.v1.DetachedSignature`.
#[derive(Clone, Copy, Debug)]
pub struct Envelope<'a> {
    pub cert_id: &'a [u8],
    pub signature: &'a [u8],
}

/// libdd-rc `MAX_INTERMEDIATES`.
const MAX_INTERMEDIATES: usize = 6;
/// libdd-rc `Signature` maximum length.
const MAX_SIGNATURE: usize = 120;
/// webpki `Budget::name_constraint_comparisons`.
const NC_BUDGET: u32 = 250_000;
/// prost `RECURSION_LIMIT`.
const RECURSION_LIMIT: u32 = 100;

const EKU_CODE_SIGNING: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03];

/// Verifies `payload` with a serialized `DetachedSignature`, in the order of
/// libdd-rc: setup, envelope, then [`verify_detached`].
pub fn verify<'a>(
    roots: &impl CertSource<'a>,
    certs: &impl CertSource<'a>,
    hostname: &[u8],
    now: u64,
    payload: &[u8],
    envelope: &[u8],
    crypto: &mut impl Crypto,
) -> Kind {
    let r = check_setup(roots, hostname)
        .and_then(|()| decode_envelope(envelope))
        .and_then(|e| verify_detached(roots, certs, hostname, now, payload, e, crypto));
    match r {
        Ok(()) => Kind::Accepted,
        Err(k) => k,
    }
}

/// The checks of the `TrustStore` and `EndpointHostname` constructors.
pub fn check_setup<'a>(roots: &impl CertSource<'a>, hostname: &[u8]) -> R<()> {
    if !roots.for_each(&mut |d| cert::parse(d).is_ok()) {
        return Err(Kind::SetupRootRejected);
    }
    #[cfg(feature = "ip-hosts")]
    if ip::parse(hostname).is_some() {
        return Ok(());
    }
    if !dns::is_valid(hostname, dns::Role::Reference, false) {
        return Err(Kind::SetupHostname);
    }
    Ok(())
}

/// Decodes the envelope with the prost rules, then applies the libdd-rc
/// `Signature` and `CertId` length rules.
pub fn decode_envelope(b: &[u8]) -> R<Envelope<'_>> {
    let (id, sig) = prost_decode(b).ok_or(Kind::MalformedEnvelope)?;
    if sig.is_empty()
        || sig.len() > MAX_SIGNATURE
        || !(cert::MIN_KEY_ID..=cert::MAX_KEY_ID).contains(&id.len())
    {
        return Err(Kind::MalformedEnvelope);
    }
    Ok(Envelope {
        cert_id: id,
        signature: sig,
    })
}

/// libdd-rc `TrustStore::verify`.
pub fn verify_detached<'a>(
    roots: &impl CertSource<'a>,
    certs: &impl CertSource<'a>,
    hostname: &[u8],
    now: u64,
    payload: &[u8],
    env: Envelope,
    crypto: &mut impl Crypto,
) -> R<()> {
    let now = now.min(i64::MAX as u64) as i64;
    // Find the leaf by SKI.
    let leaf = certs.find(env.cert_id).ok_or(Kind::MissingLeafCert)?;

    // Build the chain by AKI to SKI. Roots are checked first at each step.
    let mut path = [leaf; MAX_INTERMEDIATES + 1];
    let mut len = 1;
    let root = loop {
        let aki = path[len - 1].aki;
        if let Some(r) = roots.find(aki) {
            break r;
        }
        if len > MAX_INTERMEDIATES {
            return Err(Kind::ChainBuild);
        }
        path[len] = certs.find(aki).ok_or(Kind::ChainBuild)?;
        len += 1;
    };
    let path = &path[..len];

    // webpki `build_chain_inner`: the checks of each certificate, from the leaf up.
    for (i, c) in path.iter().enumerate() {
        // webpki `verify_cert.rs`: an issuer with the same SPKI and subject as a
        // certificate below it on the path is not a candidate.
        if path[..i]
            .iter()
            .any(|p| p.spki == c.spki && p.subject == c.subject)
        {
            return Err(Kind::ChainBuildingMismatch);
        }
        if let Some(k) = c.deferred {
            return Err(k);
        }
        let (nb, na) = cert::validity(c)?;
        // webpki: expired if now > notAfter, so notAfter itself is valid.
        if now < nb {
            return Err(Kind::CertFutureValidity);
        }
        if now > na {
            return Err(Kind::CertExpired);
        }
        let (is_ca, path_len) = cert::basic_constraints(c)?;
        if i == 0 && is_ca {
            return Err(Kind::SignerIsCa);
        }
        if i > 0 {
            if !is_ca {
                return Err(Kind::IntermediateNotCa);
            }
            if path_len >= 0 && (i as i16 - 1) > path_len {
                return Err(Kind::PathLen);
            }
        }
        // EKU: codeSigning is required when the extension is present, on every
        // certificate in the path (webpki `KeyUsage::required_if_present`).
        if let Some(v) = c.eku {
            let mut r = der::single(v, der::SEQUENCE)?.reader();
            if r.at_end() {
                return Err(Kind::CertMalformed);
            }
            let mut found = false;
            // webpki stops at the first match and does not read the rest.
            while !found && !r.at_end() {
                found = r.read(der::OID)?.val == EKU_CODE_SIGNING;
            }
            if !found {
                return Err(Kind::RequiredEku);
            }
        }
        let issuer = if i + 1 < len { &path[i + 1] } else { &root };
        if c.issuer != issuer.subject {
            return Err(Kind::ChainBuildingMismatch);
        }
    }

    // Certificate signatures, from the root down to the leaf.
    let mut issuer_spki = root.spki;
    for c in path.iter().rev() {
        check_signature(issuer_spki, c, crypto)?;
        issuer_spki = c.spki;
    }

    // Name constraints. The constraints of each CA apply to every certificate below it.
    let mut budget = NC_BUDGET;
    for k in 0..len {
        // The issuers from the root down: root, path[len-1], ..., path[1].
        let ca = if k == 0 { &root } else { &path[len - k] };
        let Some(nc) = ca.name_constraints else {
            continue;
        };
        let (permitted, excluded) = cert::name_constraints(nc)?;
        for c in &path[..len - k] {
            let san = match c.san {
                Some(v) => cert::general_names(v)?,
                None => &[],
            };
            let mut names = Reader::new(san);
            while let Some(n) = cert::next_name(&mut names, false) {
                conforms(n.tag, n.val, permitted, excluded, &mut budget)?;
            }
            // webpki also checks the subject as a directoryName.
            conforms(cert::GN_DIRECTORY, &[], permitted, excluded, &mut budget)?;
        }
    }

    // The DC pin: a DNS SAN of the leaf matches the hostname
    // (webpki `verify_is_valid_for_subject_name`).
    // webpki `verify_dns_names` reads the SAN lazily and stops at the first match.
    let mut names = match leaf.san {
        Some(v) => der::single(v, der::SEQUENCE)?.reader(),
        None => Reader::new(&[]),
    };
    #[cfg(feature = "ip-hosts")]
    let host_ip = ip::parse(hostname);
    let mut pinned = false;
    while !pinned && !names.at_end() {
        let n = cert::known_name(names.any()?)?;
        #[cfg(feature = "ip-hosts")]
        if let Some((a, len)) = host_ip {
            pinned |= n.tag == cert::GN_IP && n.val == &a[..len];
            continue;
        }
        pinned |= n.tag == cert::GN_DNS
            && dns::matches(n.val, hostname, dns::Role::Reference) == Some(true);
    }
    if !pinned {
        return Err(Kind::LeafNameMismatch);
    }

    // The mobile policy, after every libdd-rc chain check (see `Crypto::p256_only`):
    // each certificate on the path below the root has an ecdsa-with-SHA256
    // signature and an EC P-256 issuer key. The OID values count, not the DER
    // form. The leaf key is not checked: the payload uses only its key bits.
    if crypto.p256_only() {
        let oids = |alg: &[u8], want: &[&[u8]]| {
            let mut r = Reader::lenient(alg);
            want.iter()
                .all(|w| r.read(der::OID).is_ok_and(|o| o.val == *w))
                && r.at_end()
        };
        let key_ok = |spki: &[u8]| {
            der::lsingle(spki, der::SEQUENCE)
                .ok()
                .and_then(|t| t.lreader().any().ok())
                .is_some_and(|a| oids(a.val, &[&EC_P256[2..9], &EC_P256[11..]]))
        };
        for (i, c) in path.iter().enumerate() {
            let issuer = if i + 1 < len {
                path[i + 1].spki
            } else {
                root.spki
            };
            if !oids(c.sig_alg, &[&ECDSA_SHA256[2..]]) || !key_ok(issuer) {
                return Err(Kind::Unsupported);
            }
        }
    }

    // The payload signature. libdd-rc uses only the leaf key bits.
    if !crypto.verify(Algorithm::EcdsaP256Sha256, leaf.key, payload, env.signature) {
        return Err(Kind::Signature);
    }
    Ok(())
}

/// The algorithms: (algorithm, public key AlgorithmIdentifier content,
/// signature AlgorithmIdentifier content), in the libdd-rc order.
const EC_P256: &[u8] = &[
    6, 7, 42, 134, 72, 206, 61, 2, 1, 6, 8, 42, 134, 72, 206, 61, 3, 1, 7,
];
const ECDSA_SHA256: &[u8] = &[6, 8, 42, 134, 72, 206, 61, 4, 3, 2];
#[cfg(feature = "all-algs")]
mod algs {
    pub const EC_P384: &[u8] = &[6, 7, 42, 134, 72, 206, 61, 2, 1, 6, 5, 43, 129, 4, 0, 34];
    pub const EC_P521: &[u8] = &[6, 7, 42, 134, 72, 206, 61, 2, 1, 6, 5, 43, 129, 4, 0, 35];
    pub const ECDSA_SHA384: &[u8] = &[6, 8, 42, 134, 72, 206, 61, 4, 3, 3];
    pub const ECDSA_SHA512: &[u8] = &[6, 8, 42, 134, 72, 206, 61, 4, 3, 4];
    pub const ED25519: &[u8] = &[6, 3, 43, 101, 112];
    pub const RSA: &[u8] = &[6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 1, 5, 0];
    pub const RSA_SHA256: &[u8] = &[6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 11, 5, 0];
    pub const RSA_SHA384: &[u8] = &[6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 12, 5, 0];
    pub const RSA_SHA512: &[u8] = &[6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 13, 5, 0];
}
#[cfg(feature = "all-algs")]
use algs::*;

#[cfg(not(feature = "all-algs"))]
const ALGORITHMS: &[(Algorithm, &[u8], &[u8])] =
    &[(Algorithm::EcdsaP256Sha256, EC_P256, ECDSA_SHA256)];
#[cfg(feature = "all-algs")]
const ALGORITHMS: &[(Algorithm, &[u8], &[u8])] = &[
    (Algorithm::EcdsaP256Sha256, EC_P256, ECDSA_SHA256),
    (Algorithm::EcdsaP256Sha384, EC_P256, ECDSA_SHA384),
    (Algorithm::EcdsaP256Sha512, EC_P256, ECDSA_SHA512),
    (Algorithm::EcdsaP384Sha256, EC_P384, ECDSA_SHA256),
    (Algorithm::EcdsaP384Sha384, EC_P384, ECDSA_SHA384),
    (Algorithm::EcdsaP384Sha512, EC_P384, ECDSA_SHA512),
    (Algorithm::EcdsaP521Sha256, EC_P521, ECDSA_SHA256),
    (Algorithm::EcdsaP521Sha384, EC_P521, ECDSA_SHA384),
    (Algorithm::EcdsaP521Sha512, EC_P521, ECDSA_SHA512),
    (Algorithm::Ed25519, ED25519, ED25519),
    (Algorithm::RsaPkcs1Sha256, RSA, RSA_SHA256),
    (Algorithm::RsaPkcs1Sha384, RSA, RSA_SHA384),
    (Algorithm::RsaPkcs1Sha512, RSA, RSA_SHA512),
    (Algorithm::RsaPkcs1Sha256, RSA, RSA_SHA256.split_at(11).0),
    (Algorithm::RsaPkcs1Sha384, RSA, RSA_SHA384.split_at(11).0),
    (Algorithm::RsaPkcs1Sha512, RSA, RSA_SHA512.split_at(11).0),
];

/// webpki `verify_signed_data`: selects the algorithm by the signature
/// AlgorithmIdentifier, then by the issuer key AlgorithmIdentifier.
fn check_signature(issuer_spki: &[u8], c: &Cert, crypto: &mut impl Crypto) -> R<()> {
    let mut s = der::single(issuer_spki, der::SEQUENCE)?.reader();
    let key_alg = s.read(der::SEQUENCE)?.val;
    let key = match s.read(der::BIT_STRING)?.val.split_first() {
        Some((0, k)) => k,
        _ => return Err(Kind::CertMalformed),
    };
    s.end()?;
    for &(alg, pk, sg) in ALGORITHMS {
        if sg == c.sig_alg && pk == key_alg {
            return if crypto.verify(alg, key, c.tbs, c.sig) {
                Ok(())
            } else {
                Err(Kind::CertSignatureInvalid)
            };
        }
    }
    Err(Kind::Unsupported)
}

fn conforms(
    tag: u8,
    name: &[u8],
    permitted: Option<&[u8]>,
    excluded: Option<&[u8]>,
    budget: &mut u32,
) -> R<()> {
    for (is_permitted, subtrees) in [(true, permitted), (false, excluded)] {
        let Some(subtrees) = subtrees else { continue };
        let mut r = Reader::new(subtrees);
        let (mut has_match, mut has_mismatch) = (false, false);
        while let Some(base) = cert::next_name(&mut r, true) {
            if *budget == 0 {
                return Err(Kind::ChainWalkLimits);
            }
            *budget -= 1;
            if base.tag != tag {
                continue;
            }
            let m = match tag {
                cert::GN_DNS => {
                    let role = if is_permitted {
                        dns::Role::Permitted
                    } else {
                        dns::Role::Excluded
                    };
                    dns::matches(name, base.val, role).ok_or(Kind::CertMalformed)?
                }
                #[cfg(feature = "ip-hosts")]
                cert::GN_IP => ip::matches_constraint(name, base.val).ok_or(Kind::CertMalformed)?,
                // directoryName, URI (and without `ip-hosts`, iPAddress) constraints are not
                // matched. Fail closed: no permitted subtree matches, every excluded one matches.
                cert::GN_DIRECTORY | cert::GN_URI => !is_permitted,
                #[cfg(not(feature = "ip-hosts"))]
                cert::GN_IP => !is_permitted,
                _ => return Err(Kind::ChainNameConstraint),
            };
            if is_permitted {
                has_match |= m;
                has_mismatch |= !m;
            } else if m {
                return Err(Kind::ChainNameConstraint);
            }
        }
        if has_mismatch && !has_match {
            return Err(Kind::ChainNameConstraint);
        }
    }
    Ok(())
}

/// prost decoding of `DetachedSignature { bytes cert_id = 1; bytes signature = 2; }`:
/// a repeated field keeps the last value, unknown fields (also groups) are
/// skipped, and a missing field is empty.
fn prost_decode(mut b: &[u8]) -> Option<(&[u8], &[u8])> {
    let (mut id, mut sig): (&[u8], &[u8]) = (&[], &[]);
    while !b.is_empty() {
        let (field, wire) = key(&mut b)?;
        match field {
            1 | 2 if wire == 2 => {
                let v = bytes(&mut b)?;
                if field == 1 { id = v } else { sig = v }
            }
            1 | 2 => return None,
            _ => skip(&mut b, field, wire, 0)?,
        }
    }
    Some((id, sig))
}

fn key(b: &mut &[u8]) -> Option<(u64, u64)> {
    let k = varint(b)?;
    if k > u32::MAX as u64 || k >> 3 == 0 {
        return None;
    }
    Some((k >> 3, k & 7))
}

fn bytes<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
    let n = varint(b)?;
    if n > b.len() as u64 {
        return None;
    }
    let (v, rest) = b.split_at(n as usize);
    *b = rest;
    Some(v)
}

fn skip(b: &mut &[u8], field: u64, wire: u64, depth: u32) -> Option<()> {
    // prost `skip_field` checks the limit first, for every wire type.
    if depth >= RECURSION_LIMIT {
        return None;
    }
    match wire {
        0 => {
            varint(b)?;
        }
        1 => *b = b.get(8..)?,
        5 => *b = b.get(4..)?,
        2 => {
            bytes(b)?;
        }
        3 => loop {
            let (f, w) = key(b)?;
            if w == 4 {
                return if f == field { Some(()) } else { None };
            }
            skip(b, f, w, depth + 1)?;
        },
        _ => return None,
    }
    Some(())
}

fn varint(b: &mut &[u8]) -> Option<u64> {
    let mut v = 0u64;
    for i in 0..10 {
        let (&x, rest) = b.split_first()?;
        *b = rest;
        // The 10th byte can hold only the top bit of a 64-bit value.
        if i == 9 && x > 1 {
            return None;
        }
        v |= ((x & 0x7f) as u64) << (7 * i);
        if x & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}
