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

//! A trusted root without an authorityKeyIdentifier. RFC 5280 4.2.1.1 lets a
//! self-signed root omit it, and webpki accepts such a trust anchor.
//! `ddrc-webpki` accepts it too. libdd-rc rejects it (`rc-crypto`
//! `Certificate` needs an AKI): this is the one verdict difference from
//! libdd-rc on purpose, and the test asserts it so that a change is seen.

#![allow(missing_docs, unused_crate_dependencies)]

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair};
use ddrc_thin::Kind;
use rc_x509_thin_diff::{Case, capi, envelope, libdd, now, webpki};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyIdMethod, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};

const HOST: &str = "leaf.example.com";

/// root -> leaf. `root_aki` and `leaf_aki`: add the AKI extension.
fn case(root_aki: bool, leaf_aki: bool) -> Case {
    let root_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut rp = CertificateParams::new(Vec::<String>::new()).unwrap();
    rp.distinguished_name.push(DnType::CommonName, "Test root");
    rp.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    rp.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    rp.use_authority_key_identifier_extension = root_aki;
    rp.key_identifier_method = KeyIdMethod::Sha256;
    let root = CertifiedIssuer::self_signed(rp, root_key).unwrap();

    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut lp = CertificateParams::new(vec![HOST.to_string()]).unwrap();
    lp.distinguished_name.push(DnType::CommonName, "Test leaf");
    lp.is_ca = IsCa::ExplicitNoCa;
    lp.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    lp.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
    lp.use_authority_key_identifier_extension = leaf_aki;
    lp.key_identifier_method = KeyIdMethod::Sha256;
    let leaf = lp.signed_by(&leaf_key, &*root).unwrap();

    let payload = b"payload".to_vec();
    let signer =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &leaf_key.serialize_der())
            .unwrap();
    let sig = signer.sign(&SystemRandom::new(), &payload).unwrap();
    let ski = ddrc_thin::cert::parse_anchor(leaf.der())
        .unwrap()
        .ski
        .to_vec();
    Case {
        root: root.der().to_vec(),
        certs: vec![leaf.der().to_vec()],
        host: HOST.as_bytes().to_vec(),
        payload,
        envelope: envelope(&ski, sig.as_ref()),
    }
}

#[test]
fn control_root_with_aki_is_accepted_by_both() {
    let c = case(true, true);
    assert_eq!(libdd(&c), None);
    assert_eq!(webpki(&c, now()), Kind::Accepted);
    assert_eq!(capi(&c, now()).0, Kind::Accepted as i32);
}

#[test]
fn root_without_aki_is_accepted() {
    let c = case(false, true);
    assert_eq!(webpki(&c, now()), Kind::Accepted);
    assert_eq!(capi(&c, now()).0, Kind::Accepted as i32);
    // The difference from libdd-rc on purpose: libdd-rc rejects this root.
    assert_eq!(libdd(&c), Some("Setup"));
}

#[test]
fn root_without_aki_still_checks_the_payload() {
    let mut c = case(false, true);
    c.payload = b"other".to_vec();
    assert_eq!(webpki(&c, now()), Kind::Signature);
}

/// Only a trust anchor can omit the AKI: a leaf without AKI does not load.
#[test]
fn leaf_without_aki_is_rejected() {
    let c = case(false, false);
    assert_eq!(webpki(&c, now()), Kind::MissingLeafCert);
    assert_eq!(libdd(&c), Some("Setup"));
    let c = case(true, false);
    assert_eq!(webpki(&c, now()), Kind::MissingLeafCert);
    assert_eq!(libdd(&c), Some("MissingLeafCert"));
}
