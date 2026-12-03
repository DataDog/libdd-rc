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

//! The C entry point `ddrc_webpki_verify`: arguments and the callback.

#![allow(missing_docs, unsafe_code, unused_crate_dependencies)]

use ddrc_thin::Kind;
use ddrc_webpki_ffi::{MAX_UNIX_SECONDS, ddrc_webpki_verify};
use rc_x509_test_helpers::test_issuer::*;
use rc_x509_thin_diff::{Case, capi, now};
use std::ffi::c_void;
use std::ptr;

static CA: TestCA = TestCA::new();

unsafe extern "C" fn always_true(
    _: *mut c_void,
    _: i32,
    _: *const u8,
    _: usize,
    _: *const u8,
    _: usize,
    _: *const u8,
    _: usize,
) -> bool {
    true
}

fn valid() -> Case {
    Case::signed(
        &TestChain::build(&CA, 2, &ValidChain::default()),
        "leaf.itsallbroken.com",
        b"p",
    )
}

#[test]
fn accepts_a_valid_chain() {
    let (k, calls) = capi(&valid(), now());
    assert_eq!(k, Kind::Accepted as i32);
    // Three certificate signatures and the payload signature.
    assert_eq!(calls, 4);
}

#[test]
fn clock_out_of_range_is_invalid_argument() {
    let c = valid();
    for t in [u64::MAX, MAX_UNIX_SECONDS as u64 + 1, now() * 1000] {
        assert_eq!(capi(&c, t).0, Kind::InvalidArgument as i32, "now={t}");
    }
}

#[test]
fn null_pointers_and_missing_callback() {
    let x = [0u8; 4];
    // SAFETY: each pointer is NULL or valid for its length.
    unsafe {
        let r = ddrc_webpki_verify(
            ptr::null(),
            1,
            x.as_ptr(),
            0,
            x.as_ptr(),
            0,
            0,
            x.as_ptr(),
            0,
            x.as_ptr(),
            0,
            Some(always_true),
            ptr::null_mut(),
        );
        assert_eq!(r, Kind::InvalidArgument as i32);
        let r = ddrc_webpki_verify(
            ptr::null(),
            0,
            ptr::null(),
            0,
            ptr::null(),
            0,
            0,
            ptr::null(),
            0,
            ptr::null(),
            0,
            None,
            ptr::null_mut(),
        );
        assert_eq!(r, Kind::CallbackMissing as i32);
        // Empty input with a callback that accepts everything is still a reject.
        let r = ddrc_webpki_verify(
            ptr::null(),
            0,
            ptr::null(),
            0,
            ptr::null(),
            0,
            0,
            ptr::null(),
            0,
            ptr::null(),
            0,
            Some(always_true),
            ptr::null_mut(),
        );
        assert_ne!(r, Kind::Accepted as i32);
    }
}

/// A callback that accepts every signature cannot make a forged or broken
/// chain pass the other checks: only the signature math comes from the host.
#[test]
fn an_always_true_callback_does_not_accept_a_broken_chain() {
    for m in [0u8, 1, 2] {
        let chain = match m {
            0 => TestChain::build(&CA, 2, &ExpiredLeaf::default()),
            1 => TestChain::build(&CA, 2, &NonCaIntermediate::new(1)),
            _ => TestChain::build(&CA, 2, &MismatchedLeafSan::default()),
        };
        let c = Case::signed(&chain, "leaf.itsallbroken.com", b"p");
        let roots = Case::cert_list(std::slice::from_ref(&c.root));
        let certs = Case::cert_list(&c.certs);
        // SAFETY: every pointer is valid for its length.
        let r = unsafe {
            ddrc_webpki_verify(
                roots.as_ptr(),
                roots.len(),
                certs.as_ptr(),
                certs.len(),
                c.host.as_ptr(),
                c.host.len(),
                now() as i64,
                c.payload.as_ptr(),
                c.payload.len(),
                c.envelope.as_ptr(),
                c.envelope.len(),
                Some(always_true),
                ptr::null_mut(),
            )
        };
        assert_ne!(r, Kind::Accepted as i32, "mutator {m}");
    }
}

/// `include/ddrc_webpki.h` has the `Kind` values.
#[test]
fn header_matches_kind() {
    let h = include_str!("../../rc-x509-thin/webpki-ffi/capi/include/ddrc_webpki.h");
    let want = [
        ("ACCEPTED", Kind::Accepted),
        ("MALFORMED_ENVELOPE", Kind::MalformedEnvelope),
        ("MISSING_LEAF_CERT", Kind::MissingLeafCert),
        ("CHAIN_BUILD", Kind::ChainBuild),
        ("CERT_MALFORMED", Kind::CertMalformed),
        ("CERT_SIGNATURE_INVALID", Kind::CertSignatureInvalid),
        ("SIGNER_IS_CA", Kind::SignerIsCa),
        ("INTERMEDIATE_NOT_CA", Kind::IntermediateNotCa),
        ("CERT_EXPIRED", Kind::CertExpired),
        ("CERT_FUTURE_VALIDITY", Kind::CertFutureValidity),
        ("LEAF_NAME_MISMATCH", Kind::LeafNameMismatch),
        ("CHAIN_NAME_CONSTRAINT", Kind::ChainNameConstraint),
        ("PATH_LEN", Kind::PathLen),
        ("REQUIRED_EKU", Kind::RequiredEku),
        ("CHAIN_BUILDING_MISMATCH", Kind::ChainBuildingMismatch),
        ("UNSUPPORTED", Kind::Unsupported),
        ("CHAIN_WALK_LIMITS", Kind::ChainWalkLimits),
        ("SIGNATURE", Kind::Signature),
        ("INVALID_ARGUMENT", Kind::InvalidArgument),
        ("SETUP_ROOT_REJECTED", Kind::SetupRootRejected),
        ("SETUP_HOSTNAME", Kind::SetupHostname),
        ("INTERNAL_ERROR", Kind::InternalError),
        ("CALLBACK_MISSING", Kind::CallbackMissing),
    ];
    for (name, kind) in want {
        let line = format!("  DDRC_WEBPKI_{name} = {},", kind as i32);
        assert!(h.contains(&line), "missing in the header: {line}");
    }
    assert_eq!(h.matches("  DDRC_WEBPKI_").count(), want.len());
    assert!(h.contains(&format!(
        "#define DDRC_WEBPKI_MAX_UNIX_SECONDS {MAX_UNIX_SECONDS}LL"
    )));
}
