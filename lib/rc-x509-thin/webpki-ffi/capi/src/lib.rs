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

//! C entry point for `ddrc-webpki`: [`ddrc_webpki_verify`]. See
//! `include/ddrc_webpki.h`.
//!
//! The certificate and payload signatures are checked by the host, through a
//! C callback (on iOS: CryptoKit). A panic in the verifier does not cross the
//! C boundary: [`ddrc_webpki_verify`] returns `DDRC_WEBPKI_INTERNAL_ERROR`.

#![allow(unsafe_code)]

use core::ffi::c_void;
use core::fmt;
use core::slice;
use ddrc_thin::{CertList, Kind};
use pki_types::{AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id};
use std::panic::{AssertUnwindSafe, catch_unwind};

/// The only algorithm: ECDSA P-256 with SHA-256, ASN.1 DER signature.
pub const ALG_ECDSA_P256_SHA256: i32 = 0;

/// The largest accepted clock: 9999-12-31T23:59:59Z. A clock in milliseconds
/// (about 1.7e12 today) is larger, so it is an invalid argument.
pub const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// `ddrc_webpki_verify_fn`: `(ctx, alg, key, key_len, msg, msg_len, sig, sig_len)`.
/// `key` is an uncompressed SEC1 P-256 point, `sig` is ASN.1 DER. Returns
/// true for a valid signature. It must not unwind.
pub type VerifyFn = unsafe extern "C" fn(
    ctx: *mut c_void,
    alg: i32,
    key: *const u8,
    key_len: usize,
    msg: *const u8,
    msg_len: usize,
    sig: *const u8,
    sig_len: usize,
) -> bool;

/// The host callback as a webpki signature algorithm (P-256 with SHA-256).
struct Host {
    f: VerifyFn,
    ctx: *mut c_void,
}

// webpki requires Send + Sync. The callback and `ctx` are used only on the
// calling thread, during one `ddrc_webpki_verify` call.
unsafe impl Send for Host {}
unsafe impl Sync for Host {}

impl fmt::Debug for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Host")
    }
}

impl Host {
    fn call(&self, key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        // SAFETY: the caller of `ddrc_webpki_verify` gives a valid callback;
        // each slice is valid for the duration of the call.
        unsafe {
            (self.f)(
                self.ctx,
                ALG_ECDSA_P256_SHA256,
                key.as_ptr(),
                key.len(),
                msg.as_ptr(),
                msg.len(),
                sig.as_ptr(),
                sig.len(),
            )
        }
    }
}

impl SignatureVerificationAlgorithm for Host {
    fn verify_signature(&self, key: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), InvalidSignature> {
        if self.call(key, msg, sig) {
            Ok(())
        } else {
            Err(InvalidSignature)
        }
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_P256
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_SHA256
    }
}

/// Runs `f` and maps a panic to [`Kind::InternalError`]. The result is a
/// reject in both cases, so a panic fails closed.
fn boundary(f: impl FnOnce() -> Kind) -> i32 {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(Kind::InternalError) as i32
}

/// A NULL pointer is allowed only with a length of 0.
///
/// # Safety
///
/// A non-NULL `p` is valid for reads of `n` bytes for the returned lifetime.
unsafe fn bytes<'a>(p: *const u8, n: usize) -> Option<&'a [u8]> {
    if n == 0 {
        Some(&[])
    } else if p.is_null() || n > isize::MAX as usize {
        None
    } else {
        // SAFETY: see the function contract.
        Some(unsafe { slice::from_raw_parts(p, n) })
    }
}

/// Verifies `payload` with the serialized `DetachedSignature` `envelope`,
/// in the order of libdd-rc `TrustStore::verify`. Returns a `Kind` number:
/// 0 is accepted, every other value is a reject.
///
/// `roots` and `certs` are certificate lists: each DER certificate after a
/// 4-byte little-endian length. `now_unix_seconds` must be in
/// 0..=[`MAX_UNIX_SECONDS`].
///
/// # Safety
///
/// Each pointer is NULL with a length of 0, or valid for reads of its length
/// for the duration of the call. `verify` must not unwind; it is called on
/// the calling thread only, at most 8 times, with `ctx` unchanged.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ddrc_webpki_verify(
    roots: *const u8,
    roots_len: usize,
    certs: *const u8,
    certs_len: usize,
    host: *const u8,
    host_len: usize,
    now_unix_seconds: i64,
    payload: *const u8,
    payload_len: usize,
    envelope: *const u8,
    envelope_len: usize,
    verify: Option<VerifyFn>,
    ctx: *mut c_void,
) -> i32 {
    // SAFETY: see the function contract.
    let args = unsafe {
        (
            bytes(roots, roots_len),
            bytes(certs, certs_len),
            bytes(host, host_len),
            bytes(payload, payload_len),
            bytes(envelope, envelope_len),
        )
    };
    let (Some(r), Some(c), Some(h), Some(p), Some(e)) = args else {
        return Kind::InvalidArgument as i32;
    };
    let Some(f) = verify else {
        return Kind::CallbackMissing as i32;
    };
    if !(0..=MAX_UNIX_SECONDS).contains(&now_unix_seconds) {
        return Kind::InvalidArgument as i32;
    }
    boundary(|| {
        let host = Host { f, ctx };
        ddrc_webpki::verify(
            &CertList(r),
            &CertList(c),
            h,
            now_unix_seconds as u64,
            p,
            e,
            &[&host],
            &mut |k, m, s| host.call(k, m, s),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_panic_is_internal_error() {
        assert_eq!(boundary(|| panic!("test")), Kind::InternalError as i32);
        assert_eq!(boundary(|| Kind::Accepted), 0);
    }
}
