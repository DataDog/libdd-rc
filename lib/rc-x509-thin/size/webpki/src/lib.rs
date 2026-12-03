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

// A test build links std, which has its own panic handler.
#![cfg_attr(not(test), no_std)]
use core::ffi::c_void;
use core::slice;

pub type VerifyFn = unsafe extern "C" fn(
    *mut c_void,
    i32,
    *const u8,
    usize,
    *const u8,
    usize,
    *const u8,
    usize,
) -> bool;

unsafe fn bytes<'a>(p: *const u8, n: usize) -> Option<&'a [u8]> {
    if n == 0 {
        Some(&[])
    } else if p.is_null() {
        None
    } else {
        Some(unsafe { slice::from_raw_parts(p, n) })
    }
}

#[cfg(not(test))]
unsafe extern "C" {
    fn abort() -> !;
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { abort() }
}

use ddrc_thin::{CertList, Kind};
use pki_types::{AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id};

/// ECDSA P-256 SHA-256 through the host callback (the mobile algorithm set).
struct Host {
    f: VerifyFn,
    ctx: *mut c_void,
}
// The callback and ctx are used only on the calling thread, inside one call.
unsafe impl Send for Host {}
unsafe impl Sync for Host {}
impl core::fmt::Debug for Host {
    fn fmt(&self, _: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        Ok(())
    }
}
impl Host {
    fn call(&self, k: &[u8], m: &[u8], s: &[u8]) -> bool {
        unsafe {
            (self.f)(
                self.ctx,
                0,
                k.as_ptr(),
                k.len(),
                m.as_ptr(),
                m.len(),
                s.as_ptr(),
                s.len(),
            )
        }
    }
}
impl SignatureVerificationAlgorithm for Host {
    fn verify_signature(&self, k: &[u8], m: &[u8], s: &[u8]) -> Result<(), InvalidSignature> {
        if self.call(k, m, s) {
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

/// Verifies `p` with the envelope `e`. Returns a `Kind` number (0 is accepted).
///
/// # Safety
///
/// Each pointer is NULL with a length of 0, or valid for reads of its length
/// for the duration of the call. `f` must not unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dd_verify(
    r: *const u8,
    rl: usize,
    c: *const u8,
    cl: usize,
    h: *const u8,
    hl: usize,
    now: i64,
    p: *const u8,
    pl: usize,
    e: *const u8,
    el: usize,
    f: Option<VerifyFn>,
    ctx: *mut c_void,
) -> i32 {
    unsafe {
        let (Some(r), Some(c), Some(h), Some(p), Some(e), Some(f)) = (
            bytes(r, rl),
            bytes(c, cl),
            bytes(h, hl),
            bytes(p, pl),
            bytes(e, el),
            f,
        ) else {
            return Kind::InvalidArgument as i32;
        };
        let host = Host { f, ctx };
        ddrc_webpki::verify(
            &CertList(r),
            &CertList(c),
            h,
            now.max(0) as u64,
            p,
            e,
            &[&host],
            &mut |k, m, s| host.call(k, m, s),
        ) as i32
    }
}
