//! C entry point for ddrc-thin. See `include/ddthin.h`.

#![no_std]

use core::ffi::c_void;
use core::slice;
use ddrc_thin::{Algorithm, CertList, Crypto, Kind};

/// `ddthin_verify_fn`.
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

struct HostCrypto {
    f: VerifyFn,
    ctx: *mut c_void,
}

impl Crypto for HostCrypto {
    fn verify(&mut self, alg: Algorithm, key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        unsafe { (self.f)(self.ctx, alg as i32, key.as_ptr(), key.len(), msg.as_ptr(), msg.len(), sig.as_ptr(), sig.len()) }
    }

    /// The mobile builds use the mobile policy (`mobile-p256`).
    fn p256_only(&self) -> bool {
        true
    }
}

/// A NULL pointer is allowed only with a length of 0.
unsafe fn bytes<'a>(p: *const u8, n: usize) -> Option<&'a [u8]> {
    if n == 0 {
        Some(&[])
    } else if p.is_null() {
        None
    } else {
        Some(unsafe { slice::from_raw_parts(p, n) })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ddthin_verify(
    roots: *const u8,
    roots_len: usize,
    certs: *const u8,
    certs_len: usize,
    host: *const u8,
    host_len: usize,
    now: i64,
    payload: *const u8,
    payload_len: usize,
    envelope: *const u8,
    envelope_len: usize,
    verify: Option<VerifyFn>,
    ctx: *mut c_void,
) -> i32 {
    unsafe {
        let (Some(r), Some(c), Some(h), Some(p), Some(e), Some(f)) = (
            bytes(roots, roots_len),
            bytes(certs, certs_len),
            bytes(host, host_len),
            bytes(payload, payload_len),
            bytes(envelope, envelope_len),
            verify,
        ) else {
            return Kind::InvalidArgument as i32;
        };
        ddrc_thin::verify(&CertList(r), &CertList(c), h, now.max(0) as u64, p, e, &mut HostCrypto { f, ctx }) as i32
    }
}

unsafe extern "C" {
    fn abort() -> !;
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { abort() }
}
