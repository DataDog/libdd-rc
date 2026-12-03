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

//! JNI entry point for `ddrc-webpki`:
//! `com.datadog.android.flags.internal.signing.RustVerifier.nativeVerify`.
//!
//! Java declaration (see `consumer-rules.pro` for the R8 keep rules):
//!
//! ```java
//! static native int nativeVerify(byte[] roots, byte[] certs, byte[] host,
//!         long nowUnixSeconds, byte[] payload, byte[] envelope);
//! static boolean p256Verify(byte[] point, byte[] message, byte[] derSignature);
//! ```
//!
//! The crypto is a call back into Java: the static method `p256Verify`,
//! which uses `java.security` (`SHA256withECDSA`). The JNI function table is
//! used by index (the JNI specification fixes the indexes), so no `jni` crate
//! is needed. A panic does not cross the JNI boundary: the result is
//! `Kind::InternalError`.

#![allow(unsafe_code)]

use core::ffi::{c_char, c_void};
use core::{fmt, mem, ptr, slice};
use ddrc_thin::{CertList, Kind};
use pki_types::{AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id};
use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};

type Obj = *mut c_void;

/// JNI `jvalue`: a union that holds `jlong`, so it is 8 bytes on every ABI
/// (a 4-byte `jobject` plus padding on 32-bit targets).
#[repr(C)]
#[derive(Clone, Copy)]
union JValue {
    l: Obj,
    _j: i64,
}
const _: () = assert!(mem::size_of::<JValue>() == 8);
const _: () = assert!(mem::align_of::<JValue>() == mem::align_of::<i64>());

/// `JNIEnv*`: a pointer to a pointer to the function table.
type Env = *mut *const *const c_void;

// Indexes in `JNINativeInterface` (JNI specification, "Interface Function Table").
const EXCEPTION_CLEAR: usize = 17;
const DELETE_LOCAL_REF: usize = 23;
const GET_STATIC_METHOD_ID: usize = 113;
const CALL_STATIC_BOOLEAN_METHOD_A: usize = 119;
const GET_ARRAY_LENGTH: usize = 171;
const NEW_BYTE_ARRAY: usize = 176;
const GET_BYTE_ARRAY_ELEMENTS: usize = 184;
const RELEASE_BYTE_ARRAY_ELEMENTS: usize = 192;
const SET_BYTE_ARRAY_REGION: usize = 208;
const EXCEPTION_CHECK: usize = 228;
const JNI_ABORT: i32 = 2;

/// The largest accepted clock: 9999-12-31T23:59:59Z. A clock in milliseconds
/// (`System.currentTimeMillis()`) is larger, so it is an invalid argument.
pub const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// Gets function `i` of the JNI table as type `F`.
///
/// # Safety
///
/// `env` is a valid `JNIEnv*` and `F` is the function type at index `i`.
unsafe fn f<F: Copy>(env: Env, i: usize) -> F {
    // SAFETY: see the function contract.
    unsafe { mem::transmute_copy(&*(*env).add(i)) }
}

/// A Java byte[] pinned or copied for the call.
struct Bytes {
    arr: Obj,
    ptr: *mut i8,
    len: usize,
}

impl Bytes {
    /// # Safety
    ///
    /// `env` is valid and no exception is pending.
    unsafe fn get(env: Env, arr: Obj) -> Option<Bytes> {
        if arr.is_null() {
            return None;
        }
        // SAFETY: valid env; arr is a non-null byte[] by the Java signature.
        unsafe {
            let len: extern "system" fn(Env, Obj) -> i32 = f(env, GET_ARRAY_LENGTH);
            let get: extern "system" fn(Env, Obj, *mut u8) -> *mut i8 =
                f(env, GET_BYTE_ARRAY_ELEMENTS);
            let len = len(env, arr) as usize;
            let ptr = get(env, arr, ptr::null_mut());
            // A NULL result leaves an OutOfMemoryError pending: the caller
            // makes no other JNI call before it returns.
            (!ptr.is_null()).then_some(Bytes { arr, ptr, len })
        }
    }

    fn slice(&self) -> &[u8] {
        // SAFETY: ptr is valid for len bytes until release.
        unsafe { slice::from_raw_parts(self.ptr as *const u8, self.len) }
    }

    /// # Safety
    ///
    /// `env` is the env of [`Bytes::get`].
    unsafe fn release(self, env: Env) {
        // SAFETY: see the function contract. JNI_ABORT: nothing is written back.
        unsafe {
            let rel: extern "system" fn(Env, Obj, *mut i8, i32) =
                f(env, RELEASE_BYTE_ARRAY_ELEMENTS);
            rel(env, self.arr, self.ptr, JNI_ABORT);
        }
    }
}

/// The Java callback as a webpki signature algorithm (P-256 with SHA-256).
struct JavaCrypto {
    env: Env,
    class: Obj,
    method: *mut c_void,
    /// Set when a JNI allocation failed: no more JNI calls are made.
    failed: Cell<bool>,
}

// webpki requires Send + Sync. The env is used only on the calling thread,
// during one nativeVerify call.
unsafe impl Send for JavaCrypto {}
unsafe impl Sync for JavaCrypto {}

impl fmt::Debug for JavaCrypto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JavaCrypto")
    }
}

impl JavaCrypto {
    /// A new Java byte[] with a copy of `b`, or NULL (with an exception pending).
    ///
    /// # Safety
    ///
    /// `self.env` is valid and no exception is pending.
    unsafe fn array(&self, b: &[u8]) -> Obj {
        let Ok(n) = i32::try_from(b.len()) else {
            return ptr::null_mut();
        };
        // SAFETY: see the function contract.
        unsafe {
            let new: extern "system" fn(Env, i32) -> Obj = f(self.env, NEW_BYTE_ARRAY);
            let set: extern "system" fn(Env, Obj, i32, i32, *const u8) =
                f(self.env, SET_BYTE_ARRAY_REGION);
            let a = new(self.env, n);
            if !a.is_null() {
                set(self.env, a, 0, n, b.as_ptr());
            }
            a
        }
    }

    fn call(&self, key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        if self.failed.get() {
            return false;
        }
        // SAFETY: env, class and method are valid for this call; each JNI
        // call below runs only when no exception is pending.
        unsafe {
            let env = self.env;
            let mut args = [ptr::null_mut(); 3];
            for (slot, b) in args.iter_mut().zip([key, msg, sig]) {
                *slot = self.array(b);
                if slot.is_null() {
                    break;
                }
            }
            let mut ok = false;
            if args.iter().all(|a| !a.is_null()) {
                let call: extern "system" fn(Env, Obj, *mut c_void, *const JValue) -> u8 =
                    f(env, CALL_STATIC_BOOLEAN_METHOD_A);
                let jargs = args.map(|l| JValue { l });
                ok = call(env, self.class, self.method, jargs.as_ptr()) != 0;
            }
            let check: extern "system" fn(Env) -> u8 = f(env, EXCEPTION_CHECK);
            if check(env) != 0 {
                let clear: extern "system" fn(Env) = f(env, EXCEPTION_CLEAR);
                clear(env);
                ok = false;
                if args.iter().any(|a| a.is_null()) {
                    // An allocation failed: stop calling into the JVM.
                    self.failed.set(true);
                }
            }
            let del: extern "system" fn(Env, Obj) = f(env, DELETE_LOCAL_REF);
            for a in args {
                if !a.is_null() {
                    del(env, a);
                }
            }
            ok
        }
    }
}

impl SignatureVerificationAlgorithm for JavaCrypto {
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

/// `static native int nativeVerify(byte[] roots, byte[] certs, byte[] host,
/// long nowUnixSeconds, byte[] payload, byte[] envelope)`. `roots` and
/// `certs` are certificate lists: each DER certificate after a 4-byte
/// little-endian length. Returns a `Kind` number: 0 is accepted.
///
/// # Safety
///
/// The JVM calls this with a valid `JNIEnv` for the current thread, the
/// `RustVerifier` class and the declared arguments.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_com_datadog_android_flags_internal_signing_RustVerifier_nativeVerify(
    env: Env,
    class: Obj,
    roots: Obj,
    certs: Obj,
    host: Obj,
    now_unix_seconds: i64,
    payload: Obj,
    envelope: Obj,
) -> i32 {
    if !(0..=MAX_UNIX_SECONDS).contains(&now_unix_seconds) {
        return Kind::InvalidArgument as i32;
    }
    // SAFETY: the JVM gives a valid env and class; every JNI call runs with
    // no exception pending.
    unsafe {
        let mid: extern "system" fn(Env, Obj, *const c_char, *const c_char) -> *mut c_void =
            f(env, GET_STATIC_METHOD_ID);
        let method = mid(env, class, c"p256Verify".as_ptr(), c"([B[B[B)Z".as_ptr());
        if method.is_null() {
            // NoSuchMethodError, for example when R8 removed the method.
            let clear: extern "system" fn(Env) = f(env, EXCEPTION_CLEAR);
            clear(env);
            return Kind::CallbackMissing as i32;
        }
        let mut arrays: [Option<Bytes>; 5] = [None, None, None, None, None];
        for (slot, a) in arrays
            .iter_mut()
            .zip([roots, certs, host, payload, envelope])
        {
            *slot = Bytes::get(env, a);
            if slot.is_none() {
                // NULL argument, or OutOfMemoryError pending: no more pins.
                break;
            }
        }
        let mut kind = Kind::InvalidArgument as i32;
        if let [Some(r), Some(c), Some(h), Some(p), Some(e)] = &arrays {
            let crypto = JavaCrypto {
                env,
                class,
                method,
                failed: Cell::new(false),
            };
            kind = boundary(|| {
                ddrc_webpki::verify(
                    &CertList(r.slice()),
                    &CertList(c.slice()),
                    h.slice(),
                    now_unix_seconds as u64,
                    p.slice(),
                    e.slice(),
                    &[&crypto],
                    &mut |k, m, s| crypto.call(k, m, s),
                )
            });
        }
        for b in arrays.into_iter().flatten() {
            b.release(env);
        }
        kind
    }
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
