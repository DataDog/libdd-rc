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

//! JNI entry point: `com.datadog.thinverify.ThinVerifier.nativeVerify`.
//!
//! The crypto is a call back into Java: the static method
//! `ThinVerifier.p256Verify(byte[] point, byte[] msg, byte[] sig): boolean`,
//! which uses `java.security`. The mobile build of the core selects only
//! ECDSA P-256 with SHA-256, so the callback has no algorithm argument. The JNI function table is used by index (the
//! JNI specification fixes the indexes), so no `jni` crate is needed.

// A test build links std, which has its own panic handler.
#![cfg_attr(not(test), no_std)]

use core::ffi::{c_char, c_void};
use core::{mem, ptr, slice};
use ddrc_thin::{Algorithm, CertList, Crypto, Kind};

type Obj = *mut c_void;

/// JNI `jvalue`: a union that holds `jlong`, so it is 8 bytes on every ABI
/// (4-byte `jobject` plus padding on 32-bit targets).
#[repr(C)]
#[derive(Clone, Copy)]
union JValue {
    l: Obj,
    _j: i64,
}
const _: () = assert!(core::mem::size_of::<JValue>() == 8);
/// `JNIEnv*`: a pointer to a pointer to the function table.
type Env = *mut *const *const c_void;

// Indexes in `JNINativeInterface`.
const DELETE_LOCAL_REF: usize = 23;
const GET_STATIC_METHOD_ID: usize = 113;
const CALL_STATIC_BOOLEAN_METHOD_A: usize = 119;
const GET_ARRAY_LENGTH: usize = 171;
const NEW_BYTE_ARRAY: usize = 176;
const GET_BYTE_ARRAY_ELEMENTS: usize = 184;
const RELEASE_BYTE_ARRAY_ELEMENTS: usize = 192;
const SET_BYTE_ARRAY_REGION: usize = 208;
const EXCEPTION_CHECK: usize = 228;
const EXCEPTION_CLEAR: usize = 17;
const JNI_ABORT: i32 = 2;

/// Gets function `i` of the JNI table as type `F`.
unsafe fn f<F: Copy>(env: Env, i: usize) -> F {
    unsafe { mem::transmute_copy(&*(*env).add(i)) }
}

/// A Java byte[] pinned or copied for the call.
struct Bytes {
    arr: Obj,
    ptr: *mut i8,
    len: usize,
}

impl Bytes {
    unsafe fn get(env: Env, arr: Obj) -> Option<Bytes> {
        if arr.is_null() {
            return None;
        }
        unsafe {
            let len: extern "system" fn(Env, Obj) -> i32 = f(env, GET_ARRAY_LENGTH);
            let get: extern "system" fn(Env, Obj, *mut u8) -> *mut i8 =
                f(env, GET_BYTE_ARRAY_ELEMENTS);
            let len = len(env, arr) as usize;
            let ptr = get(env, arr, ptr::null_mut());
            if ptr.is_null() {
                None
            } else {
                Some(Bytes { arr, ptr, len })
            }
        }
    }

    fn slice(&self) -> &[u8] {
        unsafe { slice::from_raw_parts(self.ptr as *const u8, self.len) }
    }

    unsafe fn release(self, env: Env) {
        unsafe {
            let rel: extern "system" fn(Env, Obj, *mut i8, i32) =
                f(env, RELEASE_BYTE_ARRAY_ELEMENTS);
            rel(env, self.arr, self.ptr, JNI_ABORT);
        }
    }
}

struct JavaCrypto {
    env: Env,
    class: Obj,
    method: *mut c_void,
}

impl JavaCrypto {
    unsafe fn array(&self, b: &[u8]) -> Obj {
        unsafe {
            let new: extern "system" fn(Env, i32) -> Obj = f(self.env, NEW_BYTE_ARRAY);
            let set: extern "system" fn(Env, Obj, i32, i32, *const u8) =
                f(self.env, SET_BYTE_ARRAY_REGION);
            let a = new(self.env, b.len() as i32);
            if !a.is_null() {
                set(self.env, a, 0, b.len() as i32, b.as_ptr());
            }
            a
        }
    }
}

impl Crypto for JavaCrypto {
    fn verify(&mut self, alg: Algorithm, key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        if alg != Algorithm::EcdsaP256Sha256 {
            return false;
        }
        unsafe {
            let env = self.env;
            let args = [self.array(key), self.array(msg), self.array(sig)];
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

    /// The mobile builds use the mobile policy (`mobile-p256`).
    fn p256_only(&self) -> bool {
        true
    }
}

/// `static native int nativeVerify(byte[] roots, byte[] certs, byte[] host,
/// long now, byte[] payload, byte[] envelope)`. `roots` and `certs` are
/// [`CertList`]s: each DER certificate after a 4-byte little-endian length.
/// Returns a `Kind` number.
///
/// # Safety
///
/// The JVM calls this with a valid `JNIEnv` for the current thread, the
/// `ThinVerifier` class and the declared arguments.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_com_datadog_thinverify_ThinVerifier_nativeVerify(
    env: Env,
    class: Obj,
    roots: Obj,
    certs: Obj,
    host: Obj,
    now: i64,
    payload: Obj,
    envelope: Obj,
) -> i32 {
    unsafe {
        let mid: extern "system" fn(Env, Obj, *const c_char, *const c_char) -> *mut c_void =
            f(env, GET_STATIC_METHOD_ID);
        let method = mid(env, class, c"p256Verify".as_ptr(), c"([B[B[B)Z".as_ptr());
        if method.is_null() {
            let clear: extern "system" fn(Env) = f(env, EXCEPTION_CLEAR);
            clear(env);
            return Kind::InvalidArgument as i32;
        }
        let arrays = [roots, certs, host, payload, envelope].map(|a| Bytes::get(env, a));
        let mut kind = Kind::InvalidArgument;
        if let [Some(r), Some(c), Some(h), Some(p), Some(e)] = &arrays {
            let mut crypto = JavaCrypto { env, class, method };
            kind = ddrc_thin::verify(
                &CertList(r.slice()),
                &CertList(c.slice()),
                h.slice(),
                now.max(0) as u64,
                p.slice(),
                e.slice(),
                &mut crypto,
            );
        }
        for b in arrays.into_iter().flatten() {
            b.release(env);
        }
        kind as i32
    }
}

#[cfg(not(test))]
#[link(name = "c")]
unsafe extern "C" {
    fn abort() -> !;
}

/// The prebuilt `core` for 32-bit ARM refers to the unwinder personality in its
/// ARM EHABI tables. With `panic = "abort"` nothing unwinds, but the Android
/// linker still needs the symbol to load the library (a GLOBAL undefined
/// symbol fails `System.loadLibrary`). The nightly `build-std` build has no
/// such reference.
#[cfg(target_arch = "arm")]
#[unsafe(no_mangle)]
pub extern "C" fn rust_eh_personality() {}

#[cfg(not(test))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { abort() }
}
