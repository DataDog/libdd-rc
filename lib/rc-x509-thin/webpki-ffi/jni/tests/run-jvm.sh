#!/bin/sh
# Copyright 2026-Present Datadog, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Host JVM test of the JNI entry point (x86_64 or arm64 host, not Android).
# Needs a JDK (javac, java). Run from the repository root.
set -eu
T=${CARGO_TARGET_DIR:-target}
OUT=$(mktemp -d)
cargo build --manifest-path lib/rc-x509-thin/webpki-ffi/Cargo.toml -p ddrc-webpki-jni --target-dir "$T/webpki-ffi"
cargo run -q -p rc-x509-thin-diff --example jni_cases "$@" > "$OUT/cases.txt"
javac -d "$OUT" lib/rc-x509-thin/webpki-ffi/jni/tests/java/com/datadog/android/flags/internal/signing/RustVerifier.java
java -cp "$OUT" com.datadog.android.flags.internal.signing.RustVerifier   "$T/webpki-ffi/debug/libddrc_webpki_jni.so" "$OUT/cases.txt"
