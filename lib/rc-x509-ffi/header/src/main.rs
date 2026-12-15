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

//! Generates the C header for `rc-x509-ffi` with cbindgen.
//!
//! The header is written into the `rc-x509-ffi` crate, to be published with
//! it, and into the Go module, which can't reference files outside of it.
//!
//! Run `cargo run -p rc-x509-ffi-header` after changing the FFI interface, or
//! pass `--check` to fail if the committed headers are out of date.

use std::{path::Path, process::ExitCode};

/// The generated headers, relative to the workspace root.
const HEADERS: [&str; 2] = [
    "lib/rc-x509-ffi/include/libdd_rc.h",
    "ffi-hosts/go/internal/libddrcffi/libdd_rc.h",
];

fn main() -> ExitCode {
    let check = match std::env::args().nth(1).as_deref() {
        None => false,
        Some("--check") => true,
        Some(arg) => {
            eprintln!("unknown argument {arg:?}; usage: rc-x509-ffi-header [--check]");
            return ExitCode::FAILURE;
        }
    };

    // This crate lives at lib/rc-x509-ffi/header in the workspace.
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("workspace root");

    let config = cbindgen::Config::from_file(workspace.join("cbindgen.toml"))
        .expect("failed to load cbindgen.toml");
    let mut header = Vec::new();
    cbindgen::Builder::new()
        .with_crate(workspace.join("lib/rc-x509-ffi"))
        .with_config(config)
        .generate()
        .expect("failed to generate the header")
        .write(&mut header);

    let mut stale = Vec::new();
    for path in HEADERS {
        let full_path = workspace.join(path);
        if std::fs::read(&full_path).is_ok_and(|current| current == header) {
            continue;
        }
        if check {
            stale.push(path);
        } else {
            std::fs::write(&full_path, &header)
                .unwrap_or_else(|e| panic!("failed to write {path}: {e}"));
            println!("updated {path}");
        }
    }

    if !stale.is_empty() {
        eprintln!("out of date: {}", stale.join(", "));
        eprintln!("run `cargo run -p rc-x509-ffi-header` and commit the result");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
