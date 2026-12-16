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

//! Compile-time build steps.

#![allow(clippy::collapsible_if)]

use std::{
    path::{Path, PathBuf},
    process::Command,
};

/// Locates the `.git` directory by walking up from `start`, and registers
/// the files that change when `HEAD` moves (via commit, checkout, merge,
/// etc) as build script rerun triggers.
///
/// Without this, cargo only reruns this build script when a file within
/// this crate changes, leaving [`env!("BUILD_GIT_COMMIT_HASH")`] stale
/// whenever `HEAD` advances without touching this crate.
fn rerun_if_head_changed(start: &Path) {
    let Some(git_dir) = start
        .ancestors()
        .map(|p| p.join(".git"))
        .find(|p| p.is_dir())
    else {
        return;
    };

    let head = git_dir.join("HEAD");
    println!("cargo:rerun-if-changed={}", head.display());

    // `HEAD` is usually a symbolic ref (e.g. `ref: refs/heads/main`), whose
    // target file also needs to be watched to detect new commits on the
    // current branch. Packed refs are watched too, in case the branch's ref
    // has been packed.
    if let Ok(contents) = std::fs::read_to_string(&head) {
        if let Some(target) = contents.trim().strip_prefix("ref: ") {
            println!("cargo:rerun-if-changed={}", git_dir.join(target).display());
        }
    }
    println!(
        "cargo:rerun-if-changed={}",
        git_dir.join("packed-refs").display()
    );
}

/// Returns the commit hash recorded in the `.cargo_vcs_info.json` that
/// `cargo package` writes into a packaged crate (as published on crates.io),
/// in the form `{"git": {"sha1": "<hash>", ...}, "path_in_vcs": "..."}`.
///
/// Returns `None` if the file doesn't exist or holds no valid hash.
fn vcs_info_hash(path: &Path) -> Option<String> {
    let contents = std::fs::read_to_string(path).ok()?;
    let (_, rest) = contents.split_once("\"sha1\"")?;
    let rest = rest.trim_start().strip_prefix(':')?.trim_start();
    let (hash, _) = rest.strip_prefix('"')?.split_once('"')?;

    let valid = hash.len() == 40 && hash.bytes().all(|b| b.is_ascii_hexdigit());
    if !valid {
        println!(
            "cargo:warning=ignoring invalid commit hash in {}",
            path.display()
        );
        return None;
    }
    Some(hash.to_owned())
}

fn main() {
    // Read at run time rather than with env!(), which would embed the absolute
    // path in the build script binary; hermetic builds (e.g. Bazel's rules_rs)
    // reject that.
    let manifest_dir = PathBuf::from(
        std::env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR"),
    );

    // A packaged crate records the commit it was packaged from. Prefer it, as
    // `git` would otherwise describe whichever repository (if any) the crate
    // is built in.
    let vcs_info = manifest_dir.join(".cargo_vcs_info.json");
    if vcs_info.is_file() {
        println!("cargo:rerun-if-changed={}", vcs_info.display());
        if let Some(hash) = vcs_info_hash(&vcs_info) {
            println!("cargo:rustc-env=BUILD_GIT_COMMIT_HASH={hash}");
            return;
        }
    }

    rerun_if_head_changed(&manifest_dir);

    let git_call = Command::new("git").args(["rev-parse", "HEAD"]).output();

    // Check if the execution succeeded (Ok) and if it did, check if the git
    // command returned 0, else capture the error output.
    let err = match git_call {
        Ok(output) if output.status.success() => {
            let hash = String::from_utf8_lossy(&output.stdout);
            println!("cargo:rustc-env=BUILD_GIT_COMMIT_HASH={hash}");
            None
        }
        Ok(output) => Some(String::from_utf8_lossy(&output.stderr).to_string()),
        Err(e) => Some(e.to_string()),
    };

    // The hash couldn't be read, because of the error output in "err".
    if let Some(err) = err {
        // If there is a build-time override set, use this value:
        if let Some(v) = option_env!("_OVERRIDE_GIT_VERSION_HASH") {
            println!("cargo:rustc-env=BUILD_GIT_COMMIT_HASH={v}");
        } else {
            // else the build is broken.
            println!("cargo:warning=WARNING");
            println!("cargo:warning=");
            println!("cargo:warning=rx-c509-client will have no embedded commit hash: {err}");
            println!("cargo:warning=");
            println!("cargo:warning=set _OVERRIDE_GIT_VERSION_HASH=hash in build env");
            println!("cargo:warning=");
        }
    }
}
