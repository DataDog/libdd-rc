#!/usr/bin/env bash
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

#
# Generates a source coverage report for a fuzz target by replaying its corpus.
#
# The corpus is built by running the fuzzer (`cargo +nightly fuzz run`) first -
# the report shows the code reached by the inputs in the corpus.
#
# Outputs (under <crate-dir>/fuzz/coverage/<fuzz-target>/):
#   html/index.html - browsable line-by-line coverage report
#   lcov.info       - for editor integrations (e.g. VS Code "Coverage Gutters")
#
# A per-file summary is printed to stdout.
#
# Requires: cargo-fuzz, and `rustup component add --toolchain nightly
# llvm-tools-preview`.
#
# Usage:
#   ./scripts/fuzz-coverage.sh <crate-dir> <fuzz-target>
#
# Example:
#   ./scripts/fuzz-coverage.sh lib/rc-x509-client message_delivery

set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "Usage: $0 <crate-dir> <fuzz-target>" >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

FUZZ_DIR="${1%/}/fuzz"
TARGET="$2"
CORPUS="${FUZZ_DIR}/corpus/${TARGET}"
OUT_DIR="${FUZZ_DIR}/coverage/${TARGET}"

if [[ ! -d "${CORPUS}" ]] || [[ -z "$(ls -A "${CORPUS}")" ]]; then
    echo "Error: no corpus at ${CORPUS} - run the fuzzer first" >&2
    exit 1
fi

# Matches the fuzz CI workflow.
export RUSTFLAGS="${RUSTFLAGS:---cfg tracing_unstable}"

# Locate the LLVM tools matching the nightly compiler.
SYSROOT="$(rustc +nightly --print sysroot)"
HOST="$(rustc +nightly -vV | sed -n 's/^host: //p')"
LLVM_BIN="${SYSROOT}/lib/rustlib/${HOST}/bin"
if [[ ! -x "${LLVM_BIN}/llvm-cov" ]]; then
    echo "Error: llvm-cov not found - run:" >&2
    echo "    rustup component add --toolchain nightly llvm-tools-preview" >&2
    exit 1
fi

# Replay the corpus with an instrumented build.
#
# The non-FIPS crypto backend is used because the FIPS backend is dynamically
# linked, and the coverage binary cannot locate the library at runtime. Both
# backends exercise the same first-party code.
cargo +nightly fuzz coverage \
    --fuzz-dir "${FUZZ_DIR}" \
    --no-default-features \
    --features non-fips \
    "${TARGET}"

BINARY="target/${HOST}/coverage/${HOST}/release/${TARGET}"
PROFDATA="${OUT_DIR}/coverage.profdata"

# Only report on first-party code.
IGNORE='(/\.cargo/|/\.rustup/|/rustc/|/target/)'

"${LLVM_BIN}/llvm-cov" show "${BINARY}" \
    --instr-profile="${PROFDATA}" \
    --ignore-filename-regex="${IGNORE}" \
    --show-line-counts-or-regions \
    --show-instantiations=false \
    --format=html \
    --output-dir="${OUT_DIR}/html"

"${LLVM_BIN}/llvm-cov" export "${BINARY}" \
    --instr-profile="${PROFDATA}" \
    --ignore-filename-regex="${IGNORE}" \
    --format=lcov >"${OUT_DIR}/lcov.info"

"${LLVM_BIN}/llvm-cov" report "${BINARY}" \
    --instr-profile="${PROFDATA}" \
    --ignore-filename-regex="${IGNORE}"

echo
echo "HTML report: ${OUT_DIR}/html/index.html"
echo "LCOV report: ${OUT_DIR}/lcov.info"
