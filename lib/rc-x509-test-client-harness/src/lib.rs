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

#![doc = include_str!("../README.md")]

use rc_x509_test_helpers as _;
use rc_x509_trust as _;
#[cfg(test)]
use proptest as _;
#[cfg(test)]
use criterion as _;

mod builder;
/// A mock client driving the [`rc_x509_client`] entrypoint end-to-end.
pub mod client;
/// A mocked [`rc_x509_client::host_runtime::Connection`] transport.
pub mod io;
/// Test process logging setup.
pub mod logging;

pub use builder::*;
