// Copyright 2026-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

package com.datadoghq.rcx509.wit;

import io.roastedroot.typewire.runtime.Bindgen;

/**
 * Generates the typed host-side bindings for the {@code
 * datadog:x509/client@0.1.0} Component Model interface from the guest crate's
 * {@code wit/rc-x509.wit} at compile time. The {@code wit/} tree is mirrored
 * onto the compile classpath by the build (see build.gradle.kts), so the
 * guest's own world is the single source of truth.
 */
@Bindgen(world = "rc-x509")
final class Bindings {}
