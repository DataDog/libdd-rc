// Copyright 2026-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

package com.datadoghq.rcx509.wit;

import com.datadoghq.rcx509.wit.exports.datadog.x509.client.Guest;
import io.roastedroot.typewire.parser.ComponentParser;
import io.roastedroot.typewire.runtime.ComponentInstance;
import io.roastedroot.typewire.runtime.ComponentStore;
import io.roastedroot.typewire.types.WasmComponent;
import io.roastedroot.typewire.wasi.p2.WasiPreview2;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Loads the rc-x509 Component-Model artifact for hosting: the binary parsed
 * by Typewire, its WASI imports linked through {@link WasiPreview2} (the
 * wasm32-wasip2 target embeds the full WASI 0.2 import set — far beyond the
 * {@code wasi:random} the world names — so linking goes through the wasi-p2
 * implementation, which resolves version-compatible interface revisions),
 * and the typed {@code datadog:x509/client} API from the {@code @Bindgen}
 * bindings.
 *
 * <p>Interpreter mode only — the Endive AOT pipeline of the libdatadog
 * remote-config Java host is publishing machinery, not needed to host an
 * e2e sample. Same load pattern as that host, minus the AOT/provenance
 * halves.
 */
public final class X509ComponentHost implements AutoCloseable {

    private final WasiPreview2 wasi;
    private final ComponentStore store;
    private final ComponentInstance instance;
    private final Guest client;

    private X509ComponentHost(
            WasiPreview2 wasi, ComponentStore store, ComponentInstance instance, Guest client) {
        this.wasi = wasi;
        this.store = store;
        this.instance = instance;
        this.client = client;
    }

    /**
     * Loads the component from {@code path}. Validation is off because the
     * WASI instance types reference resource shapes the validator resolves
     * against a full host world, which a standalone component does not carry
     * (same as the libdatadog remote-config host).
     */
    public static X509ComponentHost load(Path path) {
        if (!Files.isRegularFile(path)) {
            throw new IllegalArgumentException("cannot read " + path);
        }
        byte[] bytes;
        try {
            bytes = Files.readAllBytes(path);
        } catch (IOException error) {
            throw new IllegalArgumentException("cannot read " + path, error);
        }

        WasmComponent component =
                ComponentParser.builder().withValidation(false).build()
                        .parse(() -> new ByteArrayInputStream(bytes));

        WasiPreview2 wasi = WasiPreview2.builder().build();
        try {
            ComponentStore store = new ComponentStore();
            ComponentInstance instance = wasi.instantiate(store, component).instance();
            Guest client = new Guest(instance.exportedInstance("datadog:x509/client@0.1.0"));
            return new X509ComponentHost(wasi, store, instance, client);
        } catch (RuntimeException error) {
            wasi.close();
            throw error;
        }
    }

    /** The typed {@code datadog:x509/client@0.1.0} API. */
    public Guest client() {
        return client;
    }

    @Override
    public void close() {
        store.close();
        wasi.close();
    }
}
