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

//! Protobuf compilation / codegen.

use glob::glob;

/// Wrap `attr` (the inner part of a `#[...]` attribute) so it is only applied
/// when the `arbitrary` feature is enabled (or when running this crate's tests).
fn arbitrary_attr(attr: &str) -> String {
    format!(r#"#[cfg_attr(any(test, feature = "arbitrary"), {attr})]"#)
}

/// A field attribute that uses the `strategy` expression to generate values
/// for the field's derived `Arbitrary` impl.
fn proptest_generator(strategy: &str) -> String {
    arbitrary_attr(&format!(r#"proptest(strategy = "{strategy}")"#))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut config = prost_build::Config::new();

    // A list of paths to fields that use `Bytes` instead of `Vec<u8>`.
    //
    // This configures the field type, and adds a manual impl of Arbitrary to
    // avoid compilation errors caused by derive(Arbitrary) not being
    // implemented for Bytes.
    //
    // Integrations don't need to change these values - only protocol dev.
    let bytes_fields = [
        "rc.x509.magic_tunnel.v1.MagicTunnelRequest.request",
        "rc.x509.magic_tunnel.v1.MagicTunnelResponse.response",
        "rc.x509.protocol.v1.Certificate.der",
        "rc.x509.protocol.v1.CertFuseFilter.fingerprints",
        "rc.x509.protocol.v1.ChainFetch.cert_id",
        "rc.x509.protocol.v1.ClientHello.nonce",
        "rc.x509.protocol.v1.ClientHello.reconnection_data",
        "rc.x509.protocol.v1.ClientHelloAck.server_nonce",
        "rc.x509.protocol.v1.ClientRevocationState.Entry.der_hash_sha256",
        "rc.x509.protocol.v1.ClientRevocationState.Entry.issuer_cert_id",
        "rc.x509.protocol.v1.ConnectionId.uuid_v8",
        "rc.x509.protocol.v1.CrlPush.Entry.crl_der",
        "rc.x509.protocol.v1.CrlPush.Entry.issuer_cert_id",
        "rc.x509.protocol.v1.DispatchRequest.encoded_dispatch_request",
        "rc.x509.protocol.v1.SetReconnectionData.opaque",
        "rc.x509.signature.v1.DetachedSignature.cert_id",
        "rc.x509.signature.v1.DetachedSignature.signature",
    ];

    for v in bytes_fields {
        config.field_attribute(v, proptest_generator("crate::arbitrary_bytes()"));
    }

    // A `bytes` field nested inside a `oneof` is addressed via the
    // synthesised oneof enum path (`Message.oneof_name.field_name`), rather
    // than the plain `Message.field_name` path used by `bytes_fields` above.
    // `derive(Arbitrary)` also treats a strategy attribute on an enum variant
    // as producing the whole variant, not just the field, so this uses a
    // dedicated helper that constructs the variant itself.
    config.field_attribute(
        "rc.x509.magic_tunnel.v1.MagicTunnelResponse.result.response",
        proptest_generator("crate::arbitrary_bytes_oneof(crate::magic_tunnel::v1::magic_tunnel_response::Result::Response)"),
    );

    // `google.protobuf.Timestamp` is mapped to `prost_types::Timestamp`, which
    // doesn't implement `Arbitrary`, so it needs a manual strategy too.
    for v in [
        "rc.x509.magic_tunnel.remote_config.v1.DeliverSecretsResponse.delivered_at",
        "rc.x509.magic_tunnel.remote_config.v1.PingResponse.now",
        "rc.x509.protocol.v1.ClientRevocationState.Entry.this_update",
    ] {
        config.field_attribute(v, proptest_generator("crate::arbitrary_timestamp()"));
    }

    // Likewise `google.protobuf.Duration`.
    config.field_attribute(
        "rc.x509.magic_tunnel.remote_config.rc_secrets.v1.PrepareSecretDeliveryResponse.key_validity",
        proptest_generator("crate::arbitrary_duration()"),
    );

    // Likewise `google.protobuf.Any` (here, as map values).
    for v in [
        "rc.x509.protocol.v1.MetadataSnapshot.integration_metadata",
        "rc.x509.protocol.v1.MetadataUpdate.integration_metadata",
    ] {
        config.field_attribute(v, proptest_generator("crate::arbitrary_any_map()"));
    }

    // `token` is a bearer credential and `DeliveredSecret.payload` carries
    // secret material, so their derived `Debug` impls are replaced with manual
    // redacting impls in `lib.rs`.
    config.skip_debug([
        "rc.x509.magic_tunnel.remote_config.rc_secrets.v1.PrepareSecretDeliveryResponse",
        "rc.x509.magic_tunnel.remote_config.rc_secrets.v1.DeliveredSecret",
    ]);

    config.type_attribute(
        "rc.x509.signature.v1.DetachedSignature",
        "#[derive(serde::Serialize, serde::Deserialize)]",
    );

    // `google.protobuf.Timestamp` is mapped to the `pbjson_types::Timestamp`
    // rust repr instead of `prost_types::Timestamp` - the former has a
    // serde::Serialise impl.
    config.extern_path(".google.protobuf.Timestamp", "::pbjson_types::Timestamp");
    config.extern_path(".google.protobuf.Duration", "::pbjson_types::Duration");

    // Discover all the protobuf files.
    let mut protos = vec![];
    for entry in glob("protos/**/*.proto").expect("invalid glob") {
        let v = entry?;
        let v = v.to_str().expect("valid unicode path");

        println!("cargo::rerun-if-changed={v}");
        protos.push(v.to_owned());
    }

    // Export a `FileDescriptorSet` so downstream crates can reference these
    // message types with `extern_path_with_descriptor()`.
    let out_dir = std::env::var_os("OUT_DIR")
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "OUT_DIR not set"))?;
    let descriptor_path = std::path::PathBuf::from(out_dir).join("rc_x509_proto_descriptor.bin");
    config
        .bytes(bytes_fields)
        .type_attribute(".", arbitrary_attr("derive(proptest_derive::Arbitrary)"))
        .protoc_arg("--experimental_allow_proto3_optional") // Old protoc versions
        .file_descriptor_set_path(&descriptor_path)
        .compile_protos(&protos, &["protos"])?;

    // Magic tunnel request payloads are passed to policy evaluation by callers,
    // which requires a `Serialize` impl for eval.
    let descriptor_bytes = std::fs::read(&descriptor_path)?;
    pbjson_build::Builder::new()
        .register_descriptors(&descriptor_bytes)?
        .build(&[".rc.x509.magic_tunnel"])?;

    Ok(())
}
