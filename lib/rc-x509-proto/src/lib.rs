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

// Codegen doesn't always have docs.
#![allow(missing_docs)]
// Crate level docs pulled from the README.
#![doc = include_str!("../README.md")]

// Only depended on directly to enable its `serde` feature for the `Bytes`
// type used in generated code; not referenced by name otherwise.
use bytes as _;

#[allow(clippy::useless_borrows_in_formatting)]
pub(crate) mod rc {
    pub(crate) mod x509 {
        pub mod protocol {
            pub mod v1 {
                include!(concat!(env!("OUT_DIR"), "/rc.x509.protocol.v1.rs"));

                /// Extend the [`DispatchRequest`] with helper methods.
                impl DispatchRequest {
                    /// Extract the [`DispatchRequestPayload::connection_id`]
                    /// from this request, without parsing the rest of the
                    /// payload.
                    ///
                    /// Returns [`None`] if the payload contains no connection
                    /// ID, or an error if the wire encoding is invalid.
                    pub fn decode_connection_id(
                        &self,
                    ) -> Result<Option<ConnectionId>, ::prost::DecodeError> {
                        #[derive(::prost::Message)]
                        struct ConnectionIdTag1 {
                            /// See [`DispatchRequestPayload::connection_id`].
                            #[prost(message, optional, tag = "1")]
                            connection_id: Option<ConnectionId>,
                        }

                        crate::decode::<ConnectionIdTag1>(self.encoded_dispatch_request.as_ref())
                            .map(|v| v.connection_id)
                    }
                }
            }
        }

        pub mod magic_tunnel {
            pub mod v1 {
                include!(concat!(env!("OUT_DIR"), "/rc.x509.magic_tunnel.v1.rs"));
            }
            pub mod remote_config {
                pub mod v1 {
                    include!(concat!(
                        env!("OUT_DIR"),
                        "/rc.x509.magic_tunnel.remote_config.v1.rs"
                    ));
                    include!(concat!(
                        env!("OUT_DIR"),
                        "/rc.x509.magic_tunnel.remote_config.v1.serde.rs"
                    ));
                }
                pub mod rc_secrets {
                    pub mod v1 {
                        include!(concat!(
                            env!("OUT_DIR"),
                            "/rc.x509.magic_tunnel.remote_config.rc_secrets.v1.rs"
                        ));
                        include!(concat!(
                            env!("OUT_DIR"),
                            "/rc.x509.magic_tunnel.remote_config.rc_secrets.v1.serde.rs"
                        ));
                    }
                }
            }
            pub mod ndm {
                pub mod secrets {
                    pub mod v1 {
                        include!(concat!(
                            env!("OUT_DIR"),
                            "/rc.x509.magic_tunnel.ndm.secrets.v1.rs"
                        ));
                        include!(concat!(
                            env!("OUT_DIR"),
                            "/rc.x509.magic_tunnel.ndm.secrets.v1.serde.rs"
                        ));
                    }
                }
            }
            pub mod agent_integrations {
                pub mod remote_queries {
                    pub mod v1alpha1 {
                        include!(concat!(
                            env!("OUT_DIR"),
                            "/rc.x509.magic_tunnel.agent_integrations.remote_queries.v1alpha1.rs"
                        ));
                        include!(concat!(
                            env!("OUT_DIR"),
                            "/rc.x509.magic_tunnel.agent_integrations.remote_queries.v1alpha1.serde.rs"
                        ));
                    }
                }
            }
        }
        pub mod signature {
            pub mod v1 {
                include!(concat!(env!("OUT_DIR"), "/rc.x509.signature.v1.rs"));
            }
        }
    }
}

#[cfg(any(test, feature = "arbitrary"))]
use proptest::prelude::Strategy;
use prost::bytes::{Buf, Bytes};

// Publicly export the modules at the crate root.
pub use crate::rc::x509::magic_tunnel;
pub use crate::rc::x509::protocol;
pub use crate::rc::x509::signature;

/// The compiled `FileDescriptorSet` for this crate's protobuf definitions.
///
/// Downstream crates that compile their own `.proto` files and `import` one
/// of these messages (e.g. `signature.proto`) can pass this to an
/// `extern_path_with_descriptor`-style API to reference the Rust types
/// exported above, without needing to locate this crate's `.proto` sources
/// on disk.
pub const FILE_DESCRIPTOR_SET: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/rc_x509_proto_descriptor.bin"));

// Re-exports for callers to import, instead of having to depend on `prost`
// directly.
pub use pbjson_types::Timestamp;
pub use prost::{DecodeError, Message as Serialisable};

/// Encode an instance of `T` into a byte array that can be decoded with
/// [`decode()`].
pub fn encode<T>(value: &T) -> Bytes
where
    T: Serialisable + Default,
{
    T::encode_to_vec(value).into()
}

/// Decode a `T` from `buf`, previously encoded with [`encode()`].
pub fn decode<T>(buf: impl Buf) -> Result<T, DecodeError>
where
    T: Serialisable + Default,
{
    T::decode(buf)
}

impl core::fmt::Debug
    for magic_tunnel::remote_config::rc_secrets::v1::PrepareSecretDeliveryResponse
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PrepareSecretDeliveryResponse")
            .field("status", &self.status)
            .field("token", &"<redacted>")
            .field("public_key", &self.public_key)
            .field("key_type", &self.key_type)
            .field("key_validity", &self.key_validity)
            .finish()
    }
}

impl core::fmt::Debug for magic_tunnel::remote_config::rc_secrets::v1::DeliveredSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DeliveredSecret")
            .field("secret_id", &self.secret_id)
            .field("payload", &"<redacted>")
            .finish()
    }
}

/// A value generator for [`Bytes`] fields on protobuf types (to satisfy the
/// [`proptest::arbitrary::Arbitrary`] trait derived on all protobuf types).
#[cfg(any(test, feature = "arbitrary"))]
pub(crate) fn arbitrary_bytes() -> impl Strategy<Value = Bytes> {
    proptest::prelude::any::<Vec<u8>>().prop_map(Bytes::from)
}

/// A value generator for the [`Bytes`]-carrying variant of a `oneof`, to
/// satisfy the [`proptest::arbitrary::Arbitrary`] trait derived on the
/// generated `oneof` enum.
///
/// `derive(Arbitrary)` treats a `#[proptest(strategy = ...)]` attribute placed
/// on an enum variant (rather than a field) as producing the *whole* enum
/// value for that variant, so the strategy must construct `v` itself instead
/// of just the inner [`Bytes`].
#[cfg(any(test, feature = "arbitrary"))]
pub(crate) fn arbitrary_bytes_oneof<T>(v: impl Fn(Bytes) -> T + 'static) -> impl Strategy<Value = T>
where
    T: core::fmt::Debug,
{
    arbitrary_bytes().prop_map(v)
}

/// A value generator for [`pbjson_types::Timestamp`] fields (to satisfy the
/// [`proptest::arbitrary::Arbitrary`] trait derived on all protobuf types).
#[cfg(any(test, feature = "arbitrary"))]
pub(crate) fn arbitrary_timestamp() -> impl Strategy<Value = Option<pbjson_types::Timestamp>> {
    proptest::prelude::any::<(i64, i32)>()
        .prop_map(|(seconds, nanos)| Some(pbjson_types::Timestamp { seconds, nanos }))
}

/// A value generator for [`pbjson_types::Duration`] fields (to satisfy the
/// [`proptest::arbitrary::Arbitrary`] trait derived on all protobuf types).
#[cfg(any(test, feature = "arbitrary"))]
pub(crate) fn arbitrary_duration() -> impl Strategy<Value = Option<pbjson_types::Duration>> {
    proptest::prelude::any::<(i64, i32)>()
        .prop_map(|(seconds, nanos)| Some(pbjson_types::Duration { seconds, nanos }))
}

/// A value generator for `map<string, google.protobuf.Any>` fields (to
/// satisfy the [`proptest::arbitrary::Arbitrary`] trait derived on all protobuf
/// types).
#[cfg(any(test, feature = "arbitrary"))]
pub(crate) fn arbitrary_any_map()
-> impl Strategy<Value = std::collections::HashMap<String, prost_types::Any>> {
    proptest::collection::hash_map(
        proptest::prelude::any::<String>(),
        proptest::prelude::any::<(String, Vec<u8>)>()
            .prop_map(|(type_url, value)| prost_types::Any { type_url, value }),
        0..4,
    )
}

#[cfg(test)]
mod tests {
    use crate::protocol::v1::{self, ServerToClient};

    use super::*;

    use proptest::prelude::*;
    use proptest_derive::Arbitrary;

    /// Ensure the encoding of a sample payload does not change (e.g.
    /// serialisation configuration changes).
    #[test]
    fn test_fixture() {
        const WANT: [u8; 2] = [10, 0];

        let payload = ServerToClient {
            message: Some(protocol::v1::server_to_client::Message::Ping(
                protocol::v1::Ping::default(),
            )),
        };

        let got = encode(&payload);
        assert_eq!(got, WANT.as_slice());

        assert_eq!(
            decode::<ServerToClient>(got).expect("must round trip"),
            payload
        );
    }

    #[test]
    fn test_prepare_secret_delivery_response_debug_redacts_token() {
        let resp = magic_tunnel::remote_config::rc_secrets::v1::PrepareSecretDeliveryResponse {
            token: "super-secret-token".to_string(),
            ..Default::default()
        };

        let got = format!("{resp:?}");
        assert!(!got.contains("super-secret-token"), "{got}");
        assert!(got.contains("<redacted>"), "{got}");
        assert_eq!(resp.token, "super-secret-token");
    }

    #[test]
    fn test_delivered_secret_debug_redacts_payload() {
        let delivered = magic_tunnel::remote_config::rc_secrets::v1::DeliveredSecret {
            secret_id: "db-password".to_string(),
            payload: b"super-secret-value".to_vec(),
        };

        let got = format!("{delivered:?}");
        assert!(got.contains("db-password"), "{got}");
        assert!(!got.contains("super-secret-value"), "{got}");
        assert!(!got.contains("115, 117, 112"), "{got}"); // raw byte debug of "sup"
        assert!(got.contains("<redacted>"), "{got}");
    }

    #[test]
    fn test_deliver_secrets_request_reserved_fields() {
        use magic_tunnel::remote_config::rc_secrets::v1::{DeliveredSecret, SecretsEnvelope};
        use magic_tunnel::remote_config::v1::DeliverSecretsRequest;

        #[derive(prost::Message)]
        struct ReservedHeader {
            #[prost(message, optional, tag = "1")]
            secrets: Option<SecretsEnvelope>,
            #[prost(string, tag = "2")]
            connection_id: String,
        }

        let envelope = SecretsEnvelope {
            encryption_context_id: "ctx-1".to_string(),
            secrets: vec![DeliveredSecret {
                secret_id: "s1".to_string(),
                payload: b"val".to_vec(),
            }],
        };
        let req = DeliverSecretsRequest {
            secrets: Some(envelope.clone()),
            connection_id: "conn-123".to_string(),
            reason: "e2e".to_string(),
        };

        let header: ReservedHeader = decode(encode(&req)).expect("must decode reserved fields");
        assert_eq!(header.secrets, Some(envelope));
        assert_eq!(header.connection_id, "conn-123");
    }

    #[test]
    fn test_deliver_snmp_credentials_request_reserved_fields() {
        use magic_tunnel::ndm::secrets::v1::{DeliverSnmpCredentialsRequest, SnmpCredential};
        use magic_tunnel::remote_config::rc_secrets::v1::{DeliveredSecret, SecretsEnvelope};

        #[derive(prost::Message)]
        struct ReservedHeader {
            #[prost(message, optional, tag = "1")]
            secrets: Option<SecretsEnvelope>,
            #[prost(string, tag = "2")]
            connection_id: String,
        }

        let envelope = SecretsEnvelope {
            encryption_context_id: "ctx-1".to_string(),
            secrets: vec![DeliveredSecret {
                secret_id: "cred-1".to_string(),
                payload: br#"{"community":"public"}"#.to_vec(),
            }],
        };
        let req = DeliverSnmpCredentialsRequest {
            secrets: Some(envelope.clone()),
            connection_id: "conn-123".to_string(),
            credentials: vec![SnmpCredential {
                id: "cred-1".to_string(),
                snmp_version: "2c".to_string(),
                ..Default::default()
            }],
        };

        let header: ReservedHeader = decode(encode(&req)).expect("must decode reserved fields");
        assert_eq!(header.secrets, Some(envelope));
        assert_eq!(header.connection_id, "conn-123");
    }

    /// A struct that contains all primitive protobuf types.
    #[derive(prost::Message, PartialEq, Arbitrary)]
    struct Thing {
        #[prost(string, tag = "1")]
        string: String,

        #[prost(float, tag = "3")]
        i_float: f32,
        #[prost(double, tag = "2")]
        i_double: f64,
        #[prost(int32, tag = "4")]
        i_i32: i32,
        #[prost(sint32, tag = "5")]
        i_si32: i32,
        #[prost(sint64, tag = "6")]
        i_si64: i64,
        #[prost(int64, tag = "7")]
        i_i64: i64,
        #[prost(uint32, tag = "8")]
        i_u32: u32,
        #[prost(fixed32, tag = "9")]
        i_fixed32: u32,
        #[prost(fixed64, tag = "10")]
        i_fixed64: u64,
        #[prost(sfixed32, tag = "11")]
        i_sfixed32: i32,
        #[prost(sfixed64, tag = "12")]
        i_sfixed64: i64,
        #[prost(uint64, tag = "13")]
        i_u64: u64,

        #[prost(bool, tag = "14")]
        boolean: bool,

        #[prost(bytes, tag = "15")]
        #[proptest(strategy = "crate::arbitrary_bytes()")]
        bytes: Bytes,

        #[prost(enumeration = "Enum", tag = "16")]
        other: i32,

        #[prost(message, repeated, tag = "17")]
        nested: Vec<Nested>,
    }

    #[derive(prost::Message, PartialEq, Arbitrary)]
    struct Nested {
        #[prost(string, tag = "1")]
        string: String,
    }

    #[derive(Debug, prost::Enumeration, PartialEq)]
    #[repr(i32)]
    enum Enum {
        A = 0,
        B = 1,
    }

    proptest! {
        #[test]
        fn prop_round_trip(
            value in any::<Thing>(),
        ) {
            let encoded = encode(&value);
            assert_eq!(value, decode(encoded).unwrap())
        }
    }

    /// Wrap `encoded_dispatch_request` in a [`v1::DispatchRequest`].
    fn dispatch_request(encoded_dispatch_request: Bytes) -> v1::DispatchRequest {
        v1::DispatchRequest {
            correlation_id: 42,
            signature: None,
            encoded_dispatch_request,
        }
    }

    proptest! {
        /// The connection ID decoded from any valid payload matches the
        /// connection ID in the payload.
        #[test]
        fn prop_decode_connection_id(payload in any::<v1::DispatchRequestPayload>()) {
            let req = dispatch_request(encode(&payload));
            assert_eq!(req.decode_connection_id().unwrap(), payload.connection_id);
        }

        /// If a payload can be deserialised, it always contains the same
        /// connection ID as the connection ID helper method returns.
        #[test]
        fn prop_decode_connection_id_arbitrary_bytes(payload in arbitrary_bytes()) {
            let got = dispatch_request(payload.clone()).decode_connection_id();

            if let Ok(full) = decode::<v1::DispatchRequestPayload>(payload) {
                assert_eq!(got.unwrap(), full.connection_id);
            }
        }
    }
}
