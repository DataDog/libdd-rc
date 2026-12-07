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

//! Conversions between [`ConnectionId`] and its protobuf wire representation.

use rc_crypto::connection_id::ConnectionId;
use rc_x509_proto::protocol::v1;
use thiserror::Error;

/// The expected byte length of a [`ConnectionId`].
const CONNECTION_ID_LEN: usize = 16;

/// The wire [`v1::ConnectionId`] has an invalid length.
#[derive(Debug, Error, PartialEq, Eq)]
#[error("connection ID is an invalid length (got {actual_len} bytes, want {CONNECTION_ID_LEN})")]
pub struct InvalidConnectionIdLength {
    actual_len: usize,
}

impl InvalidConnectionIdLength {
    /// Return the length of the connection ID that was refused as invalid.
    pub fn got_len(&self) -> usize {
        self.actual_len
    }
}

/// Convert `id` into its protobuf wire representation.
pub fn connection_id_to_proto(id: &ConnectionId) -> v1::ConnectionId {
    v1::ConnectionId {
        uuid_v8: id.as_bytes().to_vec().into(),
    }
}

/// Convert the protobuf wire representation `id` into a [`ConnectionId`].
///
/// # Trust
///
/// This does NOT verify the connection ID was derived from a client nonce (see
/// [`UntrustedConnectionId::verify()`]) - as with
/// [`ConnectionId::from_unverified()`], `id` MUST come from a trusted source or
/// be treated as an untrusted value.
///
/// [`UntrustedConnectionId::verify()`]:
///     rc_crypto::connection_id::UntrustedConnectionId::verify
pub fn unverified_proto_to_connection_id(
    id: &v1::ConnectionId,
) -> Result<ConnectionId, InvalidConnectionIdLength> {
    let bytes: [u8; CONNECTION_ID_LEN] =
        id.uuid_v8
            .as_ref()
            .try_into()
            .map_err(|_| InvalidConnectionIdLength {
                actual_len: id.uuid_v8.len(),
            })?;

    Ok(ConnectionId::from_unverified(bytes))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    proptest! {
        /// Any [`ConnectionId`] round trips through the wire representation.
        #[test]
        fn prop_round_trip(id in any::<[u8; CONNECTION_ID_LEN]>()) {
            let id = ConnectionId::from_unverified(id);

            let wire = connection_id_to_proto(&id);
            assert_eq!(wire.uuid_v8.as_ref(), id.as_bytes());

            let got = unverified_proto_to_connection_id(&wire).expect("valid length");
            assert_eq!(got, id);
        }

        /// Any derived [`ConnectionId`] round trips through the wire
        /// representation.
        #[test]
        fn prop_round_trip_derived(
            client_nonce in any::<[u8; 16]>(),
            server_nonce in any::<[u8; 16]>(),
        ) {
            let id = ConnectionId::new(&client_nonce, &server_nonce);

            let got = unverified_proto_to_connection_id(&connection_id_to_proto(&id))
                .expect("valid length");
            assert_eq!(got, id);
        }

        /// Wire connection IDs of any length other than
        /// [`CONNECTION_ID_LEN`] are rejected.
        #[test]
        fn prop_invalid_length(
            bytes in prop::collection::vec(any::<u8>(), 0..64)
                .prop_filter("valid length", |v| v.len() != CONNECTION_ID_LEN),
        ) {
            let wire = v1::ConnectionId {
                uuid_v8: bytes.clone().into(),
            };

            let err = unverified_proto_to_connection_id(&wire).expect_err("invalid length");
            assert_eq!(err.got_len(), bytes.len());
        }
    }
}
