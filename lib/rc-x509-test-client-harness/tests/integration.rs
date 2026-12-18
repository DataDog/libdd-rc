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

//! Integration tests for the client library.

#![allow(unused_crate_dependencies)] // Tests have false positives.

mod dispatch;

use std::{sync::Arc, time::Duration};

use assert_matches::assert_matches;
use rc_crypto::connection_id::{ConnectionId, IdNonce, UntrustedConnectionId};
use rc_x509_client::codec::{ClientToServer, HandshakeViolation, ProtocolError, ServerToClient};
use rc_x509_proto::protocol::v1;
use rc_x509_test_client_harness::logging;
use rc_x509_test_client_harness::{TestClientBuilder, client::TestClient};
use rc_x509_test_helpers::test_issuer::{TestCA, TestChain, ValidChain};
use rc_x509_trust::chain::MAX_INTERMEDIATES;
use tokio_util::bytes::Bytes;

// TODO(dom:test): multiple connections, different endpoints serving different
// SANs to pin DCs.

/// A simple test of the client lifecycle:
///
///   1. A client is initialised and entrypoint executed.
///   2. Connection events are delivered driving a connection into the active
///      state.
///   3. A PING is sent.
///   4. A PONG is received.
///   5. The library is gracefully stopped.
///
/// Note this occurs without completing the handshake, as a PING can be
/// delivered at any time.
#[tokio::test]
async fn test_ping_pong() {
    logging::init();

    let mut client = TestClient::default();
    let mut conn = client.new_connection().await;

    // The client always sends a HELLO first.
    let got = conn.recv().await;
    assert_matches!(got.into_inner(), ClientToServer::ClientHello { .. });

    // The server then sends a PING:
    conn.send(Ok(ServerToClient::Ping)).await;

    // And the client must respond with PONG.
    let got = conn.recv().await;
    assert_matches!(got.into_inner(), ClientToServer::Pong);

    // Signal the client library shutdown:
    client.shutdown().await;
}

/// Connect the client to the mock backend server and verify the ClientHello
/// values it sends.
#[tokio::test]
async fn test_handshake() {
    logging::init();

    let mut client = TestClient::default();
    let mut conn = client.new_connection().await;

    let got = conn.recv().await;
    let (client_nonce, version) = assert_matches!(
        got.into_inner(),
        ClientToServer::ClientHello {
            client_nonce,
            graceful,
            ungraceful,
            last_closed_connection_duration,
            reconnection_data,
            version_info,
            app_name,
            app_version,
            metadata,
            cert_cache_filter,
            crls,
        } => {
            assert_eq!(client_nonce.len(), 16); // 128 bits of randomness
            assert_eq!(graceful.as_raw(), 0);
            assert_eq!(ungraceful.as_raw(), 0);
            assert_eq!(last_closed_connection_duration.as_seconds(), 0);
            assert_eq!(reconnection_data, None);
            assert_eq!(app_name.to_string(), "test");
            assert_eq!(app_version.to_string(), "0.0.0");
            assert!(metadata.tags().is_empty());

            // A filter describing the (empty) certificate cache is provided.
            assert!(cert_cache_filter.is_some());

            // The client holds no CRLs.
            assert!(crls.is_empty());

            (client_nonce, version_info)
        }
    );

    assert_eq!(
        version.major(),
        env!("CARGO_PKG_VERSION_MAJOR").parse().unwrap()
    );
    assert_eq!(
        version.minor(),
        env!("CARGO_PKG_VERSION_MINOR").parse().unwrap()
    );
    assert_eq!(
        version.patch(),
        env!("CARGO_PKG_VERSION_PATCH").parse().unwrap()
    );
    assert_eq!(
        version.pre().unwrap_or_default(),
        env!("CARGO_PKG_VERSION_PRE")
    );
    // Both crates embed the same hash, or neither does (e.g. when built
    // outside of a git checkout).
    assert_eq!(version.commit(), option_env!("BUILD_GIT_COMMIT_HASH"));

    // Derive the final connection ID:
    let server_nonce = IdNonce::default();
    let connection_id = ConnectionId::new(&client_nonce, server_nonce.as_bytes());

    // Deliver the ACK to the client, which will either:
    //
    //   * Accept the ID and continue processing message, or
    //   * Reject the ID and return a protocol error, and ignore all future
    //     messages.
    //
    // Because this is a valid ID, the former should occur in this test.
    conn.send(Ok(ServerToClient::ClientHelloAck {
        connection_id: UntrustedConnectionId::new(
            Bytes::copy_from_slice(server_nonce.as_bytes()),
            Bytes::copy_from_slice(connection_id.as_bytes()),
        ),
    }))
    .await;

    // No response immediately available from the client, so this times out:
    tokio::time::timeout(Duration::from_millis(50), conn.recv())
        .await
        .expect_err("must timeout - no message expected");

    // And the client will happily respond to our PING, showing the connection
    // is alive:
    conn.send(Ok(ServerToClient::Ping)).await;
    assert_matches!(conn.recv().await.into_inner(), ClientToServer::Pong);

    client.shutdown().await;
}

/// Test handshaking the client while trying to trick it into accepting an
/// existing ID to conduct a replay attack.
///
/// The client should refuse the connection ID, emit a protocol error message to
/// the server, and stop responding to further messages.
#[tokio::test]
async fn test_handshake_invalid_connection_id() {
    logging::init();

    /// The ID we have previously captured signed messages for, that we want to
    /// trick the client into accepting for this connection in order to replay
    /// those old messages to this client:
    const REPLAY_FRIENDLY_ID: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

    let mut client = TestClient::default();
    let mut conn = client.new_connection().await;

    // Read the HELLO from the client:
    let got = conn.recv().await;
    assert_matches!(got.into_inner(), ClientToServer::ClientHello { .. });

    // Send the pre-selected connection ID to the client:
    conn.send(Ok(ServerToClient::ClientHelloAck {
        connection_id: UntrustedConnectionId::new(
            Bytes::copy_from_slice(&[42; 16]),
            Bytes::copy_from_slice(&REPLAY_FRIENDLY_ID),
        ),
    }))
    .await;

    // The client should reject this, informing the backend of a protocol
    // violation:
    assert_matches!(
        conn.recv().await.into_inner(),
        ClientToServer::ProtocolError {
            reason: ProtocolError::Handshake(HandshakeViolation::ConnectionIdRejected),
            is_handshake_complete: false
        }
    );

    // And the client will now no longer respond to our PING, as it refuses to
    // process further messages:
    conn.assert_refuses_messages().await;

    client.shutdown().await;
}

/// Ensure instance statistics accumulate / are reported across connections.
#[tokio::test]
async fn test_connection_metrics() {
    logging::init();

    const DELAY: Duration = Duration::from_secs(60);

    let mut client = TestClient::default();

    let mut conn = client.new_connection().await;
    let got = conn.recv().await;
    assert_matches!(
        got.into_inner(),
        ClientToServer::ClientHello {
            graceful,
            ungraceful,
            last_closed_connection_duration,
            ..
        } => {
            assert_eq!(graceful.as_raw(), 0);
            assert_eq!(ungraceful.as_raw(), 0);
            assert_eq!(last_closed_connection_duration.as_seconds(), 0);
        }
    );

    tokio::time::pause();
    tokio::time::advance(DELAY).await;
    tokio::time::resume();

    conn.close().await;

    let mut conn = client.new_connection().await;
    let got = conn.recv().await;
    assert_matches!(
        got.into_inner(),
        ClientToServer::ClientHello {
            graceful,
            ungraceful,
            last_closed_connection_duration,
            ..
        } => {
            assert_eq!(graceful.as_raw(), 0);
            assert_eq!(ungraceful.as_raw(), 0);
            assert!(last_closed_connection_duration.as_seconds() >= DELAY.as_secs());
        }
    );

    client.shutdown().await;
}

/// Push a certificate chain issued by the client's own test CA, and ensure the
/// client accepts it.
#[tokio::test]
async fn test_push_certs() {
    logging::init();

    let chain = TestChain::default();

    let mut client = TestClientBuilder::default()
        .with_testing_roots(chain.root())
        .build();

    let mut conn = client.new_connection().await;

    conn.perform_handshake().await;

    // Issue a chain rooted at the CA this client was configured to trust, and
    // push it as the server would.
    conn.push_certs(
        chain
            .intermediates
            .iter()
            .chain(std::iter::once(&chain.leaf))
            .map(|v| v.cert()),
    )
    .await;

    // The client must not complain about the pushed certificates, and must
    // remain responsive.
    conn.send(Ok(ServerToClient::Ping)).await;
    assert_matches!(conn.recv().await.into_inner(), ClientToServer::Pong);

    client.shutdown().await;
}

/// The [`ClientHello`] of a new connection contains a binary fuse filter
/// describing the content of the (client-wide) certificate cache.
#[tokio::test]
async fn test_hello_cert_cache_filter() {
    logging::init();

    let chain = TestChain::build(
        &TestCA::new(),
        MAX_INTERMEDIATES as u8,
        &ValidChain::default(),
    );
    let chain_certs = || {
        chain
            .intermediates
            .iter()
            .chain(std::iter::once(&chain.leaf))
    };

    let mut client = TestClientBuilder::default()
        .with_testing_roots(chain.root())
        .build();

    // The HELLO of the first connection must report the chain certificates as
    // missing from the cache.
    //
    // As the filter has a false positive rate of ~0.4%, any single certificate
    // may be reported as present - but all of them being reported as present is
    // a bet I'm happy to make.
    let mut conn = client.new_connection().await;
    let filter = assert_matches!(
        conn.recv().await.into_inner(),
        ClientToServer::ClientHello {
            cert_cache_filter: Some(v),
            ..
        } => v
    );
    assert!(!chain_certs().all(|cert| filter.contains(cert.cert().cert_id())));

    // The size of the filter is a function of the number of cached
    // certificates (none).
    assert_eq!(
        v1::CertFuseFilter::from(Arc::unwrap_or_clone(filter))
            .fingerprints
            .len(),
        12
    );

    // Push the chain to the client over this connection (handshake is
    // incomplete!)
    conn.push_chain(&chain).await;

    // The client processes messages in order, so once the PONG is received the
    // certificates have been added to the cache.
    conn.send(Ok(ServerToClient::Ping)).await;
    assert_matches!(conn.recv().await.into_inner(), ClientToServer::Pong);
    conn.close().await;

    // The HELLO of the next connection must report the cached certificates.
    let mut conn = client.new_connection().await;
    let filter = assert_matches!(
        conn.recv().await.into_inner(),
        ClientToServer::ClientHello {
            cert_cache_filter: Some(v),
            ..
        } => v
    );
    for cert in chain_certs() {
        assert!(filter.contains(cert.cert().cert_id()));
    }

    // The size of the filter is a function of the number of cached
    // certificates (the intermediates and leaf).
    assert_eq!(
        v1::CertFuseFilter::from(Arc::unwrap_or_clone(filter))
            .fingerprints
            .len(),
        24
    );

    // (note: handshake still incomplete)

    client.shutdown().await;
}

/// Ensure reconnection data set by the server is echoed back in the
/// `ClientHello` of subsequent connections, with the most recent value winning.
#[tokio::test]
async fn test_reconnection_data_echoed() {
    logging::init();

    let mut client = TestClient::default();

    // The first connection has no reconnection data to present.
    let mut conn = client.new_connection().await;
    assert_matches!(
        conn.recv().await.into_inner(),
        ClientToServer::ClientHello { reconnection_data, .. } => {
            assert_eq!(reconnection_data, None);
        }
    );

    // The server provides reconnection data before the handshake completes,
    // and then replaces it.
    conn.set_reconnection_data(Bytes::from_static(b"bananas"))
        .await;
    conn.set_reconnection_data(Bytes::from_static(b"platanos"))
        .await;

    // Ensure the client has processed the above before disconnecting.
    conn.send(Ok(ServerToClient::Ping)).await;
    assert_matches!(conn.recv().await.into_inner(), ClientToServer::Pong);
    conn.close().await;

    // The next connection presents the most recent reconnection data.
    let mut conn = client.new_connection().await;
    assert_matches!(
        conn.recv().await.into_inner(),
        ClientToServer::ClientHello { reconnection_data, .. } => {
            assert_eq!(reconnection_data.unwrap().as_bytes().as_ref(), b"platanos");
        }
    );
    conn.close().await;

    client.shutdown().await;
}
