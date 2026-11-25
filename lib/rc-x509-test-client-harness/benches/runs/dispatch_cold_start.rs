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

use std::time::{Duration, Instant};

use criterion::Criterion;
use rc_x509_client::host_runtime::CorrelationId;
use rc_x509_test_client_harness::{TestClientBuilder, client::TestClient};
use rc_x509_test_helpers::test_issuer::TestChain;
use tokio::runtime::Runtime;
use tokio_util::bytes::Bytes;

use crate::runs::dispatch::{URI, round_trip};

/// Measure the client "cold start" latency where an existing client:
///
///     * Opens a new connection.
///     * Performs a handshake.
///     * Receives a pre-emptive cert push.
///     * Completes a dispatch using local certs.
///
/// This effectively measures the latency until a dispatch can be delivered for
/// a brand new connection (excluding I/O latency!).
pub(crate) fn dispatch_cold_start(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let chain = TestChain::default();
    let request = Bytes::from(vec![42; 1024]);

    let mut make_correlation_id = (0..).map(CorrelationId::new);

    // Initialise a client, and populate its (client-wide) certificate cache
    // with the full chain using a warm-up connection.
    let mut client = rt.block_on(async {
        let mut client = TestClientBuilder::default()
            .with_testing_roots(chain.root())
            .build();
        let mut conn = client.new_connection().await;

        conn.push_chain(&chain).await;
        conn.perform_handshake().await;

        // Ensure the certs have been processed before closing the connection.
        let correlation_id = make_correlation_id.next().unwrap();
        let dispatch =
            conn.new_magic_tunnel_dispatch(correlation_id, &chain.leaf, URI, request.clone());
        round_trip(&mut conn, dispatch, correlation_id).await;

        conn.close().await;

        client
    });

    let mut g = c.benchmark_group("dispatch_cold_start");
    g.throughput(criterion::Throughput::Elements(1));

    g.bench_function("1kb", |b| {
        b.iter_custom(|iters| {
            run_iters(
                &rt,
                &mut client,
                &chain,
                &request,
                &mut make_correlation_id,
                iters,
            )
        })
    });

    g.finish();

    rt.block_on(client.shutdown());
}

/// Open `iters` connections, each performing a handshake, receiving a cert push
/// of the full chain, and a single dispatch round trip, returning the total time
/// spent.
///
/// Construction (and signing) of the dispatch request is excluded from the
/// measurement.
fn run_iters(
    rt: &Runtime,
    client: &mut TestClient,
    chain: &TestChain,
    request: &Bytes,
    make_correlation_id: &mut impl Iterator<Item = CorrelationId>,
    iters: u64,
) -> Duration {
    rt.block_on(async {
        let mut total = Duration::ZERO;

        for _ in 0..iters {
            // Open the connection, perform the handshake, and push the chain.
            //
            // The client processes messages in order, so any processing of the
            // cert push not complete by the time the push is sent is captured
            // in the dispatch round trip below.
            let start = Instant::now();
            let mut conn = client.new_connection().await;
            conn.perform_handshake().await;
            conn.push_chain(chain).await;
            total += start.elapsed();

            // Sign a dispatch request for this connection (not measured).
            let correlation_id = make_correlation_id.next().unwrap();
            let dispatch =
                conn.new_magic_tunnel_dispatch(correlation_id, &chain.leaf, URI, request.clone());

            // And perform the dispatch round trip.
            let start = Instant::now();
            round_trip(&mut conn, dispatch, correlation_id).await;
            total += start.elapsed();

            conn.close().await;
        }

        total
    })
}
