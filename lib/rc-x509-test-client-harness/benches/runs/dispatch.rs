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
use rc_x509_client::{codec::ClientToServer, host_runtime::CorrelationId};
use rc_x509_proto::magic_tunnel::v1::magic_tunnel_response;
use rc_x509_test_client_harness::{
    TestClientBuilder,
    client::{TestClientToServer, TestConn},
};
use rc_x509_test_helpers::test_issuer::TestChain;
use tokio::runtime::Runtime;
use tokio_util::bytes::Bytes;

pub(crate) const URI: &str = "rc.x509.magic_tunnel.remote_config.v1.DebugService/Ping";

struct Params {
    name: &'static str,
    size_bytes: usize,
}

/// Benchmark the round trip of a single dispatch request, through the client
/// to the application and back, on the happy path - all certificates in the
/// chain are known to the client, so no deferral or chain fetch occurs.
pub(crate) fn dispatch_happy_path(c: &mut Criterion) {
    let runs = [
        Params {
            name: "1kb",
            size_bytes: 1024,
        },
        Params {
            name: "128kb",
            size_bytes: 128 * 1024,
        },
        Params {
            name: "1mb",
            size_bytes: 1024 * 1024,
        },
    ];

    for v in runs {
        run(c, v);
    }
}

fn run(c: &mut Criterion, v: Params) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let chain = TestChain::default();
    let request = Bytes::from(vec![42; v.size_bytes]);

    // Initialise a client with a handshaked connection, and a full chain of
    // certificates.
    let (client, mut conn) = rt.block_on(async {
        let mut client = TestClientBuilder::default()
            .with_testing_roots(chain.root())
            .build();
        let mut conn = client.new_connection().await;

        conn.push_chain(&chain).await;
        conn.perform_handshake().await;

        (client, conn)
    });

    let mut make_correlation_id = (0..).map(CorrelationId::new);

    let mut g = c.benchmark_group("dispatch_happy_path");
    g.throughput(criterion::Throughput::Bytes(request.len() as _));

    g.bench_function(v.name, |b| {
        b.iter_custom(|iters| {
            run_iters(
                &rt,
                &mut conn,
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

/// Perform `iters` dispatch round trips, returning the total time spent.
///
/// Construction (and signing) of the dispatch request isn't included.
fn run_iters(
    rt: &Runtime,
    conn: &mut TestConn,
    chain: &TestChain,
    request: &Bytes,
    make_correlation_id: &mut impl Iterator<Item = CorrelationId>,
    iters: u64,
) -> Duration {
    rt.block_on(async {
        let mut total = Duration::ZERO;

        for _ in 0..iters {
            let correlation_id = make_correlation_id.next().unwrap();
            let dispatch =
                conn.new_magic_tunnel_dispatch(correlation_id, &chain.leaf, URI, request.clone());

            let start = Instant::now();
            round_trip(conn, dispatch, correlation_id).await;
            total += start.elapsed();
        }

        total
    })
}

/// Send `dispatch` to the client, respond to it as the application, and wait
/// for the client to deliver the response to the server.
pub(crate) async fn round_trip(
    conn: &mut TestConn,
    dispatch: rc_x509_client::codec::ServerToClient,
    correlation_id: CorrelationId,
) {
    conn.send(Ok(dispatch)).await;

    let dispatch = conn.get_application_dispatch().await;
    dispatch
        .respond_magic_tunnel(magic_tunnel_response::Result::Response(Bytes::new()))
        .await;

    // The client must respond to the server without a chain fetch (the
    // happy path).
    let got: TestClientToServer = conn.recv().await;
    match got.into_inner() {
        ClientToServer::DispatchResponse {
            correlation_id: got,
            ..
        } => assert_eq!(got, correlation_id),
        v => panic!("unexpected message: {v:?}"),
    }
}
