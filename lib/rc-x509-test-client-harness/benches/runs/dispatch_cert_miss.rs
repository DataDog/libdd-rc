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
    client::{TestClient, TestConn},
};
use rc_x509_test_helpers::test_issuer::{TestCA, TestChain, ValidChain};
use tokio::runtime::Runtime;
use tokio_util::bytes::Bytes;

const URI: &str = "rc.x509.magic_tunnel.remote_config.v1.DebugService/Ping";

/// The number of intermediates to have to fetch.
///
/// This number matches the worst case for a typical prod chain.
const N_INTERMEDIATES: u8 = 2;

static CA: TestCA = TestCA::new();

struct Params {
    name: &'static str,

    /// The number of dispatches performed (amortising cert lookup cost).
    dispatches_per_client: usize,
}

/// Benchmark the unhappy dispatch path where the client must ask for every cert
/// in the chain up to the root.
///
/// This runs two benchmarks:
///
///   * One dispatch: measure the overhead (minus I/O RTT obviously!).
///   * 64 dispatches: verify the cost amortises over many dispatches.
///
pub(crate) fn dispatch_cert_miss(c: &mut Criterion) {
    let runs = [
        Params {
            name: "1_dispatch",
            dispatches_per_client: 1,
        },
        Params {
            name: "64_dispatch",
            dispatches_per_client: 64,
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

    let request = Bytes::from(vec![42; 1024]);

    let mut client = rt.block_on(Client::new());
    let mut make_correlation_id = (0..).map(CorrelationId::new);

    let mut g = c.benchmark_group(format!(
        "dispatch_cert_miss_{N_INTERMEDIATES}_intermediates"
    ));
    g.throughput(criterion::Throughput::Elements(1));

    g.bench_function(v.name, |b| {
        b.iter_custom(|iters| {
            run_iters(
                &rt,
                &mut client,
                v.dispatches_per_client,
                &request,
                &mut make_correlation_id,
                iters,
            )
        })
    });

    g.finish();

    rt.block_on(client.client.shutdown());
}

/// A client with a single connection and no certificates.
struct Client {
    client: TestClient,
    conn: TestConn,

    /// The number of dispatches performed by this client.
    dispatches: usize,
}

impl Client {
    async fn new() -> Self {
        let mut client = TestClientBuilder::default()
            .with_testing_roots(CA.root_cert())
            .build();
        let mut conn = client.new_connection().await;

        conn.perform_handshake().await;

        Self {
            client,
            conn,
            dispatches: 0,
        }
    }
}

/// Perform `iters` dispatch round trips, each signed by a newly generated
/// chain, returning the total time spent.
fn run_iters(
    rt: &Runtime,
    client: &mut Client,
    dispatches_per_client: usize,
    request: &Bytes,
    make_correlation_id: &mut impl Iterator<Item = CorrelationId>,
    iters: u64,
) -> Duration {
    rt.block_on(async {
        let mut total = Duration::ZERO;

        for _ in 0..iters {
            // Handle client cache state by swapping in new instances every
            // configured number of dispatches.
            if client.dispatches == dispatches_per_client {
                std::mem::replace(client, Client::new().await)
                    .client
                    .shutdown()
                    .await;
            }
            client.dispatches += 1;

            // A new chain ensures all certificates are unknown to the client.
            let chain = TestChain::build(&CA, N_INTERMEDIATES, &ValidChain::default());

            let correlation_id = make_correlation_id.next().unwrap();
            let dispatch = client.conn.new_magic_tunnel_dispatch(
                correlation_id,
                &chain.leaf,
                URI,
                request.clone(),
            );

            let start = Instant::now();
            round_trip(&mut client.conn, &chain, dispatch, correlation_id).await;
            total += start.elapsed();
        }

        total
    })
}

/// Send `dispatch` to the client, serve each chain fetch with the single
/// requested certificate, respond to the dispatch as the application, and wait
/// for the client to deliver the response to the server.
async fn round_trip(
    conn: &mut TestConn,
    chain: &TestChain,
    dispatch: rc_x509_client::codec::ServerToClient,
    correlation_id: CorrelationId,
) {
    conn.send(Ok(dispatch)).await;

    // The client fetches each certificate in the chain from the leaf to root.
    let fetch_order = std::iter::once(&chain.leaf).chain(chain.intermediates.iter().rev());
    for want in fetch_order {
        match conn.recv().await.into_inner() {
            ClientToServer::ChainFetch { cert_id } => {
                // Ensure the client actually asked for what we're about to send.
                assert_eq!(cert_id.as_dangerous_comparable(), *want.cert().cert_id());
            }
            v => panic!("unexpected message: {v:?}"),
        }

        conn.push_certs([want.cert()]).await;
    }

    let dispatch = conn.get_application_dispatch().await;
    dispatch
        .respond_magic_tunnel(magic_tunnel_response::Result::Response(Bytes::new()))
        .await;

    match conn.recv().await.into_inner() {
        ClientToServer::DispatchResponse {
            correlation_id: got,
            ..
        } => assert_eq!(got, correlation_id),
        v => panic!("unexpected message: {v:?}"),
    }
}
