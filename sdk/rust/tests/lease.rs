use std::convert::Infallible;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request};
use futures_util::stream;
use http_body_util::BodyExt;
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::TokioExecutor;
use rhodamine_sdk::{LEASE_HEADER, LeaseLayer, current_lease, scope, with_lease};
use tokio::net::TcpListener;
use tokio::sync::Barrier;
use tokio::task::JoinSet;

#[expect(dead_code, reason = "a test does not call main")]
#[path = "../examples/quote.rs"]
mod quote;

const REQUESTS: usize = 64;

async fn serve(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(async { axum::serve(listener, app).await.unwrap() });
    url
}

/// Sends a request with one lease and returns the body of the answer.
async fn get(client: &Client<HttpConnector, Body>, url: &str, lease: &str) -> String {
    let request = Request::get(url)
        .header(LEASE_HEADER, lease)
        .body(Body::empty())
        .unwrap();
    let body = client
        .request(with_lease(request))
        .await
        .unwrap()
        .into_body()
        .collect()
        .await
        .unwrap();
    String::from_utf8(body.to_bytes().to_vec()).unwrap()
}

/// Answers with the leases that a request has.
async fn echo(headers: HeaderMap) -> String {
    let leases: Vec<_> = headers
        .get_all(LEASE_HEADER)
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    leases.join(",")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_requests_keep_their_leases() {
    let upstream: Arc<str> = serve(Router::new().fallback(echo)).await.into();
    let client = Client::builder(TokioExecutor::new()).build_http();
    let together = Arc::new(Barrier::new(REQUESTS));

    let outbound = client.clone();
    let server = serve(
        Router::new()
            .fallback(move || async move {
                together.wait().await;
                let direct = get(&outbound, &upstream, "old").await;
                // The server polls this body after the handler returned.
                Body::from_stream(stream::once(async move {
                    let late = get(&outbound, &upstream, "old").await;
                    let task = tokio::spawn(scope(current_lease(), async move {
                        get(&outbound, &upstream, "old").await
                    }));
                    Ok::<_, Infallible>(format!("{direct} {late} {}", task.await.unwrap()))
                }))
            })
            .layer(LeaseLayer),
    )
    .await;

    let mut requests = JoinSet::new();
    for i in 0..REQUESTS {
        let (client, server) = (client.clone(), server.clone());
        requests.spawn(async move {
            let lease = format!("{i:032x}");
            assert_eq!(
                get(&client, &server, &lease).await,
                format!("{lease} {lease} {lease}")
            );
        });
    }
    requests.join_all().await;
}

#[tokio::test]
async fn a_request_without_a_lease_does_not_change() {
    let request = || Request::new(());
    assert!(with_lease(request()).headers().is_empty());
    assert!(
        scope(None, async { with_lease(request()) })
            .await
            .headers()
            .is_empty()
    );
}

#[tokio::test]
async fn example_sends_the_lease() {
    let prices = serve(Router::new().fallback(echo)).await;
    let server = serve(quote::app(prices.parse().unwrap())).await;
    let client = Client::builder(TokioExecutor::new()).build_http();
    assert_eq!(get(&client, &server, "a").await, "a");
}

#[test]
fn guide_has_the_example() {
    let guide = include_str!("../../../docs/guides/context-leases.md");
    assert!(guide.contains(include_str!("../examples/quote.rs")));
}
