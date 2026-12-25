//! Answers each request with the prices of a second service.

use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode, Uri};
use axum::response::Response;
use axum::{Router, routing::get};
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::TokioExecutor;
use rhodamine_sdk::{LeaseLayer, with_lease};

type Prices = (Client<HttpConnector, Body>, Uri);

async fn quote(State((client, prices)): State<Prices>) -> Result<Response, StatusCode> {
    let mut request = Request::new(Body::empty());
    *request.uri_mut() = prices;
    let answer = client
        .request(with_lease(request))
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    Ok(answer.map(Body::new))
}

pub fn app(prices: Uri) -> Router {
    Router::new()
        .route("/", get(quote))
        .layer(LeaseLayer)
        .with_state((Client::builder(TokioExecutor::new()).build_http(), prices))
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = app(Uri::from_static("http://prices:8080/"));
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await?;
    axum::serve(listener, app).await
}
