#![doc = include_str!("../README.md")]

use std::pin::Pin;
use std::task::{Context, Poll, ready};

use http::{HeaderName, HeaderValue, Request, Response};
use http_body::{Body, Frame, SizeHint};
use pin_project_lite::pin_project;
use tower_layer::Layer;
use tower_service::Service;

/// The HTTP header and the gRPC metadata key of a lease.
pub const LEASE_HEADER: HeaderName = HeaderName::from_static("x-rhodamine-lease");

tokio::task_local! {
    static LEASE: Option<HeaderValue>;
}

/// Returns the lease of the inbound request that this task works for.
pub fn current_lease() -> Option<HeaderValue> {
    LEASE.try_with(Clone::clone).ok().flatten()
}

/// Runs a future with a lease. Use it for a future that runs in a new task.
pub fn scope<F: Future>(lease: Option<HeaderValue>, future: F) -> impl Future<Output = F::Output> {
    LEASE.scope(lease, future)
}

/// Adds the current lease to an outbound request.
pub fn with_lease<B>(mut request: Request<B>) -> Request<B> {
    if let Some(lease) = current_lease() {
        request.headers_mut().insert(LEASE_HEADER, lease);
    }
    request
}

/// Keeps the lease of each inbound request while a service makes the response and its body.
#[derive(Clone, Copy, Debug, Default)]
pub struct LeaseLayer;

impl<S> Layer<S> for LeaseLayer {
    type Service = LeaseService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        LeaseService { inner }
    }
}

/// The service of [`LeaseLayer`].
#[derive(Clone, Debug)]
pub struct LeaseService<S> {
    inner: S,
}

impl<S, B, R> Service<Request<B>> for LeaseService<S>
where
    S: Service<Request<B>, Response = Response<R>>,
{
    type Response = Response<Scoped<R>>;
    type Error = S::Error;
    type Future = Scoped<S::Future>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Request<B>) -> Self::Future {
        let lease = request.headers().get(LEASE_HEADER).cloned();
        let inner = LEASE.sync_scope(lease.clone(), || self.inner.call(request));
        Scoped { lease, inner }
    }
}

pin_project! {
    /// A response future or a response body that runs with a lease.
    #[derive(Debug)]
    pub struct Scoped<T> {
        lease: Option<HeaderValue>,
        #[pin]
        inner: T,
    }
}

impl<F, R, E> Future for Scoped<F>
where
    F: Future<Output = Result<Response<R>, E>>,
{
    type Output = Result<Response<Scoped<R>>, E>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        let result = ready!(LEASE.sync_scope(this.lease.clone(), || this.inner.poll(cx)));
        Poll::Ready(result.map(|response| {
            response.map(|inner| Scoped {
                lease: this.lease.take(),
                inner,
            })
        }))
    }
}

impl<B: Body> Body for Scoped<B> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<B::Data>, B::Error>>> {
        let this = self.project();
        LEASE.sync_scope(this.lease.clone(), || this.inner.poll_frame(cx))
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}
