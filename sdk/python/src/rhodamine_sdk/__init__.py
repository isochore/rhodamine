"""Carries the lease of an inbound request to the outbound requests that it causes.

The wire proxy adds a lease to each inbound request of a pod that uses ContextLeaseScope. An
outbound request without a lease carries the label of the full pod.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Iterable, Iterator, MutableMapping
from contextvars import Context, ContextVar, copy_context
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from _typeshed.wsgi import StartResponse, WSGIApplication, WSGIEnvironment

__all__ = ["HEADER", "ASGIMiddleware", "WSGIMiddleware", "current_lease"]

HEADER = "x-rhodamine-lease"

_lease: ContextVar[str | None] = ContextVar("rhodamine_lease", default=None)

_Message = MutableMapping[str, Any]
_Receive = Callable[[], Awaitable[_Message]]
_Send = Callable[[_Message], Awaitable[None]]
_ASGIApplication = Callable[[_Message, _Receive, _Send], Awaitable[None]]


def current_lease() -> str | None:
    """Return the lease of the inbound request that this code works for."""
    return _lease.get()


class ASGIMiddleware:
    """Keeps the lease of each inbound HTTP request and WebSocket of an ASGI application."""

    def __init__(self, app: _ASGIApplication) -> None:
        self._app = app

    async def __call__(self, scope: _Message, receive: _Receive, send: _Send) -> None:
        name = HEADER.encode()
        lease = next((v.decode("latin-1") for k, v in scope.get("headers", ()) if k == name), None)
        token = _lease.set(lease)
        try:
            await self._app(scope, receive, send)
        finally:
            _lease.reset(token)


class WSGIMiddleware:
    """Keeps the lease of each inbound HTTP request of a WSGI application."""

    def __init__(self, app: WSGIApplication) -> None:
        self._app = app

    def __call__(self, environ: WSGIEnvironment, start_response: StartResponse) -> Iterable[bytes]:
        context = copy_context()
        context.run(_lease.set, environ.get("HTTP_X_RHODAMINE_LEASE"))
        return _Body(context, context.run(self._app, environ, start_response))


class _Body:
    """A response body that the server reads after the application returned."""

    def __init__(self, context: Context, body: Iterable[bytes]) -> None:
        self._context = context
        self._body = body
        self._chunks = context.run(iter, body)

    def __iter__(self) -> Iterator[bytes]:
        return self

    def __next__(self) -> bytes:
        return self._context.run(next, self._chunks)

    def close(self) -> None:
        if close := getattr(self._body, "close", None):
            self._context.run(close)
