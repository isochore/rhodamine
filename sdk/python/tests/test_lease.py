from __future__ import annotations

import asyncio
import threading
from collections.abc import Awaitable, Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from socketserver import ThreadingMixIn
from typing import TYPE_CHECKING, Any
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

import httpx
import pytest
import quote
import requests

from rhodamine_sdk import HEADER, ASGIMiddleware, WSGIMiddleware, current_lease
from rhodamine_sdk.httpx import add_lease, add_lease_async
from rhodamine_sdk.requests import LeaseAdapter

if TYPE_CHECKING:
    from _typeshed.wsgi import StartResponse, WSGIEnvironment

REQUESTS = 32
# The first request has no lease.
LEASES = [None, *(f"{i:032x}" for i in range(1, REQUESTS))]


class Upstream(BaseHTTPRequestHandler):
    """Answers with the leases that a request has. The path /redirect gives a redirect."""

    def do_GET(self) -> None:
        body = ",".join(self.headers.get_all(HEADER, [])).encode()
        self.send_response(302 if self.path == "/redirect" else 200)
        self.send_header("location", "/")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: Any) -> None:
        pass


class UpstreamServer(ThreadingHTTPServer):
    request_queue_size = REQUESTS


class ApplicationServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True
    request_queue_size = REQUESTS


class QuietHandler(WSGIRequestHandler):
    def log_message(self, *args: Any) -> None:
        pass


@pytest.fixture
def upstream() -> Iterator[str]:
    with UpstreamServer(("127.0.0.1", 0), Upstream) as server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        yield f"http://127.0.0.1:{server.server_port}"
        server.shutdown()
        thread.join()


def headers(lease: str | None) -> dict[str, str]:
    return {HEADER: lease} if lease else {}


def test_concurrent_asgi_requests_keep_their_leases(upstream: str) -> None:
    async def run() -> list[str]:
        started = 0
        together = asyncio.Event()

        async with httpx.AsyncClient(event_hooks={"request": [add_lease_async]}) as outbound:

            async def app(scope: Any, receive: Any, send: Callable[[Any], Awaitable[None]]) -> None:
                nonlocal started
                started += 1
                if started == REQUESTS:
                    together.set()
                await together.wait()
                answer = await asyncio.create_task(outbound.get(upstream))
                await send({"type": "http.response.start", "status": 200, "headers": []})
                await send({"type": "http.response.body", "body": answer.content})

            transport = httpx.ASGITransport(ASGIMiddleware(app))
            async with httpx.AsyncClient(transport=transport, base_url="http://app") as client:
                answers = await asyncio.gather(
                    *(client.get("/", headers=headers(lease)) for lease in LEASES)
                )
                return [answer.text for answer in answers]

    assert asyncio.run(run()) == [lease or "" for lease in LEASES]


def test_concurrent_wsgi_requests_keep_their_leases(upstream: str) -> None:
    together = threading.Barrier(REQUESTS, timeout=30)
    session = requests.Session()
    session.mount("http://", LeaseAdapter(pool_maxsize=REQUESTS))

    with httpx.Client(event_hooks={"request": [add_lease]}) as client:

        def app(environ: WSGIEnvironment, start_response: StartResponse) -> Iterator[bytes]:
            start_response("200 OK", [])

            # The server runs this code after the application returned.
            def body() -> Iterator[bytes]:
                together.wait()
                yield session.get(upstream, timeout=30).content
                yield b" "
                yield client.get(upstream).content

            return body()

        with make_server(
            "127.0.0.1", 0, WSGIMiddleware(app), ApplicationServer, QuietHandler
        ) as server:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            url = f"http://127.0.0.1:{server.server_port}"

            def get(lease: str | None) -> str:
                return requests.get(url, headers=headers(lease), timeout=30).text

            with ThreadPoolExecutor(REQUESTS) as pool:
                answers = list(pool.map(get, LEASES))
            server.shutdown()
            thread.join()

    assert answers == [f"{lease or ''} {lease or ''}" for lease in LEASES]


def test_wsgi_closes_the_body_with_the_lease() -> None:
    closed = []

    class Body:
        def __iter__(self) -> Iterator[bytes]:
            return iter([b"a"])

        def close(self) -> None:
            closed.append(current_lease())

    body = WSGIMiddleware(lambda environ, start_response: Body())(
        {"HTTP_X_RHODAMINE_LEASE": "a"}, lambda *args: lambda data: None
    )
    assert current_lease() is None
    # A server closes the body of a HEAD request without a read.
    body.close()  # type: ignore[attr-defined]
    assert closed == ["a"]


def test_clients_replace_the_lease_and_keep_it_in_a_redirect(upstream: str) -> None:
    session = requests.Session()
    session.mount("http://", LeaseAdapter())
    answers = []

    async def app(scope: Any, receive: Any, send: Any) -> None:
        url, old = f"{upstream}/redirect", {HEADER: "old"}
        answers.append(session.get(url, headers=old, timeout=30).text)
        with httpx.Client(event_hooks={"request": [add_lease]}, follow_redirects=True) as client:
            answers.append(client.get(url, headers=old).text)

    async def unused(*args: Any) -> Any:
        raise AssertionError

    scope = {"type": "http", "headers": [(b"x-rhodamine-lease", b"new")]}
    asyncio.run(ASGIMiddleware(app)(scope, unused, unused))
    assert answers == ["new", "new"]


def test_example_sends_the_lease(upstream: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(quote, "PRICES", upstream)

    async def run() -> str:
        transport = httpx.ASGITransport(quote.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://app") as client:
            return (await client.get("/", headers=headers("a"))).text

    assert asyncio.run(run()) == "a"


def test_guide_has_the_example() -> None:
    guide = Path(__file__).parents[3] / "docs/guides/context-leases.md"
    assert Path(quote.__file__).read_text() in guide.read_text()
