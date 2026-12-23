# Lease SDK for Python

In `ContextLeaseScope`, the wire proxy adds the header `x-laminar-lease` to each inbound request. The application must send the same lease with each outbound request that it makes for that inbound request. This package does that for ASGI and WSGI applications and for the clients `httpx` and `requests`.

If an outbound request has no lease, it carries the label of the full pod. That label is the join of the labels of all requests, so a sink can reject the request.

The package needs Python 3.10 or later. It has no dependency. The extras `httpx` and `requests` install the related client.

```sh
pip install 'laminar-sdk[httpx]'
```

## Example

This server calls a second service for each inbound request. It uses Starlette, but the middleware accepts each ASGI application.

```python
import contextlib
from collections.abc import AsyncIterator

import httpx
from laminar_sdk import ASGIMiddleware
from laminar_sdk.httpx import add_lease_async
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route


@contextlib.asynccontextmanager
async def lifespan(app: Starlette) -> AsyncIterator[dict[str, httpx.AsyncClient]]:
    async with httpx.AsyncClient(
        base_url="http://prices.prod:8080",
        event_hooks={"request": [add_lease_async]},
    ) as client:
        yield {"prices": client}


async def quote(request: Request) -> Response:
    answer = await request.state.prices.get("/v1/today")
    return Response(answer.content, answer.status_code)


app = ASGIMiddleware(Starlette(routes=[Route("/quote", quote)], lifespan=lifespan))
```

A synchronous `httpx.Client` uses the hook `laminar_sdk.httpx.add_lease`.

## WSGI and requests

```python
import requests
from laminar_sdk import WSGIMiddleware
from laminar_sdk.requests import LeaseAdapter

session = requests.Session()
session.mount("http://", LeaseAdapter())
session.mount("https://", LeaseAdapter())

app.wsgi_app = WSGIMiddleware(app.wsgi_app)  # app is a Flask application
```

For other clients, send the header `laminar_sdk.HEADER` with the value of `laminar_sdk.current_lease()`.

## Limits

The lease is in a `contextvars.ContextVar`. `asyncio.create_task` and `asyncio.to_thread` copy it. `loop.run_in_executor` and a new `threading.Thread` do not copy it, so use `contextvars.copy_context().run` there.

The proxy accepts a lease until the inbound request ends. Work that continues after the response carries the label of the pod.
