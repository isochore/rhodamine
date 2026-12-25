"""Answers each request with the prices of a second service."""

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from rhodamine_sdk import ASGIMiddleware
from rhodamine_sdk.httpx import add_lease_async

PRICES = "http://prices:8080/"
client = httpx.AsyncClient(event_hooks={"request": [add_lease_async]})


async def quote(request: Request) -> Response:
    answer = await client.get(PRICES)
    return Response(answer.content, answer.status_code)


app = ASGIMiddleware(Starlette(routes=[Route("/", quote)]))
