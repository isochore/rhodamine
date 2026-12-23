"""Request hooks for httpx."""

from __future__ import annotations

import httpx

from . import HEADER, current_lease

__all__ = ["add_lease", "add_lease_async"]


def add_lease(request: httpx.Request) -> None:
    """Add the current lease to a request of an httpx.Client."""
    if lease := current_lease():
        request.headers[HEADER] = lease


async def add_lease_async(request: httpx.Request) -> None:
    """Add the current lease to a request of an httpx.AsyncClient."""
    add_lease(request)
