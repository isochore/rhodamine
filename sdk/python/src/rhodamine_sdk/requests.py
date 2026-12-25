"""A transport adapter for requests."""

from __future__ import annotations

from typing import Any

import requests
from requests.adapters import HTTPAdapter

from . import HEADER, current_lease

__all__ = ["LeaseAdapter"]


class LeaseAdapter(HTTPAdapter):
    """Adds the current lease to each request of a requests.Session."""

    def add_headers(self, request: requests.PreparedRequest, **kwargs: Any) -> None:
        """Add the lease. The session calls this for each request and for each redirect."""
        super().add_headers(request, **kwargs)
        if lease := current_lease():
            request.headers[HEADER] = lease
