# Lease SDK for Python

In `ContextLeaseScope`, the Rhodamine wire proxy adds the header `x-rhodamine-lease` to each inbound request. This package sends the same lease with each outbound request that your application makes for that request. It works with ASGI and WSGI applications, and with the clients `httpx` and `requests`.

You need Python 3.10 or later.

```sh
pip install 'rhodamine-sdk[httpx] @ git+https://github.com/isochore/rhodamine#subdirectory=sdk/python'
```

```python
import httpx
from rhodamine_sdk import ASGIMiddleware
from rhodamine_sdk.httpx import add_lease_async

client = httpx.AsyncClient(event_hooks={"request": [add_lease_async]})
app = ASGIMiddleware(app)
```

The [guide to context leases](https://github.com/isochore/rhodamine/blob/main/docs/guides/context-leases.md) has a full server, the other clients, the rules for threads, and the limits.
