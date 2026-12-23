# Lease SDK for Python

In `ContextLeaseScope`, the Laminar wire proxy adds the header `x-laminar-lease` to each inbound request. This package sends the same lease with each outbound request that your application makes for that request. It works with ASGI and WSGI applications, and with the clients `httpx` and `requests`.

You need Python 3.10 or later.

```sh
pip install 'laminar-sdk[httpx] @ git+https://github.com/isoyuki/laminar#subdirectory=sdk/python'
```

```python
import httpx
from laminar_sdk import ASGIMiddleware
from laminar_sdk.httpx import add_lease_async

client = httpx.AsyncClient(event_hooks={"request": [add_lease_async]})
app = ASGIMiddleware(app)
```

The [guide to context leases](https://github.com/isoyuki/laminar/blob/main/docs/guides/context-leases.md) has a full server, the other clients, the rules for threads, and the limits.
