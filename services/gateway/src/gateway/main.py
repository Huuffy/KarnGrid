"""Dev gateway (port 8000): proxies /api/<svc>/<path> to 127.0.0.1:<svc port>/<path>.

Production and wall mode use Caddy on :8443; this exists so development needs no extra binary.
Services still authenticate and authorise every request themselves.
Run: .venv/Scripts/python -m uvicorn gateway.main:build_app --factory --host 127.0.0.1 --port 8000
"""
from __future__ import annotations

from typing import Any

import httpx
from fastapi import Depends, Request
from fastapi.responses import JSONResponse, Response

from karna_common.app import create_app
from karna_common.auth import public
from karna_common.settings import SERVICE_PORTS

HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers",
       "transfer-encoding", "upgrade", "host", "content-length"}


def build_app(transport: httpx.AsyncBaseTransport | None = None) -> Any:
    app = create_app("gateway")
    client = httpx.AsyncClient(transport=transport, timeout=30)

    @app.api_route("/api/{svc}/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
                   dependencies=[Depends(public("reverse proxy; each service enforces auth"))])
    async def proxy(svc: str, path: str, request: Request) -> Response:
        port = SERVICE_PORTS.get(svc.replace("-", "_"))
        if port is None or svc == "gateway":
            return JSONResponse({"detail": "unknown_service"}, status_code=404)
        url = f"http://127.0.0.1:{port}/{path}"
        headers = {k: v for k, v in request.headers.items() if k.lower() not in HOP}
        peer = request.client.host if request.client else ""
        headers["x-forwarded-for"] = peer
        headers["x-forwarded-proto"] = request.url.scheme
        try:
            r = await client.request(request.method, url, params=request.query_params, headers=headers,
                                     content=await request.body())
        except httpx.ConnectError:
            return JSONResponse({"detail": f"{svc}_unavailable"}, status_code=503)
        out = Response(content=r.content, status_code=r.status_code)
        # multi_items(): repeated headers (several Set-Cookie) must stay separate; a dict would merge them into one
        # comma-joined value and the browser would keep only the first cookie (lost krn_csrf -> no silent refresh).
        for k, v in r.headers.multi_items():
            if k.lower() not in HOP | {"content-encoding"}:
                out.headers.append(k, v)
        return out

    return app
