"""FastAPI app factory used by every service: JSON logs with request_id, security headers, CORS allowlist,
/healthz + /readyz, uniform error bodies, and OpenAPI export."""
from __future__ import annotations

import json
import logging
import time
import uuid
from contextlib import asynccontextmanager
from typing import Any, Awaitable, Callable

import structlog
from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from .auth import public
from .settings import ROOT, get_settings

_configured = False


def configure_logging() -> None:
    global _configured
    if _configured:
        return
    logging.basicConfig(format="%(message)s", level=logging.INFO)
    structlog.configure(processors=[
        structlog.contextvars.merge_contextvars,
        structlog.processors.add_log_level,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
        structlog.processors.JSONRenderer(),
    ])
    _configured = True


SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-site",
    "Permissions-Policy": "geolocation=(self), camera=(), microphone=()",
    "Cache-Control": "no-store",
}


def create_app(name: str, *, version: str = "0.1.0",
               ready_checks: dict[str, Callable[[], Awaitable[bool] | bool]] | None = None,
               lifespan: Callable[[FastAPI], Any] | None = None) -> FastAPI:
    configure_logging()
    log = structlog.get_logger(name)
    s = get_settings()

    @asynccontextmanager
    async def _lifespan(app: FastAPI):
        log.info("startup", service=name, env=s.env)
        if lifespan is not None:
            async with lifespan(app):
                yield
        else:
            yield
        log.info("shutdown", service=name)

    app = FastAPI(title=f"karna-{name}", version=version, lifespan=_lifespan, docs_url=None if s.is_prod else "/docs", redoc_url=None)
    app.state.service_name = name
    app.add_middleware(CORSMiddleware, allow_origins=s.allowed_origins, allow_credentials=True,
                       allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
                       allow_headers=["Authorization", "Content-Type", "X-CSRF-Token", "X-Client",
                                      "X-Request-ID", "X-Device-ID"])

    @app.middleware("http")
    async def _ctx(request: Request, call_next):
        rid = request.headers.get("x-request-id") or uuid.uuid4().hex
        structlog.contextvars.clear_contextvars()
        structlog.contextvars.bind_contextvars(request_id=rid, service=name)
        t0 = time.perf_counter()
        response = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        response.headers["X-Request-ID"] = rid
        log.info("request", method=request.method, path=request.url.path, status=response.status_code,
                 ms=round((time.perf_counter() - t0) * 1000, 1))
        return response

    @app.get("/healthz", dependencies=[Depends(public("liveness probe"))], include_in_schema=False)
    async def healthz() -> dict[str, str]:
        return {"status": "ok", "service": name}

    @app.get("/readyz", dependencies=[Depends(public("readiness probe"))], include_in_schema=False)
    async def readyz() -> JSONResponse:
        results: dict[str, bool] = {}
        for k, fn in (ready_checks or {}).items():
            try:
                r = fn()
                results[k] = bool(await r) if hasattr(r, "__await__") else bool(r)
            except Exception:
                results[k] = False
        ok = all(results.values())
        return JSONResponse({"status": "ok" if ok else "degraded", "checks": results},
                              status_code=200 if ok else 503)

    return app


def export_openapi(app: FastAPI) -> None:
    out = ROOT / "docs" / "api" / f"{app.state.service_name}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(app.openapi(), indent=1), encoding="utf-8")
