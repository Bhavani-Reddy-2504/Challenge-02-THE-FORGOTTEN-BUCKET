"""FastAPI application entry point for THE FORGOTTEN BUCKET."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from .db import cleanup_expired_state, init_state_db, verify_evidence_db_exists
from .routes import layers, session, submit

MAX_BODY_BYTES = 131072  # 128 KB
MAX_JSON_DEPTH = 10


def _exceeds_depth(obj: Any, depth: int = 0) -> bool:
    if depth > MAX_JSON_DEPTH:
        return True
    if isinstance(obj, dict):
        return any(_exceeds_depth(v, depth + 1) for v in obj.values())
    if isinstance(obj, list):
        return any(_exceeds_depth(v, depth + 1) for v in obj)
    return False


@asynccontextmanager
async def lifespan(_app: FastAPI):
    verify_evidence_db_exists()
    await init_state_db()
    await cleanup_expired_state()
    yield


app = FastAPI(
    title="Pelagic Forensic Workbench API",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    lifespan=lifespan,
)


@app.exception_handler(RequestValidationError)
async def sanitized_validation_handler(_request: Request, _exc: RequestValidationError) -> JSONResponse:
    """Suppress verbose Pydantic internals or echoed malformed payloads."""
    return JSONResponse(status_code=400, content={"detail": "Invalid or malformed request payload"})


@app.exception_handler(Exception)
async def sanitized_exception_handler(_request: Request, _exc: Exception) -> JSONResponse:
    """Prevent leaking stack traces or filesystem paths on unhandled exceptions."""
    return JSONResponse(status_code=500, content={"detail": "Internal workbench error"})


@app.middleware("http")
async def security_scope_headers(request: Request, call_next) -> Response:
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            if int(content_length) > MAX_BODY_BYTES:
                return JSONResponse(status_code=413, content={"detail": "Request payload exceeds 128 KB limit"})
        except ValueError:
            return JSONResponse(status_code=400, content={"detail": "Invalid Content-Length header"})

    if request.method == "POST" and request.url.path != "/api/layer4/inspect":
        body_bytes = await request.body()
        if len(body_bytes) > MAX_BODY_BYTES:
            return JSONResponse(status_code=413, content={"detail": "Request payload exceeds 128 KB limit"})
        if body_bytes:
            ctype = (request.headers.get("content-type") or "").lower()
            if "application/json" not in ctype:
                return JSONResponse(status_code=400, content={"detail": "Unsupported Content-Type"})
            try:
                parsed = json.loads(body_bytes)
            except Exception:
                return JSONResponse(status_code=400, content={"detail": "Malformed JSON payload"})
            if _exceeds_depth(parsed):
                return JSONResponse(status_code=400, content={"detail": "JSON nesting depth exceeded"})

    response: Response = await call_next(request)
    response.headers["X-Competition-Scope"] = (
        "Live-Authorized-Human-Only-Assessment; Automated-LLM-Agents-Prohibited"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/api/health")
async def health_check() -> JSONResponse:
    """Read-only health probe (zero DB writes)."""
    return JSONResponse({"status": "ok", "service": "forgotten-bucket-api"})


app.include_router(session.router)
app.include_router(session.security_router)
app.include_router(layers.router)
app.include_router(submit.router)
