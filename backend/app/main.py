"""FastAPI application entry point.

Run with:
    uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.api.routes import router
from app.access import auth
from app.models.db import Operator
from app.database import SessionLocal
from app.core.config import BACKEND_DIR, settings
from app.core.logging import configure_logging, logger
from app.database import init_db

configure_logging(settings.log_level)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    if settings.environment not in ("development","test","production"):
        raise RuntimeError("Profil invalide")
    if settings.environment!="test" and not settings.auth_enabled:
        raise RuntimeError("Authentification obligatoire")
    if settings.workspace not in ("lab","live") or (settings.aws_enabled and settings.workspace!="live"):
        raise RuntimeError("Séparer la base de laboratoire et le périmètre AWS")
    if settings.environment=="production" and (settings.database_url.startswith("sqlite") or settings.cors_allow_all):
        raise RuntimeError("Configuration production invalide")
    init_db()
    with SessionLocal() as db:
        if settings.auth_enabled and not db.query(Operator).filter_by(enabled=True,role='admin').first():
            raise RuntimeError("Créer un administrateur local avec la CLI avant le démarrage")
    logger.info("Sentinel prêt")
    yield
    logger.info("CloudTrail Sentinel arrêté.")


app = FastAPI(
    title="CloudTrail Sentinel API",
    version=settings.app_version,
    description=(
        "Analyse comportementale des événements AWS CloudTrail, détection des "
        "mauvaises configurations IAM et identification des tentatives potentielles "
        "d'escalade de privilèges.\n\n"
        "Aucun endpoint n'effectue d'écriture sur AWS."
    ),
    docs_url="/api/docs",
    redoc_url="/api/redoc",
    openapi_url="/api/openapi.json",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "X-Sentinel"],
    expose_headers=["Content-Disposition"],
    max_age=600,
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Request-ID"]=__import__("secrets").token_hex(12)
    if not request.url.path.startswith(("/api/docs","/api/redoc")):
        response.headers["Content-Security-Policy"]="default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; object-src 'none'"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(_request: Request, exc: StarletteHTTPException):
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": exc.detail, "status_code": exc.status_code},
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(_request: Request, exc: RequestValidationError):
    errors = [
        {"field": ".".join(str(part) for part in error.get("loc", [])), "message": error.get("msg")}
        for error in exc.errors()
    ]
    return JSONResponse(status_code=422, content={"detail": "Requête invalide.", "errors": errors})


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    logger.error("Erreur interne %s",type(exc).__name__)
    return JSONResponse(
        status_code=500,
        content={"detail": "Erreur interne du serveur.", "status_code": 500},
    )


app.include_router(auth)
app.include_router(router)
from app.insights import insights
app.include_router(insights)

@app.get('/livez')
def live():return {'status':'alive'}


@app.get('/readyz')
def ready():
    from sqlalchemy import text
    from app.services.ml import active_model
    with SessionLocal() as session:
        session.execute(text('SELECT 1'))
    return {'database':'ok','inference':'observation' if active_model().get('version') else 'degraded'}

# Serve the built frontend when it is present (single-container deployment).
_FRONTEND_DIST = BACKEND_DIR.parent / "frontend" / "dist"
if (_FRONTEND_DIST/'assets').is_dir() and (_FRONTEND_DIST/'index.html').is_file():
    from fastapi.responses import FileResponse
    from fastapi.staticfiles import StaticFiles

    app.mount("/assets", StaticFiles(directory=str(_FRONTEND_DIST / "assets")), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    def spa(full_path: str):
        """Serve the SPA shell for client-side routes, static files otherwise."""

        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="Ressource API introuvable.")
        candidate = _FRONTEND_DIST / full_path
        if full_path and candidate.resolve().is_relative_to(_FRONTEND_DIST.resolve()) and candidate.is_file():
            return FileResponse(candidate)
        return FileResponse(_FRONTEND_DIST / "index.html")
else:

    @app.get("/", include_in_schema=False)
    def root() -> dict[str, str]:
        return {"service": "CloudTrail Sentinel", "docs": "/api/docs", "version": settings.app_version}
