"""FastAPI application factory."""

from __future__ import annotations

import logging
import os

from fastapi import Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.api import auth as auth_routes
from app.api import totp as totp_routes
from app.db import get_db
from app.errors import AppError
from app.redis_store import get_redis

logger = logging.getLogger(__name__)


def _configure_logging() -> None:
    level = os.environ.get("LOG_LEVEL", "INFO").upper()
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


def create_app() -> FastAPI:
    _configure_logging()
    application = FastAPI(
        title="会员空间平台 IAM · TOTP",
        version="1.0.0",
        description=(
            "TOTP binding (RFC 6238, SHA-1, six digits, thirty second step) "
            "with envelope-encrypted secret storage."
        ),
    )

    @application.exception_handler(AppError)
    async def handle_app_error(  # noqa: ANN001 - framework signature
        request: Request, exc: AppError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"code": exc.code, "message": exc.message},
        )

    @application.exception_handler(RequestValidationError)
    async def handle_validation_error(  # noqa: ANN001 - framework signature
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        # Never echo the submitted value: it may be a password or a TOTP code.
        details = [
            {
                "loc": list(error.get("loc", ())),
                "msg": error.get("msg", ""),
                "type": error.get("type", ""),
            }
            for error in exc.errors()
        ]
        return JSONResponse(
            status_code=422,
            content={
                "code": "validation_error",
                "message": "Request payload validation failed.",
                "details": details,
            },
        )

    application.include_router(auth_routes.router)
    application.include_router(totp_routes.router)

    @application.get("/healthz", tags=["ops"])
    def healthz(db: Session = Depends(get_db)) -> dict[str, str]:
        db.execute(text("SELECT 1"))
        get_redis().ping()
        return {"status": "ok", "database": "ok", "redis": "ok"}

    return application


app = create_app()