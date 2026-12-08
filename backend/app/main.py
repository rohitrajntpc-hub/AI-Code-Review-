from contextlib import asynccontextmanager
from logging import INFO, StreamHandler, getLogger

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import create_engine, text, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import sessionmaker
from starlette.responses import JSONResponse

from app.api import auth, reviews
from app.core.config import Settings, get_settings
from app.core.http import RequestPolicy
from app.core.security import RateLimiter
from app.models.db import Review
from app.services.reviews import ReviewJobs

logger = getLogger("reviewer")
if not logger.handlers:
    logger.addHandler(StreamHandler())
logger.setLevel(INFO)
logger.propagate = False


def create_app(settings: Settings | None = None):
    settings = settings or get_settings()
    engine = create_engine(settings.db_url, pool_pre_ping=True, hide_parameters=True)
    sessions = sessionmaker(engine, expire_on_commit=False)
    jobs = ReviewJobs(settings, sessions)

    @asynccontextmanager
    async def lifespan(app):
        if len(settings.jwt_secret_key.get_secret_value().encode()) < 32:
            raise RuntimeError("Set JWT_SECRET_KEY to a random value of at least 32 bytes")
        with sessions.begin() as db:
            db.execute(update(Review).where(Review.status.in_(["queued", "running"])).values(
                status="failed", error="The server restarted before this review could finish.",
            ))
        try:
            yield
        finally:
            jobs.executor.shutdown(wait=True)
            engine.dispose()

    app = FastAPI(title="AI Code Reviewer", version="1.0.0", lifespan=lifespan,
                  docs_url="/api/docs", openapi_url="/api/openapi.json", redoc_url=None)
    app.state.settings, app.state.sessions, app.state.jobs = settings, sessions, jobs
    app.state.limiter = RateLimiter()
    app.add_middleware(RequestPolicy, body_limit=settings.max_upload_bytes * 6 + 32_768)
    app.add_middleware(
        CORSMiddleware, allow_origins=settings.origins, allow_credentials=True,
        allow_methods=["GET", "POST", "DELETE"], allow_headers=["Authorization", "Content-Type", "X-Review-Client"],
        expose_headers=["X-Request-ID", "Content-Disposition"],
    )
    app.include_router(auth.router, prefix="/api")
    app.include_router(reviews.router, prefix="/api")

    @app.exception_handler(RequestValidationError)
    async def invalid(request: Request, exc: RequestValidationError):
        return JSONResponse({"detail": "Check the submitted fields, format, or size.",
                             "request_id": request.state.request_id}, 422)

    @app.exception_handler(SQLAlchemyError)
    async def database_error(request: Request, exc: SQLAlchemyError):
        logger.error("database_operation_failed")
        return JSONResponse({"detail": "Database temporarily unavailable",
                             "request_id": request.state.request_id}, 503)

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.get("/ready")
    def ready():
        try:
            with engine.connect() as connection:
                connection.execute(text("SELECT id FROM reviews LIMIT 1"))
        except SQLAlchemyError:
            raise HTTPException(503, "Database is not ready") from None
        return {"status": "ready"}

    return app
