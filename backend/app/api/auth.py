from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, HTTPException, Request, Response
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError

from app.api.dependencies import CurrentUser, Db, client_ip
from app.core.security import DUMMY_HASH, hasher, issue, subject, token_digest, verify_password
from app.models.db import RefreshToken, User, utc_now
from app.schemas.review import Credentials

router = APIRouter(prefix="/auth", tags=["authentication"])
COOKIE = "review_refresh"


def auth_limit(request: Request) -> None:
    request.app.state.limiter.check("auth", client_ip(request), 20)


def protect_cookie(request: Request) -> None:
    origin = request.headers.get("origin")
    if request.headers.get("x-review-client") != "1" or (
        origin and origin not in request.app.state.settings.origins
    ):
        raise HTTPException(403, "Request origin is not trusted")


def session_tokens(user: User, request: Request, response: Response, db: Db) -> dict:
    settings = request.app.state.settings
    access, _ = issue(settings, user.id, "access", timedelta(minutes=settings.access_minutes))
    refresh, expiry = issue(settings, user.id, "refresh", timedelta(days=settings.refresh_days))
    db.add(RefreshToken(
        digest=token_digest(refresh), user_id=user.id,
        expires_at=datetime.fromtimestamp(expiry, timezone.utc),
    ))
    db.commit()
    response.set_cookie(
        COOKIE, refresh, max_age=settings.refresh_days * 86400, httponly=True,
        samesite="strict", secure=settings.cookie_secure, path="/api/auth",
    )
    return {"access_token": access, "token_type": "bearer", "email": user.email}


@router.post("/register", status_code=201)
def register(credentials: Credentials, request: Request, response: Response, db: Db):
    protect_cookie(request)
    auth_limit(request)
    user = User(email=credentials.email.lower(), password_hash=hasher.hash(credentials.password))
    try:
        db.add(user)
        db.flush()
        return session_tokens(user, request, response, db)
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "An account already exists for this email") from None


@router.post("/login")
def login(credentials: Credentials, request: Request, response: Response, db: Db):
    protect_cookie(request)
    auth_limit(request)
    user = db.scalar(select(User).where(User.email == credentials.email.lower()))
    if not verify_password(user.password_hash if user else DUMMY_HASH, credentials.password) or not user:
        raise HTTPException(401, "Email or password is incorrect")
    if hasher.check_needs_rehash(user.password_hash):
        user.password_hash = hasher.hash(credentials.password)
    return session_tokens(user, request, response, db)


@router.post("/refresh")
def refresh(request: Request, response: Response, db: Db):
    protect_cookie(request)
    request.app.state.limiter.check("refresh", client_ip(request), 30)
    token = request.cookies.get(COOKIE, "")
    user_id = subject(request.app.state.settings, token, "refresh")
    consumed = db.execute(delete(RefreshToken).where(
        RefreshToken.digest == token_digest(token), RefreshToken.user_id == user_id,
        RefreshToken.expires_at > utc_now(),
    ))
    user = db.get(User, user_id)
    if consumed.rowcount != 1 or user is None:
        raise HTTPException(401, "Invalid or expired session")
    db.execute(delete(RefreshToken).where(RefreshToken.expires_at <= utc_now()))
    return session_tokens(user, request, response, db)


@router.post("/logout", status_code=204)
def logout(request: Request, db: Db):
    protect_cookie(request)
    token = request.cookies.get(COOKIE)
    if token:
        db.execute(delete(RefreshToken).where(RefreshToken.digest == token_digest(token)))
        db.commit()
    response = Response(status_code=204)
    response.delete_cookie(COOKIE, path="/api/auth", httponly=True, samesite="strict",
                           secure=request.app.state.settings.cookie_secure)
    return response


@router.get("/me")
def me(user: CurrentUser):
    return {"id": user.id, "email": user.email, "created_at": user.created_at}
