from typing import Annotated

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.security import subject
from app.models.db import User

bearer = HTTPBearer(auto_error=False)


def open_db(request: Request):
    with request.app.state.sessions() as session:
        yield session


Db = Annotated[Session, Depends(open_db, scope="function")]


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def require_user(
    request: Request, db: Db, token: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]
) -> User:
    if not token:
        raise HTTPException(401, "Sign in to continue")
    identifier = subject(request.app.state.settings, token.credentials, "access")
    request.app.state.limiter.check("api-ip", client_ip(request), 360)
    request.app.state.limiter.check("user", identifier, 180)
    user = db.get(User, identifier)
    if user is None:
        raise HTTPException(401, "Invalid or expired session")
    return user


CurrentUser = Annotated[User, Depends(require_user, scope="function")]
