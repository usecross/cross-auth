"""Persisted authorization codes shared by their producer and redeemer."""

import secrets
from datetime import datetime, timedelta, timezone
from typing import Literal

from pydantic import AwareDatetime, BaseModel

from ._storage import SecondaryStorage

AUTH_CODE_KEY = "oauth:code:{code}"
AUTH_CODE_TTL = timedelta(minutes=10)


class AuthorizationCodeGrantData(BaseModel):
    user_id: str
    expires_at: AwareDatetime
    client_id: str
    redirect_uri: str

    code_challenge: str
    code_challenge_method: Literal["S256"]

    # How the user authenticated, e.g. the provider id. Codes stored by an
    # older version have no such field and parse with None.
    login_method: str | None = None
    # The second factor the sign-in passed before the code was issued.
    mfa_method: str | None = None

    @property
    def is_expired(self) -> bool:
        return datetime.now(tz=timezone.utc) > self.expires_at


def store_authorization_code(
    storage: SecondaryStorage,
    *,
    user_id: str,
    client_id: str,
    redirect_uri: str,
    code_challenge: str,
    code_challenge_method: Literal["S256"],
    login_method: str | None,
    mfa_method: str | None = None,
) -> str:
    """Store the grant behind a new authorization code and return the code."""
    code = secrets.token_urlsafe(32)
    grant = AuthorizationCodeGrantData(
        user_id=user_id,
        expires_at=datetime.now(tz=timezone.utc) + AUTH_CODE_TTL,
        client_id=client_id,
        redirect_uri=redirect_uri,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
        login_method=login_method,
        mfa_method=mfa_method,
    )
    storage.set(
        AUTH_CODE_KEY.format(code=code),
        grant.model_dump_json(),
        ttl=int(AUTH_CODE_TTL.total_seconds()),
    )
    return code
