from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal

from cross_web import HTTPRequest

TokenGrantType = Literal["authorization_code", "password", "device_code"]

# What Context.identify_token can tell a token to be.
TokenKind = Literal["session"]


@dataclass(frozen=True, kw_only=True)
class TokenIssueRequest:
    user_id: str
    client_id: str
    grant_type: TokenGrantType
    scope: str | None
    http_request: HTTPRequest
    username: str | None = None
    # How the user authenticated: "password", "device" for the device grant,
    # or the social provider's id. None for authorization codes stored by a
    # version that did not record it.
    login_method: str | None = None
    # The second factor the sign-in passed, or None when it needed none. Set
    # only from a challenge Cross Auth checked, never from the token request;
    # an issuer that calls issue_session_token passes it on as mfa_method.
    mfa_method: str | None = None


TokenIssuer = Callable[[TokenIssueRequest], tuple[str, int]]


@dataclass(frozen=True)
class IssuedToken:
    """A credential and the durability boundary selected when it was issued."""

    token: str
    expires_in: int
    on_commit: Callable[[Callable[[], None]], None]
