"""The FastAPI router's two-factor routes, over the shared handlers."""

from __future__ import annotations

from collections.abc import Callable
from functools import wraps
from typing import Any

from cross_web import HTTPRequest

from ._context import Context
from ._mfa_flow import (
    CrossAuthSessions,
    MFASessions,
    confirm_handler,
    enroll_handler,
    reauthenticate_handler,
    recovery_codes_handler,
    remove_handler,
    status_handler,
    verify_handler,
)
from ._route import Route
from .utils._response import Response


def _with_session(
    handler: Callable[[HTTPRequest, Context, MFASessions], Response],
) -> Callable[[HTTPRequest, Context], Response]:
    """``handler`` for Cross Auth's own sessions.

    Resolving a sliding session extends it, so the response sends its cookie
    again, as the ``/sessions`` routes do: the browser would otherwise drop
    it at the Max-Age it first got.
    """

    @wraps(handler)
    def endpoint(request: HTTPRequest, context: Context) -> Response:
        sessions = CrossAuthSessions()
        response = handler(request, context, sessions)
        cookie = sessions.rolled_cookie
        if cookie is not None and not any(
            existing.name == cookie.name for existing in response.cookies or []
        ):
            response.cookies = [*(response.cookies or []), cookie]
        return response

    return endpoint


def _responses(descriptions: dict[str, str]) -> dict[str, Any]:
    return {
        "responses": {
            status: {"description": description}
            for status, description in descriptions.items()
        }
    }


_CHANGE_ERRORS = {
    "401": "Not logged in",
    "403": "reauthentication_required: sign in or reauthenticate first",
}


def mfa_routes() -> list[Route]:
    return [
        Route(
            path="/mfa",
            methods=["GET"],
            function=_with_session(status_handler),
            operation_id="get_mfa_status",
            summary="The caller's two-factor authentication status",
            openapi=_responses({"401": "Not logged in"}),
        ),
        Route(
            path="/reauthenticate",
            methods=["POST"],
            function=_with_session(reauthenticate_handler),
            operation_id="reauthenticate",
            summary="Confirm the caller's identity before changing 2FA",
            read_body=True,
            openapi=_responses(
                {"400": "Wrong password or code", "401": "Not logged in"}
            ),
        ),
        Route(
            path="/mfa/totp/enroll",
            methods=["POST"],
            function=_with_session(enroll_handler),
            operation_id="start_totp_enrollment",
            summary="Start setting up an authenticator app",
            read_body=True,
            openapi=_responses(_CHANGE_ERRORS),
        ),
        Route(
            path="/mfa/totp/confirm",
            methods=["POST"],
            function=_with_session(confirm_handler),
            operation_id="confirm_totp_enrollment",
            summary="Confirm an authenticator app with its first code",
            status_code=201,
            read_body=True,
            openapi=_responses(
                {"400": "Wrong code or unknown enrollment", "401": "Not logged in"}
            ),
        ),
        Route(
            path="/mfa/recovery-codes",
            methods=["POST"],
            function=_with_session(recovery_codes_handler),
            operation_id="regenerate_recovery_codes",
            summary="Replace the caller's recovery codes",
            openapi=_responses(_CHANGE_ERRORS),
        ),
        Route(
            path="/mfa/factors/{factor_id}/remove",
            methods=["POST"],
            function=_with_session(remove_handler),
            operation_id="remove_mfa_factor",
            summary="Remove one of the caller's second factors",
            path_parameters=[
                {
                    "name": "factor_id",
                    "in": "path",
                    "required": True,
                    "schema": {"type": "string", "title": "Factor Id"},
                }
            ],
            openapi=_responses({**_CHANGE_ERRORS, "404": "No such factor"}),
        ),
        Route(
            path="/mfa/verify",
            methods=["POST"],
            function=verify_handler,
            operation_id="verify_mfa",
            summary="Finish a sign-in with its second factor",
            read_body=True,
            openapi=_responses(
                {"400": "Wrong code or expired sign-in", "429": "Too many wrong codes"}
            ),
        ),
    ]
