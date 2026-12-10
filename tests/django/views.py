from dataclasses import asdict
from typing import Any, cast

from django.contrib.auth import aauthenticate, alogin, authenticate, login
from django.http import HttpResponseRedirect
from django.contrib.auth.decorators import login_required
from django.contrib.auth.signals import user_logged_in
from django.http import HttpRequest, HttpResponse, HttpResponseNotAllowed, JsonResponse
from django.middleware.csrf import get_token

from cross_auth.django.sessions import (
    list_sessions,
    revoke_other_sessions,
    revoke_session,
)
from cross_auth.django.mfa import (
    confirm_totp_enrollment,
    get_pending_mfa,
    mfa_required,
    reauthentication_required,
    start_totp_enrollment,
)
from cross_auth.exceptions import CrossAuthException
from cross_auth.django.tokens import authenticate_bearer


def home(request: HttpRequest) -> HttpResponse:
    get_token(request)
    user = request.user
    return JsonResponse(
        {
            "authenticated": user.is_authenticated,
            "user_id": str(user.pk) if user.is_authenticated else None,
            "backend": request.session.get("_auth_user_backend"),
        }
    )


@login_required
def private(request: HttpRequest) -> HttpResponse:
    return HttpResponse("private")


def remember(request: HttpRequest) -> HttpResponse:
    """Write to the session, as an anonymous cart would."""
    if request.method != "POST":
        return HttpResponseNotAllowed(["POST"])
    request.session["remembered"] = request.POST.get("value", "yes")
    return HttpResponse("remembered")


def sessions(request: HttpRequest) -> HttpResponse:
    if request.method == "POST":
        if "id" in request.POST:
            return JsonResponse(
                {"revoked": revoke_session(request, request.POST["id"])}
            )
        return JsonResponse({"revoked": revoke_other_sessions(request)})
    return JsonResponse(
        {"sessions": [asdict(session) for session in list_sessions(request)]}
    )


def me(request: HttpRequest) -> HttpResponse:
    """An API view for the OAuth server's clients, as an application writes one."""
    authenticated = authenticate_bearer(request)
    if authenticated is None:
        return JsonResponse({"error": "invalid_token"}, status=401)
    return JsonResponse(
        {
            "user_id": str(authenticated.user.pk),
            "client_id": authenticated.session.client_id,
            "session_id": str(authenticated.session.id),
            "django_user": request.user.is_authenticated,
        }
    )


def api_login(request: HttpRequest) -> HttpResponse:
    """A JSON password login, as a single-page app's backend writes one."""
    user = authenticate(
        request,
        username=request.POST.get("username"),
        password=request.POST.get("password"),
    )
    if user is None:
        return JsonResponse({"error": "invalid_credentials"}, status=400)
    login(request, user)
    return JsonResponse({"user_id": str(user.pk)})


def careful_login(request: HttpRequest) -> HttpResponse:
    """A JSON password login that answers a failed ``login()`` itself."""
    user = authenticate(
        request,
        username=request.POST.get("username"),
        password=request.POST.get("password"),
    )
    assert user is not None
    try:
        login(request, user)
    except RuntimeError:
        # Not a 5xx: Django's session middleware saves the session.
        return JsonResponse({"error": "try_again"}, status=409)
    return JsonResponse({"user_id": str(user.pk)})


def two_logins(request: HttpRequest) -> HttpResponse:
    """Logs in ``first``, then ``second``, on one request."""
    user = None
    for field in ("first", "second"):
        user = authenticate(
            request,
            username=request.POST.get(field),
            password=request.POST.get("password"),
        )
        assert user is not None
        login(request, user)
    assert user is not None
    return JsonResponse({"user_id": str(user.pk)})


def signal_login(request: HttpRequest) -> HttpResponse:
    """Sends ``user_logged_in`` itself, without ``login()``, as token logins do."""
    user = authenticate(
        request,
        username=request.POST.get("username"),
        password=request.POST.get("password"),
    )
    assert user is not None
    user_logged_in.send(sender=user.__class__, request=request, user=user)
    return JsonResponse({"user_id": str(user.pk)})


class _WrappedRequest:
    """A wrapper around the request, shaped like Django REST framework's."""

    def __init__(self, request: HttpRequest) -> None:
        self._request = request

    def __getattr__(self, name: str) -> Any:
        return getattr(self._request, name)

    @property
    def user(self) -> Any:
        return self._request.user

    @user.setter
    def user(self, value: Any) -> None:
        self._request.user = value


def wrapped_login(request: HttpRequest) -> HttpResponse:
    """A JSON password login whose ``login()`` gets a wrapper, not the request."""
    user = authenticate(
        request,
        username=request.POST.get("username"),
        password=request.POST.get("password"),
    )
    if user is None:
        return JsonResponse({"error": "invalid_credentials"}, status=400)
    login(cast(HttpRequest, _WrappedRequest(request)), user)
    return JsonResponse({"user_id": str(user.pk)})


@mfa_required
def two_factor_only(request: HttpRequest) -> HttpResponse:
    return HttpResponse("verified")


@reauthentication_required("/confirm-identity/")
def recently_authenticated(request: HttpRequest) -> HttpResponse:
    """A settings page that needs a recent sign-in or reauthentication."""
    return HttpResponse("recent")


def own_verify_page(request: HttpRequest) -> HttpResponse:
    """An application's verify page (CROSS_AUTH["MFA"]["verify_url"]).

    A POST sets 2FA up for the sign-in that waits to: nobody is signed in.
    """
    get_token(request)
    if request.method == "POST":
        try:
            if "enrollment_id" not in request.POST:
                return JsonResponse(start_totp_enrollment(request).to_json())
            confirmation = confirm_totp_enrollment(
                request,
                enrollment_id=request.POST["enrollment_id"],
                code=request.POST["code"],
                revoke_other_sessions="keep_sessions" not in request.POST,
            )
        except CrossAuthException as error:
            return JsonResponse({"error": error.error}, status=error.status_code)
        waiting = get_pending_mfa(request)
        return JsonResponse(
            {
                "recovery_codes": confirmation.recovery_codes,
                "enrolled": waiting is not None and waiting.enrolled,
            }
        )
    pending = get_pending_mfa(request)
    return JsonResponse(
        {
            "methods": None if pending is None else pending.methods,
            "error": request.GET.get("error"),
            "next": request.GET.get("next"),
        }
    )


async def async_login(request: HttpRequest) -> HttpResponse:
    """An async password login view."""
    user = await aauthenticate(
        request,
        username=request.POST.get("username"),
        password=request.POST.get("password"),
    )
    assert user is not None
    await alogin(request, user)
    return HttpResponseRedirect("/private/")
