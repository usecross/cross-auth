"""Two-factor authentication on Django, through real requests and middleware.

Django's own logins (``LoginView`` here, the admin's is the same view) are
held back by the ``user_logged_in`` guard; provider sign-ins by core.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable, Generator, Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import parse_qs, urlparse

import pytest
import time_machine
from asgiref.sync import async_to_sync
from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.base_user import AbstractBaseUser
from django.contrib.auth.signals import user_logged_in
from django.core.exceptions import PermissionDenied
from django.db import OperationalError, connection, connections, models, transaction
from django.db.models import QuerySet
from django.dispatch import Signal
from django.template.loader import render_to_string
from django.test import AsyncClient, Client, override_settings
from django.utils import timezone as django_timezone

from cross_auth import _totp
from cross_auth._mfa import MFA, _Cipher, hash_recovery_code
from cross_auth.django import signals
from cross_auth.django.checks import check_mfa_setup, check_settings
from cross_auth.django.mfa import _revoke_challenges
from cross_auth.django.models import MFAFactor, RecoveryCode, Session
from cross_auth.django.storage import DjangoMFAStorage
from cross_auth.django.test import login_with_mfa
from cross_auth.django.views import mfa_secret_keys

from . import clients, support
from . import settings as test_settings
from .clients import SPA_REDIRECT
from .fake_google import Account, FakeGoogle
from .support import (
    Pkce,
    authorization_codes,
    authorize,
    connect,
    csrf_post,
    exchange,
    row_of,
    sign_in,
    whoami,
)

pytestmark = pytest.mark.django_db(transaction=True)

SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
PASSWORD = "correct horse battery staple"
MFA_MIDDLEWARE = [
    "cross_auth.django.sessions.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "cross_auth.django.mfa.MFAMiddleware",
]


def _mfa_settings(**mfa: Any) -> override_settings:
    return override_settings(
        CROSS_AUTH={**settings.CROSS_AUTH, "MFA": {"issuer": "Acme", **mfa}},
        SESSION_ENGINE="cross_auth.django.sessions",
        MIDDLEWARE=MFA_MIDDLEWARE,
    )


@pytest.fixture(autouse=True)
def mfa_on() -> Iterator[None]:
    with _mfa_settings():
        yield


@pytest.fixture
def client() -> Client:
    return Client(enforce_csrf_checks=True)


@pytest.fixture
def received() -> Iterator[list[tuple[str, dict[str, Any]]]]:
    events: list[tuple[str, dict[str, Any]]] = []
    connected: list[tuple[Signal, Any]] = []
    for name in (
        "mfa_verified",
        "mfa_verification_failed",
        "mfa_factor_added",
        "recovery_code_used",
    ):
        signal: Signal = getattr(signals, name)

        def receiver(sender: object, _name: str = name, **kwargs: Any) -> None:
            events.append((_name, kwargs))

        signal.connect(receiver, weak=False)
        connected.append((signal, receiver))
    yield events
    for signal, receiver in connected:
        signal.disconnect(receiver)


def make_user(email: str = "person@example.com") -> AbstractBaseUser:
    return support.make_user(email, password=PASSWORD)


def add_totp(user: AbstractBaseUser, *, codes: list[str] | None = None) -> None:
    """Give ``user`` an authenticator on SECRET, as a finished enrollment does."""
    cipher = _Cipher({"secret_keys": mfa_secret_keys()})
    store = DjangoMFAStorage()
    now = datetime.now(tz=timezone.utc)
    store.create_factor(
        user_id=user.pk,
        type="totp",
        name="Phone",
        data={"secret": cipher.encrypt(SECRET)},
        created_at=now,
        recovery_code_hashes=[hash_recovery_code(c) for c in codes or []],
    )


def code(secret: str = SECRET) -> str:
    return _totp.code_at(secret, _totp.time_step(datetime.now(tz=timezone.utc)))


def password_login(
    client: Client, next_url: str = "/private/", email: str = "person@example.com"
) -> Any:
    return csrf_post(
        client,
        f"/accounts/login/?next={next_url}",
        {"username": email, "password": PASSWORD},
    )


def stored_sessions() -> list[Session]:
    return list(Session.objects.filter(token_hash__isnull=True))


def test_password_login_waits_for_the_code(
    client: Client, received: list[tuple[str, dict[str, Any]]]
) -> None:
    user = make_user()
    add_totp(user)

    response = password_login(client)

    assert response.status_code == 303
    location = urlparse(response["Location"])
    assert location.path == "/auth/mfa/verify"
    assert parse_qs(location.query) == {"next": ["/private/"]}
    assert response.cookies["mfa_challenge"]["httponly"]
    # The session was saved, but never with the user in it.
    assert [s.user_id for s in stored_sessions()] == [None]
    assert whoami(client)["authenticated"] is False
    user.refresh_from_db()
    assert user.last_login is None

    page = client.get(response["Location"])
    assert page.status_code == 200
    assert b'name="code"' in page.content

    wrong = csrf_post(
        client, "/auth/mfa/verify", {"code": "000000", "next": "/private/"}
    )
    assert wrong.status_code == 400
    assert b"not correct" in wrong.content
    assert whoami(client)["authenticated"] is False

    verified = csrf_post(
        client, "/auth/mfa/verify", {"code": code(), "next": "/private/"}
    )

    assert verified.status_code == 303
    assert verified["Location"] == "/private/"
    me = whoami(client)
    assert me == {
        "authenticated": True,
        "user_id": str(user.pk),
        "backend": "django.contrib.auth.backends.ModelBackend",
    }
    [session] = stored_sessions()
    assert session.user_id == user.pk and session.mfa_method == "totp"
    user.refresh_from_db()
    assert user.last_login is not None
    assert [name for name, _ in received] == ["mfa_verification_failed", "mfa_verified"]
    assert received[1][1]["method"] == "totp"
    assert client.get("/verified/").status_code == 200


def test_an_app_can_draw_its_own_verify_page(google: FakeGoogle) -> None:
    user = make_user("person@gmail.com")
    connect(user)
    add_totp(user, codes=["aaaa-bbbb"])

    with _mfa_settings(verify_url="own_verify"):
        client = Client(enforce_csrf_checks=True)
        waiting = password_login(client, email="person@gmail.com")
        assert waiting["Location"] == "/sign-in/code/?next=%2Fprivate%2F"
        page = client.get(waiting["Location"]).json()
        assert page == {
            "methods": ["totp", "recovery_code"],
            "error": None,
            "next": "/private/",
        }
        # The library's page sends browsers to the app's, keeping the query.
        assert client.get("/auth/mfa/verify?next=/private/")["Location"] == (
            "/sign-in/code/?next=/private/"
        )

        wrong = csrf_post(
            client, "/auth/mfa/verify", {"code": "000000", "next": "/private/"}
        )
        assert wrong.status_code == 303
        assert (
            wrong["Location"] == "/sign-in/code/?error=invalid_code&next=%2Fprivate%2F"
        )
        verified = csrf_post(
            client, "/auth/mfa/verify", {"code": code(), "next": "/private/"}
        )
        assert verified["Location"] == "/private/"
        assert whoami(client)["user_id"] == str(user.pk)
        assert client.get("/sign-in/code/").json()["methods"] is None

        # Provider sign-ins are sent there too, by core.
        other = Client(enforce_csrf_checks=True)
        response = sign_in(other, google, Account(email="person@gmail.com"))
        assert response["Location"] == "/sign-in/code/"


def test_a_user_without_a_factor_logs_in_at_once(client: Client) -> None:
    user = make_user()

    response = password_login(client)

    assert response.status_code == 302
    assert response["Location"] == "/private/"
    assert whoami(client)["user_id"] == str(user.pk)
    # Signed in without a second factor: mfa_required pages refuse it.
    assert client.get("/verified/").status_code == 302


def test_a_json_login_gets_mfa_required(client: Client) -> None:
    user = make_user()
    add_totp(user)

    response = csrf_post(
        client,
        "/api/login",
        {"username": "person@example.com", "password": PASSWORD},
    )
    # A form post navigates; a JSON client asks for JSON.
    assert response.status_code == 303

    client.get("/")
    response = client.post(
        "/api/login",
        {"username": "person@example.com", "password": PASSWORD},
        headers={
            "Accept": "application/json",
            "X-CSRFToken": client.cookies["csrftoken"].value,
        },
    )
    assert response.status_code == 401
    assert response.json() == {
        "error": "mfa_required",
        "error_description": "Two-factor authentication is required",
        "methods": ["totp"],
        "enrollment_required": False,
        "verify_url": "/auth/mfa/verify",
    }
    assert whoami(client)["authenticated"] is False


def test_a_recovery_code_works_once(
    client: Client, received: list[tuple[str, dict[str, Any]]]
) -> None:
    user = make_user()
    add_totp(user, codes=["abcde-fghjk", "mnpqr-stuvw"])

    password_login(client)
    response = csrf_post(client, "/auth/mfa/verify", {"recovery_code": "ABCDE FGHJK"})
    assert response.status_code == 303
    assert whoami(client)["user_id"] == str(user.pk)
    assert ("recovery_code_used", received[0][1]) == received[0]
    assert received[0][1]["remaining"] == 1

    other = Client(enforce_csrf_checks=True)
    password_login(other)
    again = csrf_post(other, "/auth/mfa/verify", {"recovery_code": "abcde-fghjk"})
    assert again.status_code == 400
    assert whoami(other)["authenticated"] is False
    assert RecoveryCode.objects.filter(used_at__isnull=True).count() == 1


def test_a_code_cannot_be_used_twice(client: Client) -> None:
    user = make_user()
    add_totp(user)
    # The clock stands still: the second try is refused as used, not as old.
    with time_machine.travel(datetime.now(tz=timezone.utc), tick=False):
        current = code()

        password_login(client)
        first = csrf_post(client, "/auth/mfa/verify", {"code": current})
        assert first.status_code == 303

        other = Client(enforce_csrf_checks=True)
        password_login(other)
        again = csrf_post(other, "/auth/mfa/verify", {"code": current})
        assert again.status_code == 400
        assert whoami(other)["authenticated"] is False
    del user


def test_a_password_change_ends_the_waiting_login(client: Client) -> None:
    user = make_user()
    add_totp(user)
    password_login(client)

    user.set_password("another password")
    user.save()

    response = csrf_post(client, "/auth/mfa/verify", {"code": code()})
    assert response.status_code == 400
    assert whoami(client)["authenticated"] is False


def test_signing_out_other_sessions_ends_a_login_waiting_for_its_code(
    client: Client,
) -> None:
    """The intruder knows the password and has no session yet, only the
    challenge: signing out everywhere else must stop it too."""
    user = make_user()
    add_totp(user)
    login_with_mfa(client, user)
    intruder = Client(enforce_csrf_checks=True)
    assert password_login(intruder).status_code == 303

    assert csrf_post(client, "/sessions/").json() == {"revoked": 0}

    response = csrf_post(intruder, "/auth/mfa/verify", {"code": code()})
    assert response.status_code == 400
    assert whoami(intruder)["authenticated"] is False


def test_a_login_refused_while_waiting_for_its_code_gets_the_refusal(
    client: Client,
) -> None:
    """The account is deactivated after its password passed. The rule Cross
    Auth asks returns its refusal, which the verify view answers with."""
    user = make_user()
    add_totp(user)
    password_login(client)
    get_user_model().objects.filter(pk=user.pk).update(is_active=False)

    response = client.post(
        "/auth/mfa/verify",
        {"code": code()},
        headers={
            "Accept": "application/json",
            "X-CSRFToken": client.cookies["csrftoken"].value,
        },
    )

    assert response.status_code == 403
    assert response.json() == {
        "error": "access_denied",
        "error_description": "This account is inactive.",
    }
    assert whoami(client)["authenticated"] is False
    assert all(session.user_id is None for session in stored_sessions())


def _password_waiting(client: Client, google: FakeGoogle) -> None:
    assert password_login(client).status_code == 303


def _google_waiting(client: Client, google: FakeGoogle) -> None:
    connect(get_user_model()._default_manager.get())
    response = sign_in(client, google, Account(email="person@example.com"))
    assert response["Location"] == "/auth/mfa/verify"


@pytest.mark.parametrize("start", [_password_waiting, _google_waiting])
def test_a_revocation_while_the_code_is_checked_logs_no_one_in(
    start: Callable[[Client, FakeGoogle], None], client: Client, google: FakeGoogle
) -> None:
    """The sessions are revoked once the code passed but before Django saves
    the session: the verify view saves it and asks again."""
    user = make_user()
    add_totp(user, codes=["abcde-fghjk"])
    start(client, google)

    def revoke(sender: object, request: Any = None, **kwargs: Any) -> None:
        # What a revocation writes first, before it ends the user's sessions.
        _revoke_challenges(request, str(user.pk))

    signals.recovery_code_used.connect(revoke, weak=False)
    try:
        response = csrf_post(
            client, "/auth/mfa/verify", {"recovery_code": "abcde-fghjk"}
        )
    finally:
        signals.recovery_code_used.disconnect(revoke)

    assert response.status_code == 400
    assert whoami(client)["authenticated"] is False
    assert not Session.objects.filter(user=user, revoked_at__isnull=True).exists()


def test_a_login_restored_over_another_users_session_starts_it_empty(
    client: Client,
) -> None:
    """Another user logged in while this one's code was awaited: as Django's
    login() does, the session is flushed rather than handed over."""
    user = make_user()
    add_totp(user)
    password_login(client)
    make_user("other@example.com")
    assert password_login(client, email="other@example.com")["Location"] == (
        "/private/"
    )
    csrf_post(client, "/remember/", {"value": "the other user's"})
    assert client.session["remembered"] == "the other user's"

    verified = csrf_post(client, "/auth/mfa/verify", {"code": code()})

    assert verified.status_code == 303
    assert whoami(client)["user_id"] == str(user.pk)
    assert "remembered" not in client.session


def _signed_in_then_held(client: Client) -> AbstractBaseUser:
    """A user signs in, keeps something in their session and logs in again."""
    user = make_user()
    add_totp(user, codes=["abcde-fghjk"])
    password_login(client)
    csrf_post(client, "/auth/mfa/verify", {"code": code()})
    csrf_post(client, "/remember/", {"value": "the first user's"})
    assert client.session["remembered"] == "the first user's"

    password_login(client)

    assert whoami(client)["authenticated"] is False
    return user


def test_a_held_login_ends_the_session_its_user_was_signed_in_to(
    client: Client,
) -> None:
    """Left without its code, the login does not keep the user's session data
    in an anonymous session for the next user of the browser: Django's
    login() only empties a session that has a user."""
    user = _signed_in_then_held(client)

    assert "remembered" not in client.session
    ended = Session.objects.get(user=user)
    assert ended.revoked_at is not None
    other = make_user("other@example.com")
    assert password_login(client, email="other@example.com")["Location"] == (
        "/private/"
    )
    assert whoami(client)["user_id"] == str(other.pk)
    assert "remembered" not in client.session


def test_a_login_held_over_its_users_own_session_starts_it_empty(
    client: Client,
) -> None:
    user = _signed_in_then_held(client)

    verified = csrf_post(client, "/auth/mfa/verify", {"recovery_code": "abcde-fghjk"})

    assert verified.status_code == 303
    assert whoami(client)["user_id"] == str(user.pk)
    assert "remembered" not in client.session


def test_a_held_login_keeps_what_an_anonymous_session_held(client: Client) -> None:
    """As Django's login() does: what a visitor's session held before they
    signed in is still there once the code checks out."""
    user = make_user()
    add_totp(user)
    csrf_post(client, "/remember/", {"value": "a visitor's"})

    password_login(client)
    assert client.session["remembered"] == "a visitor's"
    csrf_post(client, "/auth/mfa/verify", {"code": code()})

    assert whoami(client)["user_id"] == str(user.pk)
    assert client.session["remembered"] == "a visitor's"


def test_a_login_signal_sent_without_login_leaves_an_anonymous_session_alone(
    client: Client,
) -> None:
    """A view that sends ``user_logged_in`` itself, as token logins do, gives
    the session no new key and no user: it was not this user's session."""
    add_totp(make_user())
    csrf_post(client, "/remember/", {"value": "a visitor's"})

    csrf_post(
        client,
        "/api/signal-login",
        {"username": "person@example.com", "password": PASSWORD},
    )

    assert whoami(client)["authenticated"] is False
    assert client.session["remembered"] == "a visitor's"


def test_wrong_codes_lock_the_account(client: Client) -> None:
    user = make_user()
    add_totp(user)
    # Two sign-ins of five attempts each reach the account's limit of ten.
    for _ in range(2):
        password_login(client)
        for _ in range(5):
            csrf_post(client, "/auth/mfa/verify", {"code": "000000"})

    password_login(client)
    locked = csrf_post(client, "/auth/mfa/verify", {"code": code()})
    assert locked.status_code == 429
    assert whoami(client)["authenticated"] is False
    factor = MFAFactor.objects.get(user=user)
    assert factor.locked_until is not None


def test_provider_sign_in_waits_for_the_code(
    client: Client, google: FakeGoogle
) -> None:
    user = make_user("person@gmail.com")
    connect(user)
    add_totp(user)

    response = sign_in(client, google, Account(email="person@gmail.com"))

    assert response.status_code == 302
    assert response["Location"] == "/auth/mfa/verify"
    assert whoami(client)["authenticated"] is False
    assert all(s.user_id is None for s in stored_sessions())

    verified = csrf_post(client, "/auth/mfa/verify", {"code": code()})
    assert verified.status_code == 303
    assert verified["Location"] == "/"
    me = whoami(client)
    assert me["user_id"] == str(user.pk)
    assert me["backend"] == "cross_auth.django.backends.CrossAuthBackend"
    [session] = stored_sessions()
    assert (session.login_method, session.mfa_method) == ("google", "totp")


def test_apps_can_skip_2fa_for_provider_sign_ins(
    client: Client, google: FakeGoogle
) -> None:
    user = make_user("person@gmail.com")
    connect(user)
    add_totp(user)

    with _mfa_settings(require_for_providers=False):
        response = sign_in(client, google, Account(email="person@gmail.com"))
        assert response.status_code == 302
        assert response["Location"] == "/"
        assert whoami(client)["user_id"] == str(user.pk)
        # Passwords are still challenged.
        other = Client(enforce_csrf_checks=True)
        assert password_login(other, email="person@gmail.com").status_code == 303
        assert whoami(other)["authenticated"] is False


def test_turning_on_2fa(
    client: Client, received: list[tuple[str, dict[str, Any]]]
) -> None:
    user = make_user()
    connect(user)  # a provider verified person@example.com
    other = Client()
    other.force_login(user)
    password_login(client)
    assert whoami(client)["user_id"] == str(user.pk)
    token = client.cookies["csrftoken"].value
    headers = {"X-CSRFToken": token}

    started = client.post(
        "/auth/mfa/totp/enroll",
        {"name": "Phone"},
        content_type="application/json",
        headers=headers,
    )
    assert started.status_code == 200, started.content
    enrollment = started.json()
    assert enrollment["otpauth_uri"].startswith("otpauth://totp/Acme:person")
    assert not MFAFactor.objects.exists()

    first_code = code(enrollment["secret"])
    confirmed = client.post(
        "/auth/mfa/totp/confirm",
        {"enrollment_id": enrollment["enrollment_id"], "code": first_code},
        content_type="application/json",
        headers=headers,
    )
    assert confirmed.status_code == 201, confirmed.content
    body = confirmed.json()
    assert body["factor"]["name"] == "Phone"
    assert len(body["recovery_codes"]) == 10
    # Codes are stored hashed only, and are the ones the user was given.
    stored = RecoveryCode.objects.filter(user=user).values_list("code_hash", flat=True)
    assert sorted(stored) == sorted(
        hash_recovery_code(recovery_code) for recovery_code in body["recovery_codes"]
    )
    assert [name for name, _ in received] == ["mfa_factor_added"]
    assert received[0][1]["enabled_mfa"] is True

    # The other session is signed out; this one stays.
    assert whoami(other)["authenticated"] is False
    assert whoami(client)["user_id"] == str(user.pk)

    status = client.get("/auth/mfa").json()
    assert status["enabled"] is True
    assert status["recovery_codes_remaining"] == 10


def test_2fa_changes_need_a_recent_sign_in(client: Client) -> None:
    user = make_user()
    add_totp(user)
    login_with_mfa(client, user)
    Session.objects.update(created_at=django_timezone.now() - timedelta(minutes=10))
    client.get("/")
    headers = {"X-CSRFToken": client.cookies["csrftoken"].value}
    factor = MFAFactor.objects.get()

    refused = client.post(
        f"/auth/mfa/factors/{factor.pk}/remove",
        content_type="application/json",
        headers=headers,
    )
    assert refused.status_code == 403
    assert refused.json()["error"] == "reauthentication_required"
    assert refused.json()["methods"] == ["password", "totp", "sign_in_again"]
    assert MFAFactor.objects.exists()

    wrong = client.post(
        "/auth/reauthenticate",
        {"password": "wrong"},
        content_type="application/json",
        headers=headers,
    )
    assert wrong.status_code == 400
    ok = client.post(
        "/auth/reauthenticate",
        {"password": PASSWORD},
        content_type="application/json",
        headers=headers,
    )
    assert ok.status_code == 200, ok.content

    removed = client.post(
        f"/auth/mfa/factors/{factor.pk}/remove",
        content_type="application/json",
        headers=headers,
    )
    assert removed.status_code == 200
    assert removed.json() == {
        "enabled": False,
        "factors": [],
        "recovery_codes_remaining": 0,
    }


def test_a_device_logins_session_must_reauthenticate_before_changing_2fa(
    client: Client,
) -> None:
    """The device was approved from another session: signing in proved
    nothing in this one, so only reauthenticating in it counts."""
    user = make_user()
    add_totp(user)
    login_with_mfa(client, user)
    client.get("/")
    headers = {"X-CSRFToken": client.cookies["csrftoken"].value}
    # A fresh sign-in counts as recent.
    assert client.get("/recent/").status_code == 200

    Session.objects.update(login_method="device")

    refused = client.post(
        "/auth/mfa/recovery-codes", content_type="application/json", headers=headers
    )
    assert refused.status_code == 403
    assert refused.json()["error"] == "reauthentication_required"
    assert client.get("/recent/")["Location"] == "/confirm-identity/?next=/recent/"

    confirmed = client.post(
        "/auth/reauthenticate",
        {"password": PASSWORD},
        content_type="application/json",
        headers=headers,
    )
    assert confirmed.status_code == 200, confirmed.content
    assert client.get("/recent/").status_code == 200
    allowed = client.post(
        "/auth/mfa/recovery-codes", content_type="application/json", headers=headers
    )
    assert allowed.status_code == 200, allowed.content


def test_wrong_passwords_lock_reauthentication(
    client: Client, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The view answers a refusal with a response, not an exception, so
    ATOMIC_REQUESTS commits each attempt's count instead of rolling it back."""
    make_user()
    monkeypatch.setitem(connections["default"].settings_dict, "ATOMIC_REQUESTS", True)
    with _mfa_settings(lockout_failures=3):
        password_login(client)
        client.get("/")
        headers = {"X-CSRFToken": client.cookies["csrftoken"].value}

        def reauthenticate(password: str) -> Any:
            return client.post(
                "/auth/reauthenticate",
                {"password": password},
                content_type="application/json",
                headers=headers,
            )

        assert [reauthenticate("not it").status_code for _ in range(3)] == [400] * 3
        locked = reauthenticate(PASSWORD)

    assert locked.status_code == 429
    assert locked.json()["error"] == "mfa_locked"


def test_force_login_leaves_a_user_with_2fa_anonymous() -> None:
    user = make_user()
    add_totp(user)
    client = Client()

    client.force_login(user)
    assert whoami(client)["authenticated"] is False

    login_with_mfa(client, user)
    assert whoami(client)["user_id"] == str(user.pk)
    assert client.get("/verified/").status_code == 200


def test_enrolling_needs_a_verified_email(client: Client) -> None:
    user = make_user()
    login_with_mfa(client, user)
    client.get("/")
    response = client.post(
        "/auth/mfa/totp/enroll",
        content_type="application/json",
        headers={"X-CSRFToken": client.cookies["csrftoken"].value},
    )
    assert response.status_code == 400
    assert response.json()["error"] == "email_not_verified"


def everyone(user: AbstractBaseUser, login_method: str | None) -> bool:
    return True


def only_person(user: AbstractBaseUser, login_method: str | None) -> bool:
    return user.get_username().startswith("person@")


def _requiring(rule: str = "everyone", **mfa: Any) -> override_settings:
    """A rule that asks for 2FA, of users whose email no provider verified too."""
    return _mfa_settings(
        requires_mfa=f"tests.django.test_mfa.{rule}",
        **{"allow_unverified_email": True, **mfa},
    )


def test_a_login_the_rule_asks_2fa_of_sets_it_up_on_the_verify_page(
    client: Client, received: list[tuple[str, dict[str, Any]]]
) -> None:
    """Not a refusal: a user who cannot sign in could never set 2FA up."""
    user = make_user()
    elsewhere = Client()
    elsewhere.force_login(user)  # before the rule
    with _requiring():
        response = password_login(client)
        assert response.status_code == 303
        assert response["Location"] == "/auth/mfa/verify?next=%2Fprivate%2F"
        assert whoami(client)["authenticated"] is False

        page = client.get(response["Location"])
        assert page.status_code == 200
        shown = page.context["enrollment"]
        assert shown.secret in page.content.decode()
        assert not MFAFactor.objects.exists()

        # There is no code to give yet, and the login does not finish without.
        early = csrf_post(client, "/auth/mfa/verify", {"next": "/private/"})
        assert early.status_code == 403
        assert early.context["error"] == "mfa_enrollment_required"
        assert whoami(client)["authenticated"] is False

        wrong = csrf_post(
            client,
            "/auth/mfa/verify",
            {"enrollment_id": shown.enrollment_id, "code": "000000"},
        )
        assert wrong.status_code == 400
        assert wrong.context["error"] == "invalid_code"
        # The same key again: it is in the user's authenticator app by now.
        assert wrong.context["enrollment"].secret == shown.secret

        confirmed = csrf_post(
            client,
            "/auth/mfa/verify",
            {
                "enrollment_id": shown.enrollment_id,
                "code": code(shown.secret),
                "next": "/private/",
            },
        )
        assert confirmed.status_code == 200
        codes = confirmed.context["recovery_codes"]
        assert len(codes) == 10 and codes[0] in confirmed.content.decode()
        assert MFAFactor.objects.get().user_id == user.pk
        # Still nobody is signed in here. The session from before 2FA is
        # signed out now, not when the login finishes: it may never do.
        assert whoami(client)["authenticated"] is False
        assert whoami(elsewhere)["authenticated"] is False

        done = csrf_post(client, "/auth/mfa/verify", {"next": "/private/"})
        assert (done.status_code, done["Location"]) == (303, "/private/")
        assert whoami(client)["user_id"] == str(user.pk)
        assert client.get("/verified/").status_code == 200

        assert [name for name, _ in received] == [
            "mfa_verification_failed",  # the wrong first code
            "mfa_factor_added",
            "mfa_verified",
        ]
        assert received[1][1]["enabled_mfa"] is True
        assert received[2][1]["method"] == "totp"

        # From now on a login owes the authenticator's code.
        later = Client(enforce_csrf_checks=True)
        assert password_login(later).status_code == 303
        assert later.get("/auth/mfa/verify").context["enrollment"] is None
        assert (
            csrf_post(later, "/auth/mfa/verify").context["error"] == "invalid_request"
        )


def test_setting_2fa_up_at_sign_in_needs_a_verified_email_by_default(
    client: Client,
) -> None:
    """As turning it on from a session does: see ``allow_unverified_email``."""
    user = make_user()
    with _mfa_settings(requires_mfa="tests.django.test_mfa.everyone"):
        response = password_login(client)
        assert response["Location"] == "/auth/mfa/verify?next=%2Fprivate%2F"

        page = client.get(response["Location"])
        assert page.context["error"] == "email_not_verified"
        assert page.context["enrollment"] is None
        assert whoami(client)["authenticated"] is False

        connect(user)  # a provider verified person@example.com
        assert client.get(response["Location"]).context["enrollment"] is not None


def test_a_json_client_sets_2fa_up_with_the_logins_cookie(client: Client) -> None:
    user = make_user()
    elsewhere = Client()
    elsewhere.force_login(user)  # before the rule
    login_required = [*MFA_MIDDLEWARE]
    login_required.insert(
        login_required.index("cross_auth.django.mfa.MFAMiddleware"),
        "django.contrib.auth.middleware.LoginRequiredMiddleware",
    )
    client.get("/")  # sets the CSRF cookie
    with _requiring(), override_settings(MIDDLEWARE=login_required):
        paused = client.post(
            "/api/login",
            {"username": "person@example.com", "password": PASSWORD},
            headers={
                "Accept": "application/json",
                "X-CSRFToken": client.cookies["csrftoken"].value,
            },
        )
        assert paused.status_code == 401
        assert (paused.json()["methods"], paused.json()["enrollment_required"]) == (
            [],
            True,
        )

        headers = {"X-CSRFToken": client.cookies["csrftoken"].value}
        started = client.post(
            "/auth/mfa/totp/enroll",
            {},
            content_type="application/json",
            headers=headers,
        )
        assert started.status_code == 200, started.content
        confirmed = client.post(
            "/auth/mfa/totp/confirm",
            {
                "enrollment_id": started.json()["enrollment_id"],
                "code": code(started.json()["secret"]),
            },
            content_type="application/json",
            headers=headers,
        )
        assert confirmed.status_code == 201, confirmed.content
        assert len(confirmed.json()["recovery_codes"]) == 10
        assert MFAFactor.objects.get().user_id == user.pk
        assert not Session.objects.filter(user=user, revoked_at__isnull=True).exists()

        done = client.post(
            "/auth/mfa/verify", {}, content_type="application/json", headers=headers
        )
        assert done.status_code == 200, done.content
        assert done.json() == {"redirect_to": settings.LOGIN_REDIRECT_URL}
        assert client.get("/verified/").status_code == 200

    # Without a login waiting to set 2FA up, the views want a session.
    anonymous = Client(enforce_csrf_checks=True)
    assert _json_post(anonymous, "/auth/mfa/totp/enroll", {}).status_code == 401


def test_a_provider_sign_in_sets_2fa_up_on_the_verify_page(
    client: Client, google: FakeGoogle
) -> None:
    user = make_user()
    connect(user)
    elsewhere = Client()
    elsewhere.force_login(user)  # before the rule
    with _mfa_settings(requires_mfa="tests.django.test_mfa.everyone"):
        response = sign_in(client, google, Account(email="person@example.com"))
        assert response["Location"] == "/auth/mfa/verify"
        assert whoami(client)["authenticated"] is False

        shown = client.get("/auth/mfa/verify").context["enrollment"]
        confirmed = csrf_post(
            client,
            "/auth/mfa/verify",
            {"enrollment_id": shown.enrollment_id, "code": code(shown.secret)},
        )
        assert len(confirmed.context["recovery_codes"]) == 10
        assert whoami(elsewhere)["authenticated"] is False
        # A reload of the page has only the last step left.
        assert client.get("/auth/mfa/verify").context["enrolled"] is True

        done = csrf_post(client, "/auth/mfa/verify")
        assert (done.status_code, done["Location"]) == (303, "/")
        assert whoami(client)["user_id"] == str(user.pk)
        [session] = [s for s in stored_sessions() if s.revoked_at is None]
        assert (session.login_method, session.mfa_method) == ("google", "totp")


def _set_up_by_json(client: Client) -> None:
    """Set up an authenticator through the JSON views, without naming anyone."""
    started = _json_post(client, "/auth/mfa/totp/enroll", {})
    assert started.status_code == 200, started.content
    confirmed = _json_post(
        client,
        "/auth/mfa/totp/confirm",
        {
            "enrollment_id": started.json()["enrollment_id"],
            "code": code(started.json()["secret"]),
        },
    )
    assert confirmed.status_code == 201, confirmed.content


def test_a_sign_in_that_sets_2fa_up_comes_before_an_older_session(
    client: Client, google: FakeGoogle
) -> None:
    """Its verify page is where the browser is, and cannot name the cookie."""
    signed_in = make_user("other@example.com")
    arriving = make_user()
    connect(arriving)
    client.force_login(signed_in)
    with _requiring("only_person"):
        response = sign_in(client, google, Account(email="person@example.com"))
        assert response["Location"] == "/auth/mfa/verify"

        _set_up_by_json(client)

    assert MFAFactor.objects.get().user_id == arriving.pk


def test_a_session_comes_before_a_sign_in_abandoned_before_it(client: Client) -> None:
    """The settings page of who is signed in now sets 2FA up for them."""
    abandoned = make_user()
    signed_in = make_user("other@example.com")
    with _requiring("only_person"):
        assert password_login(client).status_code == 303
        assert whoami(client)["authenticated"] is False
        response = password_login(client, email="other@example.com")
        assert response["Location"] == "/private/"
        assert whoami(client)["user_id"] == str(signed_in.pk)

        _set_up_by_json(client)

    assert MFAFactor.objects.get().user_id == signed_in.pk
    assert not MFAFactor.objects.filter(user=abandoned).exists()


@pytest.mark.parametrize("keep", [False, True])
def test_an_apps_own_verify_page_sets_2fa_up_with_the_functions(
    client: Client, keep: bool
) -> None:
    user = make_user()
    elsewhere = Client()
    elsewhere.force_login(user)  # before the rule
    with _requiring(verify_url="own_verify"):
        waiting = password_login(client)
        assert waiting["Location"] == "/sign-in/code/?next=%2Fprivate%2F"
        assert client.get(waiting["Location"]).json()["methods"] == []

        started = csrf_post(client, "/sign-in/code/").json()
        confirmed = csrf_post(
            client,
            "/sign-in/code/",
            {
                "enrollment_id": started["enrollment_id"],
                "code": code(started["secret"]),
                # The page's choice: revoke_other_sessions=False.
                **({"keep_sessions": "1"} if keep else {}),
            },
        ).json()
        assert len(confirmed["recovery_codes"]) == 10
        assert confirmed["enrolled"] is True
        assert MFAFactor.objects.get().user_id == user.pk
        assert whoami(client)["authenticated"] is False
        assert whoami(elsewhere)["authenticated"] is keep

        done = csrf_post(client, "/auth/mfa/verify", {"next": "/private/"})
        assert (done.status_code, done["Location"]) == (303, "/private/")
        assert whoami(client)["user_id"] == str(user.pk)
        # Finishing changes nothing for the session from before 2FA.
        assert whoami(elsewhere)["authenticated"] is keep

    # Without a sign-in waiting to set 2FA up, the functions want a session.
    anonymous = Client(enforce_csrf_checks=True)
    with _mfa_settings(verify_url="own_verify"):
        refused = csrf_post(anonymous, "/sign-in/code/")
    assert (refused.status_code, refused.json()["error"]) == (401, "unauthorized")


def test_an_apps_own_verify_page_sees_no_sign_in_abandoned_before_a_session(
    client: Client,
) -> None:
    """The functions would set 2FA up for who is signed in now, not for it."""
    make_user()
    signed_in = make_user("other@example.com")
    with _requiring("only_person", verify_url="own_verify"):
        waiting = password_login(client)
        assert client.get(waiting["Location"]).json()["methods"] == []

        response = password_login(client, email="other@example.com")
        assert response["Location"] == "/private/"
        assert whoami(client)["user_id"] == str(signed_in.pk)

        assert client.get("/sign-in/code/").json()["methods"] is None


def test_a_user_refused_while_setting_2fa_up_cannot_turn_it_on(
    client: Client,
) -> None:
    """The rule is asked before the setup writes to the account, not only as
    the login finishes."""
    user = make_user()
    with _requiring():
        location = password_login(client)["Location"]
        shown = client.get(location).context["enrollment"]
        get_user_model().objects.filter(pk=user.pk).update(is_active=False)

        confirmed = csrf_post(
            client,
            "/auth/mfa/verify",
            {"enrollment_id": shown.enrollment_id, "code": code(shown.secret)},
        )
        assert confirmed.status_code == 403
        assert confirmed.context["error"] == "access_denied"
        assert confirmed.context["recovery_codes"] is None

        page = client.get(location)
        assert page.context["error"] == "access_denied"
        assert page.context["enrollment"] is None
        started = _json_post(client, "/auth/mfa/totp/enroll", {})
        assert (started.status_code, started.json()["error"]) == (
            403,
            "access_denied",
        )

    assert not MFAFactor.objects.exists()
    assert whoami(client)["authenticated"] is False


def test_setting_2fa_up_at_sign_in_keeps_the_codes_when_sign_out_is_refused(
    client: Client,
) -> None:
    user = make_user()
    elsewhere = Client()
    elsewhere.force_login(user)  # before the rule

    def refuse(sender: object, **kwargs: Any) -> None:
        raise PermissionDenied("Not now")

    signals.before_session_revoke.connect(refuse, weak=False)
    try:
        with _requiring():
            location = password_login(client)["Location"]
            shown = client.get(location).context["enrollment"]
            confirmed = csrf_post(
                client,
                "/auth/mfa/verify",
                {"enrollment_id": shown.enrollment_id, "code": code(shown.secret)},
            )
            assert len(confirmed.context["recovery_codes"]) == 10
            assert whoami(elsewhere)["user_id"] == str(user.pk)
            # The login still finishes.
            done = csrf_post(client, "/auth/mfa/verify")
            assert done.status_code == 303
            assert whoami(client)["user_id"] == str(user.pk)
    finally:
        signals.before_session_revoke.disconnect(refuse)


def test_login_with_mfa_signs_in_a_user_the_rule_asks_2fa_of() -> None:
    user = make_user()
    client = Client()
    with _requiring():
        client.force_login(user)
        assert whoami(client)["authenticated"] is False

        login_with_mfa(client, user)
        assert whoami(client)["user_id"] == str(user.pk)


def test_views_are_not_found_without_mfa(client: Client) -> None:
    with override_settings(CROSS_AUTH=test_settings.CROSS_AUTH):
        assert client.get("/auth/mfa").status_code == 404


def test_checks_require_the_middleware_and_session_engine() -> None:
    with override_settings(
        MIDDLEWARE=[m for m in MFA_MIDDLEWARE if "mfa" not in m],
        SESSION_ENGINE="django.contrib.sessions.backends.db",
    ):
        ids = {message.id for message in check_mfa_setup()}
    assert {"cross_auth.E006", "cross_auth.E008"} <= ids
    assert not {"cross_auth.E006", "cross_auth.E008"} & {
        message.id for message in check_mfa_setup()
    }


def test_bad_mfa_settings_are_reported() -> None:
    with _mfa_settings(max_attempts=0, encrypt="tests.django.token_crypto.encrypt"):
        messages = [m for m in check_settings() if m.id == "cross_auth.E001"]
    assert "both 'encrypt' and 'decrypt'" in messages[0].msg


def test_an_async_login_waits_for_the_code() -> None:
    user = make_user()
    add_totp(user)
    client = AsyncClient()

    response = async_to_sync(client.post)(
        "/async-login", {"username": "person@example.com", "password": PASSWORD}
    )

    assert response.status_code == 303
    assert response["Location"] == "/auth/mfa/verify?next=%2Fprivate%2F"
    assert [s.user_id for s in stored_sessions()] == [None]


def test_a_new_login_drops_the_last_sessions_second_factor(client: Client) -> None:
    """A login that passed no second factor never inherits an earlier one's."""
    first = make_user()
    add_totp(first)
    make_user("other@example.com")
    password_login(client)
    csrf_post(client, "/auth/mfa/verify", {"code": code(), "next": "/private/"})
    assert client.get("/verified/").status_code == 200

    # The first user's next login waits for a code and takes them out of the
    # session; the second user, who has no factor, then logs in straight away.
    assert password_login(client)["Location"].startswith("/auth/mfa/verify")
    assert password_login(client, email="other@example.com")["Location"] == (
        "/private/"
    )

    assert whoami(client)["authenticated"] is True
    assert client.get("/verified/").status_code != 200


def test_verify_works_with_atomic_requests(
    client: Client, google: FakeGoogle, monkeypatch: pytest.MonkeyPatch
) -> None:
    user = make_user("person@gmail.com")
    connect(user)
    add_totp(user)
    assert sign_in(client, google, Account(email="person@gmail.com")).status_code
    monkeypatch.setitem(connections["default"].settings_dict, "ATOMIC_REQUESTS", True)

    verified = csrf_post(client, "/auth/mfa/verify", {"code": code()})

    assert verified.status_code == 303
    assert whoami(client)["user_id"] == str(user.pk)


# The user lock ---------------------------------------------------------------


@contextmanager
def _user_row_locked(user: AbstractBaseUser) -> Generator[None, None, None]:
    """Hold the user's row lock from another connection, as a concurrent 2FA
    change of theirs does."""
    held = threading.Event()
    release = threading.Event()

    def hold() -> None:
        try:
            with transaction.atomic():
                get_user_model()._base_manager.select_for_update().get(pk=user.pk)
                held.set()
                release.wait(timeout=10)
        finally:
            connections.close_all()

    thread = threading.Thread(target=hold)
    thread.start()
    assert held.wait(timeout=10), "the lock was never taken"
    try:
        yield
    finally:
        release.set()
        thread.join(timeout=10)


def _waits_for_the_user_lock(operation: Callable[[], object]) -> bool:
    """Whether ``operation`` blocks on the user's row lock (PostgreSQL)."""
    from psycopg.errors import LockNotAvailable

    with transaction.atomic():
        with connection.cursor() as cursor:
            cursor.execute("SET LOCAL lock_timeout = '200ms'")
        try:
            with transaction.atomic():
                operation()
        except OperationalError as error:
            # Any other failure, such as a statement timeout, is not a wait.
            if not isinstance(error.__cause__, LockNotAvailable):
                raise
            return True
    return False


def _record_failure(store: DjangoMFAStorage, user: AbstractBaseUser) -> object:
    return store.record_failure(user.pk)


def _lock(store: DjangoMFAStorage, user: AbstractBaseUser) -> object:
    return store.lock(user.pk, until=datetime.now(tz=timezone.utc))


def _reset_failures(store: DjangoMFAStorage, user: AbstractBaseUser) -> object:
    return store.reset_failures(user.pk)


@pytest.mark.parametrize("change", [_record_failure, _lock, _reset_failures])
def test_lockout_changes_wait_for_the_user_lock(
    change: Callable[[DjangoMFAStorage, AbstractBaseUser], object], is_postgres: bool
) -> None:
    """A new factor copies the lockout state under the user lock, so changing
    that state must wait for it too, or the new factor keeps a stale copy."""
    if not is_postgres:
        pytest.skip("SQLite locks the whole database for every write")
    user = make_user()
    add_totp(user)
    store = DjangoMFAStorage()

    with _user_row_locked(user):
        assert _waits_for_the_user_lock(lambda: change(store, user))


class _HidesEveryone(models.Manager):
    """A default manager that shows no one, as an admin-only one might."""

    def get_queryset(self) -> QuerySet[Any]:
        return super().get_queryset().none()


def test_a_user_the_default_manager_hides_is_locked_too(
    is_postgres: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    if not is_postgres:
        pytest.skip("SQLite locks the whole database for every write")
    user = make_user()
    user_model = get_user_model()
    hiding = _HidesEveryone()
    hiding.model = user_model
    monkeypatch.setattr(user_model._meta, "default_manager", hiding)
    store = DjangoMFAStorage()

    with _user_row_locked(user):
        assert _waits_for_the_user_lock(
            lambda: store.create_factor(
                user_id=user.pk,
                type="totp",
                name="Phone",
                data={},
                created_at=datetime.now(tz=timezone.utc),
            )
        )


def test_lockout_changes_for_a_missing_user_change_nothing() -> None:
    """Without a user row there are no factors: no lock, and no error."""
    store = DjangoMFAStorage()
    missing = 10**9

    assert store.record_failure(missing) == 0
    store.lock(missing, until=datetime.now(tz=timezone.utc))
    store.reset_failures(missing)


def _blocked_on_a_lock(pid: int) -> bool:
    """Whether the PostgreSQL backend ``pid`` is waiting for a lock."""
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT wait_event_type FROM pg_stat_activity WHERE pid = %s", [pid]
        )
        row = cursor.fetchone()
    return row is not None and row[0] == "Lock"


def _correct_totp_code(store: DjangoMFAStorage, user: AbstractBaseUser) -> object:
    factor = MFAFactor.objects.get(user=user)
    return store.claim_totp_step(
        factor.pk,
        step=_totp.time_step(datetime.now(tz=timezone.utc)),
        used_at=datetime.now(tz=timezone.utc),
    )


def _correct_recovery_code(store: DjangoMFAStorage, user: AbstractBaseUser) -> object:
    return store.use_recovery_code(
        user.pk,
        hash_recovery_code("abcde-fghjk"),
        used_at=datetime.now(tz=timezone.utc),
    )


def _regenerate_codes(store: DjangoMFAStorage, user: AbstractBaseUser) -> object:
    return store.replace_recovery_codes(
        user.pk,
        [hash_recovery_code("mnpqr-stuvw")],
        created_at=datetime.now(tz=timezone.utc),
    )


@pytest.mark.parametrize(
    ("passing", "competing"),
    [
        (_correct_totp_code, _record_failure),
        (_correct_recovery_code, _regenerate_codes),
    ],
    ids=["code-and-wrong-code", "recovery-code-and-regenerate"],
)
def test_a_code_checked_in_a_transaction_does_not_deadlock_another_change(
    passing: Callable[[DjangoMFAStorage, AbstractBaseUser], object],
    competing: Callable[[DjangoMFAStorage, AbstractBaseUser], object],
    is_postgres: bool,
) -> None:
    """A code that passes inside the app's transaction (ATOMIC_REQUESTS)
    resets the failures next, under the user lock. Every write takes that
    lock before its factor or code rows, so a concurrent change waits instead
    of holding the user lock while it waits for a row this one holds."""
    if not is_postgres:
        pytest.skip("SQLite locks the whole database for every write")
    user = make_user()
    add_totp(user, codes=["abcde-fghjk"])
    MFAFactor.objects.update(failed_attempts=3)
    store = DjangoMFAStorage()
    competitor_pid: list[int] = []
    started = threading.Event()
    passed = threading.Event()
    outcomes: dict[str, str] = {}

    def check_the_code() -> None:
        try:
            with transaction.atomic():
                passing(store, user)
                passed.set()
                assert started.wait(timeout=10)
                deadline = datetime.now(tz=timezone.utc) + timedelta(seconds=10)
                while not _blocked_on_a_lock(competitor_pid[0]):
                    assert datetime.now(tz=timezone.utc) < deadline, "never blocked"
                store.reset_failures(user.pk)
            outcomes["code"] = "ok"
        except Exception as error:  # noqa: BLE001 - reported below
            outcomes["code"] = str(error)
        finally:
            connections.close_all()

    def compete() -> None:
        try:
            with connection.cursor() as cursor:
                cursor.execute("SELECT pg_backend_pid()")
                competitor_pid.append(cursor.fetchone()[0])
            assert passed.wait(timeout=10)
            started.set()
            competing(store, user)
            outcomes["competitor"] = "ok"
        except Exception as error:  # noqa: BLE001 - reported below
            outcomes["competitor"] = str(error)
        finally:
            connections.close_all()

    threads = [
        threading.Thread(target=check_the_code),
        threading.Thread(target=compete),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    assert outcomes == {"code": "ok", "competitor": "ok"}


def _json_post(client: Client, path: str, body: Any) -> Any:
    client.get("/")
    return client.post(
        path,
        body if isinstance(body, bytes) else json.dumps(body),
        content_type="application/json",
        headers={"X-CSRFToken": client.cookies["csrftoken"].value},
    )


def test_a_json_body_that_is_not_utf_8_is_a_bad_request(client: Client) -> None:
    user = make_user()
    add_totp(user)
    password_login(client)

    response = _json_post(client, "/auth/mfa/verify", b"\xff")

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_request"


def test_a_json_client_finishes_a_provider_sign_in_with_json(
    client: Client, google: FakeGoogle
) -> None:
    """Not with a redirect, which fetch() would follow to an HTML page."""
    user = make_user("person@gmail.com")
    connect(user)
    add_totp(user)
    sign_in(client, google, Account(email="person@gmail.com"))

    verified = _json_post(client, "/auth/mfa/verify", {"code": code()})

    assert verified.status_code == 200
    assert verified.json() == {"redirect_to": "/"}
    assert whoami(client)["user_id"] == str(user.pk)


@pytest.mark.parametrize(
    ("next_url", "redirect_to"),
    [
        ("/private/", "/private/"),
        # Another site's URL, and anything that is not a string, are dropped.
        ("https://elsewhere.example/", "/"),
        (["/private/"], "/"),
    ],
)
def test_a_json_client_names_where_to_go_next(
    client: Client, next_url: Any, redirect_to: str
) -> None:
    user = make_user()
    add_totp(user)
    password_login(client)

    verified = _json_post(
        client, "/auth/mfa/verify", {"code": code(), "next": next_url}
    )

    assert verified.status_code == 200
    assert verified.json() == {"redirect_to": redirect_to}
    assert whoami(client)["user_id"] == str(user.pk)


def test_a_verify_page_with_a_query_string_keeps_it(client: Client) -> None:
    user = make_user()
    add_totp(user)

    with _mfa_settings(verify_url="/sign-in/code/?step=code"):
        waiting = password_login(client)
        assert waiting["Location"] == "/sign-in/code/?step=code&next=%2Fprivate%2F"
        assert client.get(waiting["Location"]).json()["next"] == "/private/"
        assert client.get("/auth/mfa/verify?next=/private/")["Location"] == (
            "/sign-in/code/?step=code&next=/private/"
        )

        wrong = csrf_post(
            client, "/auth/mfa/verify", {"code": "000000", "next": "/private/"}
        )
        assert wrong["Location"] == (
            "/sign-in/code/?step=code&error=invalid_code&next=%2Fprivate%2F"
        )
        page = client.get(wrong["Location"]).json()
        assert (page["error"], page["next"]) == ("invalid_code", "/private/")


def test_a_login_through_a_request_wrapper_waits_for_the_code(client: Client) -> None:
    """Django REST framework hands ``login()`` its own request object."""
    user = make_user()
    add_totp(user)
    client.get("/")

    response = client.post(
        "/api/wrapped-login",
        {"username": "person@example.com", "password": PASSWORD},
        headers={
            "Accept": "application/json",
            "X-CSRFToken": client.cookies["csrftoken"].value,
        },
    )

    assert response.status_code == 401
    assert response.json()["error"] == "mfa_required"
    assert "mfa_challenge" in response.cookies
    assert whoami(client)["authenticated"] is False
    user.refresh_from_db()
    assert user.last_login is None

    verified = _json_post(client, "/auth/mfa/verify", {"code": code()})
    assert verified.status_code == 200
    assert whoami(client)["user_id"] == str(user.pk)


@pytest.mark.parametrize("order", [("auth", "cross_auth"), ("cross_auth", "auth")])
def test_last_login_waits_for_the_code_whichever_app_is_ready_first(
    order: tuple[str, str], client: Client
) -> None:
    """With cross_auth.django listed first, Django connects its receiver later."""
    from django.apps import apps

    user = make_user()
    add_totp(user)
    # As at startup: no receiver holds Django's dispatch_uid yet.
    user_logged_in.disconnect(dispatch_uid="update_last_login")
    try:
        for label in order:
            apps.get_app_config(label).ready()
        password_login(client)
        user.refresh_from_db()
        assert user.last_login is None

        csrf_post(client, "/auth/mfa/verify", {"code": code()})
        user.refresh_from_db()
        assert user.last_login is not None
    finally:
        apps.get_app_config("cross_auth").ready()


def test_a_secret_under_a_fallback_key_moves_to_the_secret_key(
    client: Client, caplog: pytest.LogCaptureFixture
) -> None:
    """So the fallback can be removed once its users have signed in."""
    user = make_user()
    add_totp(user)
    [before] = MFAFactor.objects.values_list("data", flat=True)
    old_key = settings.SECRET_KEY

    with override_settings(
        SECRET_KEY="a new secret key", SECRET_KEY_FALLBACKS=[old_key]
    ):
        password_login(client)
        verified = csrf_post(client, "/auth/mfa/verify", {"code": code()})
        assert verified.status_code == 303

    [after] = MFAFactor.objects.values_list("data", flat=True)
    assert after["secret"] != before["secret"]
    with override_settings(SECRET_KEY="a new secret key", SECRET_KEY_FALLBACKS=[]):
        current = _Cipher({"secret_keys": mfa_secret_keys()})
        assert current.decrypt(after["secret"]) == SECRET
        assert current.decrypt(before["secret"]) is None
    assert not [r for r in caplog.records if r.name == "cross_auth._mfa"]


def test_a_receiver_that_raises_does_not_take_the_code_back(client: Client) -> None:
    """The recovery code is spent: the verify page lets the login finish."""
    user = make_user()
    add_totp(user, codes=["aaaa-bbbb-cccc-dddd"])
    failures = iter([RuntimeError("the audit log is down")])

    def audit(sender: object, **kwargs: Any) -> None:
        error = next(failures, None)
        if error is not None:
            raise error

    signals.recovery_code_used.connect(audit, weak=False)
    try:
        password_login(client)
        with pytest.raises(RuntimeError, match="audit log"):
            csrf_post(
                client, "/auth/mfa/verify", {"recovery_code": "aaaa-bbbb-cccc-dddd"}
            )
        assert whoami(client)["authenticated"] is False

        page = client.get("/auth/mfa/verify")
        assert page.context["enrolled"] is True
        assert "recovery_code" not in page.content.decode()
        finished = csrf_post(client, "/auth/mfa/verify")
    finally:
        signals.recovery_code_used.disconnect(audit)

    assert finished.status_code == 303
    assert whoami(client)["authenticated"] is True
    assert RecoveryCode.objects.filter(used_at__isnull=True).count() == 0


def _login_form(client: Client, email: str = "person@example.com") -> dict[str, str]:
    client.get("/")
    return {
        "username": email,
        "password": PASSWORD,
        "csrfmiddlewaretoken": client.cookies["csrftoken"].value,
    }


def test_a_login_whose_challenge_cannot_be_stored_does_not_stand(
    client: Client, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The user has left the session before the challenge is written."""
    add_totp(make_user())

    def down(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("the challenge store is down")

    monkeypatch.setattr(MFA, "start_challenge", down)

    # The view catches the error, so the session is saved.
    response = client.post("/api/careful-login", _login_form(client))

    assert response.status_code == 409
    assert whoami(client)["authenticated"] is False


def test_a_second_login_on_the_request_forgets_the_first_ones_challenge(
    client: Client,
) -> None:
    add_totp(make_user())
    second = make_user("other@example.com")
    form = _login_form(client)

    response = client.post(
        "/api/two-logins",
        {
            "first": "person@example.com",
            "second": "other@example.com",
            "password": PASSWORD,
            "csrfmiddlewaretoken": form["csrfmiddlewaretoken"],
        },
    )

    assert (response.status_code, response.json()) == (200, {"user_id": str(second.pk)})
    assert whoami(client)["user_id"] == str(second.pk)


def test_a_json_client_gets_json_from_a_login_view_that_redirects(
    client: Client,
) -> None:
    add_totp(make_user())

    response = client.post(
        "/accounts/login/?next=/private/",
        _login_form(client),
        headers={"Accept": "application/json"},
    )

    assert response.status_code == 401
    assert response.json()["error"] == "mfa_required"
    assert whoami(client)["authenticated"] is False


def test_setting_2fa_up_ends_the_session_this_browser_still_had(
    client: Client, google: FakeGoogle
) -> None:
    user = make_user()
    connect(user)
    client.force_login(user)  # before the rule
    with _requiring():
        response = sign_in(client, google, Account(email="person@example.com"))
        assert response["Location"] == "/auth/mfa/verify"
        assert whoami(client)["authenticated"] is True
        # The session itself must end, not only this browser's cookie.
        copied = Client()
        copied.cookies[settings.SESSION_COOKIE_NAME] = client.cookies[
            settings.SESSION_COOKIE_NAME
        ].value
        assert whoami(copied)["authenticated"] is True

        shown = client.get("/auth/mfa/verify").context["enrollment"]
        confirmed = csrf_post(
            client,
            "/auth/mfa/verify",
            {"enrollment_id": shown.enrollment_id, "code": code(shown.secret)},
        )
        assert len(confirmed.context["recovery_codes"]) == 10
        # 2FA is on: no session without it is left, in this browser either.
        assert whoami(client)["authenticated"] is False
        assert whoami(copied)["authenticated"] is False

        csrf_post(client, "/auth/mfa/verify")
        assert whoami(client)["user_id"] == str(user.pk)


def test_the_verify_page_sets_nothing_up_for_a_sign_in_abandoned_before_a_session(
    client: Client,
) -> None:
    """As the functions and the JSON views: who signed in since is here now."""
    abandoned = make_user()
    make_user("other@example.com")
    with _requiring("only_person"):
        assert password_login(client).status_code == 303
        shown = client.get("/auth/mfa/verify").context["enrollment"]
        assert shown is not None
        response = password_login(client, email="other@example.com")
        assert response["Location"] == "/private/"

        page = client.get("/auth/mfa/verify")
        assert (page.context["expired"], page.context["enrollment"]) == (True, None)
        refused = csrf_post(
            client,
            "/auth/mfa/verify",
            {"enrollment_id": shown.enrollment_id, "code": code(shown.secret)},
        )
        assert refused.context["error"] == "invalid_challenge"

    assert not MFAFactor.objects.filter(user=abandoned).exists()


def test_the_verify_page_shows_new_recovery_codes_though_the_sign_in_expired() -> None:
    """They are shown once: an expiry just after confirming must not hide them."""
    page = render_to_string(
        "cross_auth/mfa_verify.html",
        {
            "recovery_codes": ["aaaa-bbbb-cccc-dddd"],
            "expired": True,
            "login_url": "/accounts/login/",
        },
    )

    assert "aaaa-bbbb-cccc-dddd" in page
    assert "Sign in again" in page
    assert "<form" not in page


# An OAuth client's sign-in ---------------------------------------------------


@contextmanager
def _oauth_server() -> Generator[None, None, None]:
    """The OAuth server on top of the 2FA settings in force."""
    clients.reset()
    server = {"get_client": "tests.django.clients.get_client"}
    with override_settings(CROSS_AUTH={**settings.CROSS_AUTH, "OAUTH_SERVER": server}):
        yield
    clients.reset()


def _sent_back(response: Any) -> dict[str, str]:
    """The query the verify view sends the browser back to the client with."""
    assert response.status_code == 303, response.status_code
    location = urlparse(response["Location"])
    assert response["Location"].split("?")[0] == SPA_REDIRECT
    return {key: values[0] for key, values in parse_qs(location.query).items()}


def test_a_clients_sign_in_gets_its_code_only_after_2fa(
    client: Client, google: FakeGoogle, received: list[tuple[str, dict[str, Any]]]
) -> None:
    user = make_user()
    connect(user)
    add_totp(user)
    pkce = Pkce()
    with _oauth_server():
        waiting = google.callback(client, google.authorize(authorize(client, pkce)))
        assert (waiting.status_code, waiting["Location"]) == (302, "/auth/mfa/verify")
        assert authorization_codes() == 0

        wrong = csrf_post(client, "/auth/mfa/verify", {"code": "000000"})
        assert wrong.status_code == 400
        assert authorization_codes() == 0

        sent = _sent_back(csrf_post(client, "/auth/mfa/verify", {"code": code()}))
        assert sent["state"] == "client-state"
        # The browser is not signed in: the client's token is the sign-in.
        assert whoami(client)["authenticated"] is False

        token = exchange(sent["code"], pkce)
        assert token.status_code == 200, token.content
        row = row_of(token.json()["access_token"])
        assert (row.user_id, row.login_method, row.mfa_method) == (
            user.pk,
            "google",
            "totp",
        )
    # mfa_verified is for logins of the browser; this one logs no one in.
    assert [name for name, _ in received] == ["mfa_verification_failed"]


def test_a_clients_sign_in_sets_2fa_up_first(
    client: Client, google: FakeGoogle
) -> None:
    user = make_user()
    connect(user)
    elsewhere = Client()
    elsewhere.force_login(user)  # before the rule
    pkce = Pkce()
    with _mfa_settings(requires_mfa="tests.django.test_mfa.everyone"), _oauth_server():
        waiting = google.callback(
            client,
            google.authorize(authorize(client, pkce)),
            Account(email="person@example.com"),
        )
        assert waiting["Location"] == "/auth/mfa/verify"

        early = csrf_post(client, "/auth/mfa/verify")
        assert early.context["error"] == "mfa_enrollment_required"
        shown = client.get("/auth/mfa/verify").context["enrollment"]
        confirmed = csrf_post(
            client,
            "/auth/mfa/verify",
            {"enrollment_id": shown.enrollment_id, "code": code(shown.secret)},
        )
        assert len(confirmed.context["recovery_codes"]) == 10
        assert MFAFactor.objects.get().user_id == user.pk
        # 2FA is on: the session from before it is signed out, and no code
        # has gone to the client yet.
        assert whoami(elsewhere)["authenticated"] is False
        assert authorization_codes() == 0

        sent = _sent_back(csrf_post(client, "/auth/mfa/verify"))
        token = exchange(sent["code"], pkce)
        assert token.status_code == 200, token.content
        row = row_of(token.json()["access_token"])
        assert (row.user_id, row.mfa_method, row.revoked_at) == (user.pk, "totp", None)
        assert whoami(client)["authenticated"] is False
