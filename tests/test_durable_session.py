from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Any
from unittest import mock

import pytest
import time_machine
from cross_web import HTTPRequest, TestingHTTPRequestAdapter
from fastapi import Depends, FastAPI, Request, Response
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
from inline_snapshot import snapshot

from cross_auth import (
    AccountsStorage,
    Config,
    Context,
    OAuthClient,
    OAuthServer,
    SecondaryStorage,
)
from cross_auth._issuer import AuthorizationCodeGrantData, Issuer
from cross_auth._session import (
    create_session,
    get_session,
    hash_session_token,
)
from cross_auth.fastapi import CrossAuth, SessionCookieMiddleware

from .conftest import (
    LEGACY_PASSWORD_SERVER,
    TEST_CLIENTS,
    MemorySessionStorage,
    legacy_password_grant,
)

NOW = datetime(2026, 5, 24, 12, 0, tzinfo=timezone.utc)


def _request(
    *,
    cookies: dict[str, str] | None = None,
    headers: dict[str, str] | None = None,
    post_data: dict[str, str] | None = None,
) -> HTTPRequest:
    return HTTPRequest(
        TestingHTTPRequestAdapter(
            cookies=cookies,
            headers=headers,
            post_data=post_data,
        )
    )


def _make_auth(
    *,
    secondary_storage: SecondaryStorage,
    accounts_storage: AccountsStorage,
    session_storage: MemorySessionStorage | None,
    config: Config | None = None,
) -> CrossAuth:
    return CrossAuth(
        providers=[],
        secondary_storage=secondary_storage,
        accounts_storage=accounts_storage,
        session_storage=session_storage,
        config=config,
    )


@time_machine.travel(NOW, tick=False)
def test_create_session_hashes_token_and_stores_metadata(
    session_storage: MemorySessionStorage,
):
    session_token, record = create_session(
        "test",
        session_storage,
        max_age=3600,
        metadata={
            "client_id": "web",
            "client_name": "Example Web",
            "user_agent": "Mozilla/5.0",
            "ip": "203.0.113.10",
        },
    )

    assert session_token
    assert record.user_id == "test"
    assert record.created_at == NOW
    assert record.updated_at == NOW
    assert record.last_active_at == NOW
    assert record.expires_at == NOW + timedelta(seconds=3600)
    assert record.client_id == "web"
    assert record.client_name == "Example Web"
    assert record.user_agent == "Mozilla/5.0"
    assert record.ip == "203.0.113.10"

    stored = next(iter(session_storage.records.values()))
    assert stored.token_hash == hash_session_token(session_token)
    assert stored.token_hash != session_token


@time_machine.travel(NOW, tick=False)
def test_lookup_rejects_expired_and_revoked_sessions_without_deleting_records(
    session_storage: MemorySessionStorage,
):
    expired_token, expired_record = create_session("test", session_storage, max_age=1)
    revoked_token, revoked_record = create_session(
        "test", session_storage, max_age=3600
    )

    with time_machine.travel(NOW + timedelta(seconds=2), tick=False):
        assert get_session(expired_token, session_storage) is None

    assert session_storage.get_any(expired_record.id) is expired_record

    with time_machine.travel(NOW + timedelta(seconds=3), tick=False):
        session_storage.revoke(revoked_record.id, revoked_at=NOW + timedelta(seconds=3))
        assert get_session(revoked_token, session_storage) is None

    assert session_storage.get_any(revoked_record.id) is revoked_record
    assert revoked_record.revoked_at == NOW + timedelta(seconds=3)


@time_machine.travel(NOW, tick=False)
def test_get_current_user_resolves_cookie_then_bearer_and_refreshes(
    secondary_storage: SecondaryStorage,
    accounts_storage: AccountsStorage,
    session_storage: MemorySessionStorage,
):
    auth = _make_auth(
        secondary_storage=secondary_storage,
        accounts_storage=accounts_storage,
        session_storage=session_storage,
        config={
            "session": {
                "max_age": 60,
                "update_age": 10,
                "cookies": {"secure": False},
            }
        },
    )
    app = _sliding_app(auth)

    @app.get("/session")
    def current_session(request: Request) -> dict[str, Any]:
        current = auth.get_current_session(request)
        return {"session": None if current is None else current.id}

    cookie_token, cookie_record = create_session("test", session_storage, max_age=60)
    bearer_token, bearer_record = create_session("test", session_storage, max_age=60)

    # A client each: the first keeps the cookie the refresh rolls, and a
    # cookie precedes a bearer token.
    with time_machine.travel(NOW + timedelta(seconds=11), tick=False):
        by_cookie = TestClient(app).get("/me", cookies={"session_id": cookie_token})
        by_bearer = TestClient(app).get(
            "/session", headers={"Authorization": f"Bearer {bearer_token}"}
        )

    assert by_cookie.json() == {"user": "test"}
    assert cookie_record.updated_at == NOW + timedelta(seconds=11)
    assert cookie_record.expires_at == NOW + timedelta(seconds=71)
    assert cookie_record.last_active_at == NOW + timedelta(seconds=11)
    assert by_bearer.json() == {"session": bearer_record.id}


@time_machine.travel(NOW, tick=False)
def test_cross_auth_management_apis_enforce_ownership_and_revoke_sessions(
    secondary_storage: SecondaryStorage,
    accounts_storage: AccountsStorage,
    session_storage: MemorySessionStorage,
):
    auth = _make_auth(
        secondary_storage=secondary_storage,
        accounts_storage=accounts_storage,
        session_storage=session_storage,
    )

    _, current_record = create_session("test", session_storage, max_age=3600)
    with time_machine.travel(NOW + timedelta(seconds=1), tick=False):
        _, other_record = create_session("test", session_storage, max_age=3600)
    with time_machine.travel(NOW + timedelta(seconds=2), tick=False):
        _, different_user_record = create_session(
            "different", session_storage, max_age=3600
        )

    listed = auth.list_sessions("test")
    assert [record.id for record in listed.records] == [
        other_record.id,
        current_record.id,
    ]
    assert auth.get_session(different_user_record.id, user_id="test") is None

    with time_machine.travel(NOW + timedelta(seconds=1), tick=False):
        auth.revoke_session(other_record.id, user_id="test")
    assert other_record.revoked_at == NOW + timedelta(seconds=1)

    with time_machine.travel(NOW + timedelta(seconds=2), tick=False):
        revoked = auth.revoke_other_sessions(
            user_id="test",
            keep_session_id=current_record.id,
        )
    assert revoked == 0
    assert current_record.revoked_at is None

    with time_machine.travel(NOW + timedelta(seconds=3), tick=False):
        revoked = auth.revoke_all_sessions(user_id="test")
    assert revoked == 1
    assert current_record.revoked_at == NOW + timedelta(seconds=3)
    assert different_user_record.revoked_at is None


def test_cross_auth_allows_missing_session_storage(
    secondary_storage: SecondaryStorage,
    accounts_storage: AccountsStorage,
):
    auth = _make_auth(
        secondary_storage=secondary_storage,
        accounts_storage=accounts_storage,
        session_storage=None,
    )

    # Session-management methods require session_storage and must fail clearly.
    response = Response()
    with pytest.raises(RuntimeError, match="session_storage is required"):
        auth.login("test", response=response)


def test_cookie_auth_without_session_storage_fails_fast(
    secondary_storage: SecondaryStorage,
    accounts_storage: AccountsStorage,
):
    with pytest.raises(ValueError, match="cookies"):
        _make_auth(
            secondary_storage=secondary_storage,
            accounts_storage=accounts_storage,
            session_storage=None,
            config={"session": {"cookies": {"auth": True}}},
        )


def test_after_login_event_exposes_session_record_but_not_raw_token(
    secondary_storage: SecondaryStorage,
    accounts_storage: AccountsStorage,
    session_storage: MemorySessionStorage,
):
    auth = _make_auth(
        secondary_storage=secondary_storage,
        accounts_storage=accounts_storage,
        session_storage=session_storage,
    )
    seen: list[Any] = []

    @auth.after("login")
    def capture(event):
        seen.append(event)

    app = FastAPI()

    @app.post("/login")
    def login(request: Request):
        response = JSONResponse({"ok": True})
        auth.login(
            "test",
            response=response,
            metadata={"user_agent": request.headers.get("User-Agent")},
        )
        return response

    with TestClient(app) as client:
        response = client.post("/login", headers={"User-Agent": "test-browser"})

    session_token = response.cookies["session_id"]
    assert len(seen) == 1
    event = seen[0]
    assert event.session_record.user_agent == "test-browser"
    assert event.session_record.token_hash == hash_session_token(session_token)
    assert not hasattr(event, "session_token")
    assert not hasattr(event, "cookie")
    assert not hasattr(event, "session_id")
    assert not hasattr(event, "session_data")
    assert not hasattr(event, "session_record_id")


@time_machine.travel(NOW, tick=False)
def test_authorization_code_token_endpoint_creates_session_with_session_storage(
    secondary_storage: SecondaryStorage,
    session_storage: MemorySessionStorage,
    context: Context,
):
    issuer = Issuer()
    context.oauth_server = OAuthServer(
        get_client={
            "ios-app": OAuthClient(
                client_id="ios-app", redirect_uris=("https://client.example/callback",)
            )
        }.get
    )
    code = "code-1"
    secondary_storage.set(
        f"oauth:code:{code}",
        AuthorizationCodeGrantData(
            user_id="test",
            expires_at=NOW + timedelta(seconds=60),
            client_id="ios-app",
            redirect_uri="https://client.example/callback",
            code_challenge="n4bQgYhMfWWaL-qgxVrQFaO_TxsrC4Is0V1sFbDwCgg",
            code_challenge_method="S256",
        ).model_dump_json(),
    )

    response = issuer.token(
        _request(
            headers={"User-Agent": "ios-app/1.0"},
            post_data={
                "grant_type": "authorization_code",
                "client_id": "ios-app",
                "code": code,
                "redirect_uri": "https://client.example/callback",
                "code_verifier": "test",
            },
        ),
        context,
    )

    assert response.status_code == 200
    assert response.json() == snapshot(
        {
            "access_token": mock.ANY,
            "token_type": "Bearer",
            "expires_in": 86400,
            "refresh_token": None,
            "refresh_token_expires_in": None,
            "scope": "",
            "id_token": None,
        }
    )
    assert [
        {
            "token_hash": record.token_hash,
            "user_id": record.user_id,
            "client_id": record.client_id,
            "user_agent": record.user_agent,
        }
        for record in session_storage.records.values()
    ] == snapshot(
        [
            {
                "token_hash": mock.ANY,
                "user_id": "test",
                "client_id": "ios-app",
                "user_agent": "ios-app/1.0",
            }
        ]
    )


@time_machine.travel(NOW, tick=False)
def test_password_token_endpoint_creates_session_with_session_storage(
    session_storage: MemorySessionStorage,
    context: Context,
):
    context.oauth_server = LEGACY_PASSWORD_SERVER
    issuer = Issuer()

    with legacy_password_grant():
        response = issuer.token(
            _request(
                headers={"User-Agent": "ios-app/1.0"},
                post_data={
                    "grant_type": "password",
                    "client_id": "ios-app",
                    "username": "test@example.com",
                    "password": "password123",
                },
            ),
            context,
        )

    assert response.status_code == 200
    assert response.json() == snapshot(
        {
            "access_token": mock.ANY,
            "token_type": "Bearer",
            "expires_in": 86400,
            "refresh_token": None,
            "refresh_token_expires_in": None,
            "scope": "",
            "id_token": None,
        }
    )
    assert [
        {
            "token_hash": record.token_hash,
            "user_id": record.user_id,
            "client_id": record.client_id,
            "user_agent": record.user_agent,
        }
        for record in session_storage.records.values()
    ] == snapshot(
        [
            {
                "token_hash": mock.ANY,
                "user_id": "test",
                "client_id": "ios-app",
                "user_agent": "ios-app/1.0",
            }
        ]
    )


def test_token_endpoint_errors_without_token_issuer_or_session_storage(
    issuer: Issuer,
    secondary_storage: SecondaryStorage,
    accounts_storage: AccountsStorage,
    valid_code: str,
):
    context = Context(
        secondary_storage=secondary_storage,
        accounts_storage=accounts_storage,
        session_storage=None,
        get_user_from_request=lambda _: None,
        oauth_server=OAuthServer(get_client=TEST_CLIENTS.get),
    )

    response = issuer.token(
        HTTPRequest.from_form_data(
            data={
                "grant_type": "authorization_code",
                "client_id": "test",
                "code": valid_code,
                "redirect_uri": "http://valid-frontend.com/callback",
                "code_verifier": "test",
            }
        ),
        context,
    )

    assert response.status_code == 400
    body = response.json()
    assert body == {
        "error": "server_error",
        "error_description": (
            "The token endpoint requires token_issuer or session_storage"
        ),
    }


def _sliding_app(auth: CrossAuth) -> FastAPI:
    app = FastAPI()
    app.add_middleware(SessionCookieMiddleware)

    @app.get("/me")
    def me(user: Any = Depends(auth.get_current_user)) -> dict[str, Any]:
        return {"user": None if user is None else user.id}

    return app


@time_machine.travel(NOW, tick=False)
def test_cookie_session_is_rolled_when_refreshed(
    secondary_storage: SecondaryStorage,
    accounts_storage: AccountsStorage,
    session_storage: MemorySessionStorage,
):
    auth = _make_auth(
        secondary_storage=secondary_storage,
        accounts_storage=accounts_storage,
        session_storage=session_storage,
        config={
            "session": {
                "max_age": 60,
                "update_age": 10,
                "cookies": {"secure": False},
            }
        },
    )
    token, record = create_session("test", session_storage, max_age=60)
    client = TestClient(_sliding_app(auth))

    # Within update_age: no refresh, so the cookie is left untouched.
    with (
        mock.patch.object(
            session_storage, "get", wraps=session_storage.get
        ) as durable_get,
        time_machine.travel(NOW + timedelta(seconds=5), tick=False),
    ):
        resp = client.get("/me", cookies={"session_id": token})
    durable_get.assert_called_once()
    assert resp.json() == {"user": "test"}
    assert "set-cookie" not in resp.headers

    # Past update_age: the record rolls forward AND the cookie is reissued with
    # a fresh Max-Age so the browser copy slides too.
    with (
        mock.patch.object(
            session_storage, "get", wraps=session_storage.get
        ) as durable_get,
        time_machine.travel(NOW + timedelta(seconds=20), tick=False),
    ):
        resp = client.get("/me", cookies={"session_id": token})
    durable_get.assert_called_once()
    assert resp.json() == {"user": "test"}
    set_cookie = resp.headers.get("set-cookie", "")
    assert "session_id=" in set_cookie
    assert "Max-Age=60" in set_cookie
    assert record.expires_at == NOW + timedelta(seconds=80)


@time_machine.travel(NOW, tick=False)
def test_bearer_session_refreshes_without_setting_cookie(
    secondary_storage: SecondaryStorage,
    accounts_storage: AccountsStorage,
    session_storage: MemorySessionStorage,
):
    auth = _make_auth(
        secondary_storage=secondary_storage,
        accounts_storage=accounts_storage,
        session_storage=session_storage,
        config={
            "session": {
                "max_age": 60,
                "update_age": 10,
                "cookies": {"secure": False},
            }
        },
    )
    token, record = create_session("test", session_storage, max_age=60)
    client = TestClient(_sliding_app(auth))

    # Bearer transport has no cookie to roll, but the record still slides.
    with (
        mock.patch.object(
            session_storage, "get", wraps=session_storage.get
        ) as durable_get,
        time_machine.travel(NOW + timedelta(seconds=20), tick=False),
    ):
        resp = client.get("/me", headers={"Authorization": f"Bearer {token}"})
    durable_get.assert_called_once()
    assert resp.json() == {"user": "test"}
    assert "set-cookie" not in resp.headers
    assert record.expires_at == NOW + timedelta(seconds=80)


@time_machine.travel(NOW, tick=False)
def test_cookie_session_precedes_bearer_when_user_is_missing(
    secondary_storage: SecondaryStorage,
    accounts_storage: AccountsStorage,
    session_storage: MemorySessionStorage,
):
    auth = _make_auth(
        secondary_storage=secondary_storage,
        accounts_storage=accounts_storage,
        session_storage=session_storage,
        config={
            "session": {
                "max_age": 60,
                "update_age": 10,
                "cookies": {"secure": False},
            }
        },
    )
    cookie_token, cookie_record = create_session(
        "missing-user", session_storage, max_age=60
    )
    bearer_token, bearer_record = create_session("test", session_storage, max_age=60)
    client = TestClient(_sliding_app(auth))

    with (
        mock.patch.object(
            session_storage, "get", wraps=session_storage.get
        ) as durable_get,
        time_machine.travel(NOW + timedelta(seconds=20), tick=False),
    ):
        resp = client.get(
            "/me",
            cookies={"session_id": cookie_token},
            headers={"Authorization": f"Bearer {bearer_token}"},
        )

    durable_get.assert_called_once()
    assert resp.json() == {"user": None}
    # The user is loaded before the sliding refresh, so a session without one
    # is not extended.
    assert "set-cookie" not in resp.headers
    assert cookie_record.expires_at == NOW + timedelta(seconds=60)
    assert bearer_record.expires_at == NOW + timedelta(seconds=60)


@time_machine.travel(NOW, tick=False)
def test_custom_user_resolver_keeps_implicit_cookie_refresh(
    secondary_storage: SecondaryStorage,
    accounts_storage: AccountsStorage,
    session_storage: MemorySessionStorage,
):
    resolver_requests: list[HTTPRequest] = []

    def custom_resolver(request: HTTPRequest):
        resolver_requests.append(request)
        return accounts_storage.find_user_by_id("test")

    auth = CrossAuth(
        providers=[],
        secondary_storage=secondary_storage,
        accounts_storage=accounts_storage,
        session_storage=session_storage,
        get_user_from_request=custom_resolver,
        config={
            "session": {
                "max_age": 60,
                "update_age": 10,
                "cookies": {"secure": False},
            }
        },
    )
    token, record = create_session("missing-user", session_storage, max_age=60)
    client = TestClient(_sliding_app(auth))

    with (
        mock.patch.object(
            session_storage, "get", wraps=session_storage.get
        ) as durable_get,
        time_machine.travel(NOW + timedelta(seconds=20), tick=False),
    ):
        resp = client.get("/me", cookies={"session_id": token})

    durable_get.assert_called_once()
    assert len(resolver_requests) == 1
    assert resp.json() == {"user": "test"}
    assert f"session_id={token}" in resp.headers.get("set-cookie", "")
    assert record.expires_at == NOW + timedelta(seconds=80)


@time_machine.travel(NOW, tick=False)
def test_direct_call_rolls_cookie_through_middleware_on_direct_response(
    secondary_storage: SecondaryStorage,
    accounts_storage: AccountsStorage,
    session_storage: MemorySessionStorage,
):
    """The two cases a dependency-injected Response can never serve: a direct
    ``get_current_user(request)`` call, and a handler returning a Response
    instance (FastAPI drops the temporal response's headers then). The
    middleware delivers the rolled cookie for both at once."""
    auth = _make_auth(
        secondary_storage=secondary_storage,
        accounts_storage=accounts_storage,
        session_storage=session_storage,
        config={
            "session": {
                "max_age": 60,
                "update_age": 10,
                "cookies": {"secure": False},
            }
        },
    )
    app = FastAPI()
    app.add_middleware(SessionCookieMiddleware)

    @app.get("/inline")
    def inline(request: Request) -> JSONResponse:
        user = auth.get_current_user(request)
        return JSONResponse({"user": None if user is None else user.id})

    token, record = create_session("test", session_storage, max_age=60)
    client = TestClient(app)

    with time_machine.travel(NOW + timedelta(seconds=20), tick=False):
        resp = client.get("/inline", cookies={"session_id": token})

    assert resp.json() == {"user": "test"}
    set_cookie = resp.headers.get("set-cookie", "")
    assert "session_id=" in set_cookie
    assert "Max-Age=60" in set_cookie
    assert record.expires_at == NOW + timedelta(seconds=80)


@time_machine.travel(NOW, tick=False)
def test_refresh_without_middleware_warns_and_skips_the_cookie(
    secondary_storage: SecondaryStorage,
    accounts_storage: AccountsStorage,
    session_storage: MemorySessionStorage,
):
    auth = _make_auth(
        secondary_storage=secondary_storage,
        accounts_storage=accounts_storage,
        session_storage=session_storage,
        config={
            "session": {
                "max_age": 60,
                "update_age": 10,
                "cookies": {"secure": False},
            }
        },
    )
    app = FastAPI()  # no SessionCookieMiddleware

    @app.get("/me")
    def me(request: Request) -> dict[str, Any]:
        user = auth.get_current_user(request)
        return {"user": None if user is None else user.id}

    token, record = create_session("test", session_storage, max_age=60)
    client = TestClient(app)

    with time_machine.travel(NOW + timedelta(seconds=20), tick=False):
        with pytest.warns(UserWarning, match="SessionCookieMiddleware"):
            resp = client.get("/me", cookies={"session_id": token})

    # The stored record still slid; only the browser cookie was left behind.
    assert resp.json() == {"user": "test"}
    assert "set-cookie" not in resp.headers
    assert record.expires_at == NOW + timedelta(seconds=80)


@time_machine.travel(NOW, tick=False)
def test_logout_clear_cookie_wins_over_queued_roll(
    secondary_storage: SecondaryStorage,
    accounts_storage: AccountsStorage,
    session_storage: MemorySessionStorage,
):
    """Resolving the user (queues a roll) and then logging out in the same
    request must not resurrect the session: the handler's clearing cookie
    wins and the middleware drops the rolled copy."""
    auth = _make_auth(
        secondary_storage=secondary_storage,
        accounts_storage=accounts_storage,
        session_storage=session_storage,
        config={
            "session": {
                "max_age": 60,
                "update_age": 10,
                "cookies": {"secure": False},
            }
        },
    )
    app = FastAPI()
    app.add_middleware(SessionCookieMiddleware)

    @app.post("/logout")
    def logout(request: Request) -> JSONResponse:
        auth.get_current_user(request)  # e.g. shared context resolving viewer
        response = JSONResponse({"ok": True})
        auth.logout(request, response=response)
        return response

    token, _ = create_session("test", session_storage, max_age=60)
    client = TestClient(app)

    with time_machine.travel(NOW + timedelta(seconds=20), tick=False):
        resp = client.post("/logout", cookies={"session_id": token})

    cookies = resp.headers.get_list("set-cookie")
    assert len(cookies) == 1
    assert 'session_id=""' in cookies[0]
    assert "Max-Age=0" in cookies[0]


@time_machine.travel(NOW, tick=False)
def test_issue_session_token_creates_revocable_bearer_session(
    secondary_storage: SecondaryStorage,
    accounts_storage: AccountsStorage,
    session_storage: MemorySessionStorage,
):
    """A programmatically issued token authenticates as a bearer through the
    same read path as cookies, carries its own max_age and metadata, and dies
    with revoke_session."""
    auth = _make_auth(
        secondary_storage=secondary_storage,
        accounts_storage=accounts_storage,
        session_storage=session_storage,
        config={"session": {"max_age": 60, "cookies": {"secure": False}}},
    )
    app = FastAPI()

    @app.get("/me")
    def me(user: Any = Depends(auth.get_current_user)) -> dict[str, Any]:
        return {"user": None if user is None else user.id}

    token, record = auth.issue_session_token(
        "test",
        max_age=3600,  # longer-lived than the configured cookie sessions
        metadata={"client_name": "ios"},
    )
    assert record.expires_at == NOW + timedelta(seconds=3600)
    assert record.client_name == "ios"

    client = TestClient(app)
    headers = {"Authorization": f"Bearer {token}"}

    resp = client.get("/me", headers=headers)
    assert resp.json() == {"user": "test"}

    auth.revoke_session(record.id, user_id="test")

    resp = client.get("/me", headers=headers)
    assert resp.json() == {"user": None}


@pytest.mark.parametrize("intervening_change", ["revoke", "expire"])
@time_machine.travel(NOW, tick=False)
def test_refresh_rejects_session_that_became_inactive_after_lookup(
    secondary_storage,
    accounts_storage,
    session_storage,
    monkeypatch,
    intervening_change,
):
    auth = _make_auth(
        secondary_storage=secondary_storage,
        accounts_storage=accounts_storage,
        session_storage=session_storage,
        config={
            "session": {
                "max_age": 60,
                "update_age": 10,
                "cookies": {"secure": False},
            }
        },
    )
    token, record = create_session("test", session_storage, max_age=60)
    original_get = session_storage.get
    initial_updated_at = record.updated_at
    initial_expires_at = record.expires_at
    initial_last_active_at = record.last_active_at

    with time_machine.travel(NOW + timedelta(seconds=20), tick=False) as clock:

        def lookup_then_change(**kwargs):
            result = original_get(**kwargs)
            assert result is not None
            snapshot = replace(result)

            if intervening_change == "revoke":
                session_storage.revoke(record.id, revoked_at=kwargs["now"])
            else:
                clock.shift(timedelta(seconds=41))
            return snapshot

        monkeypatch.setattr(session_storage, "get", lookup_then_change)
        with TestClient(_sliding_app(auth)) as client:
            client.cookies.set("session_id", token)
            response = client.get("/me")

    assert response.status_code == 200
    assert response.json() == {"user": None}
    assert "set-cookie" not in response.headers
    assert record.updated_at == initial_updated_at
    assert record.expires_at == initial_expires_at
    assert record.last_active_at == initial_last_active_at


@time_machine.travel(NOW, tick=False)
def test_stale_refresh_keeps_the_session_without_rolling_the_cookie(
    secondary_storage, accounts_storage, session_storage, monkeypatch
):
    auth = _make_auth(
        secondary_storage=secondary_storage,
        accounts_storage=accounts_storage,
        session_storage=session_storage,
        config={
            "session": {
                "max_age": 60,
                "update_age": 10,
                "cookies": {"secure": False},
            }
        },
    )
    token, record = create_session("test", session_storage, max_age=60)
    original_get = session_storage.get

    with time_machine.travel(NOW + timedelta(seconds=20), tick=False):

        def lookup_then_refresh_elsewhere(**kwargs):
            result = original_get(**kwargs)
            assert result is not None
            snapshot = replace(result)
            # Another request refreshes the session after this one read it.
            later = kwargs["now"] + timedelta(seconds=1)
            session_storage.refresh(
                record.id,
                updated_at=later,
                expires_at=later + timedelta(seconds=60),
                last_active_at=later,
            )
            return snapshot

        monkeypatch.setattr(session_storage, "get", lookup_then_refresh_elsewhere)
        with TestClient(_sliding_app(auth)) as client:
            client.cookies.set("session_id", token)
            response = client.get("/me")

    assert response.json() == {"user": "test"}
    # The other request's refresh stands, and this one has no expiry to roll.
    assert record.expires_at == NOW + timedelta(seconds=81)
    assert "set-cookie" not in response.headers
