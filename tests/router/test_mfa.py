"""Two-factor authentication through the FastAPI router and ``CrossAuth``.

Every way of signing in must issue nothing until the second factor passes:
cookie and bearer logins, the password grant, and both OAuth callback flows.
Factors live in SQLModel tables, so this also covers ``SQLModelMFAStorage``.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterator
from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
from typing import Any, cast
from urllib.parse import parse_qs, urlparse

import pytest
import respx
import time_machine
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher
from sqlalchemy import JSON, Column
from sqlalchemy.pool import StaticPool
from sqlmodel import Field, Session, SQLModel, create_engine, select

from cross_web import Response as CrossWebResponse

from cross_auth import (
    DeviceGrant,
    MFAConfig,
    OAuth2Provider,
    OAuthClient,
    OAuthServer,
    PasswordHasher,
    TokenIssueRequest,
    _totp,
)
from cross_auth.exceptions import CrossAuthException, DeviceCodeError, MFARequired
from cross_auth.fastapi import CrossAuth
from cross_auth.hooks import BeforeLoginEvent
from cross_auth.storage.sqlmodel import (
    SQLModelMFAFactor,
    SQLModelMFAStorage,
    SQLModelRecoveryCode,
)
from tests.conftest import (
    TEST_PASSWORD,
    VALID_TOKEN,
    MemoryAccountsStorage,
    MemorySessionStorage,
    PasswordAccountsStorage,
    StubOIDCProvider,
)
from tests.conftest import User as MemoryUser

from ..conftest import legacy_password_grant
from .conftest import (
    APP_CLIENT,
    APP_OAUTH_SERVER,
    LEGACY_APP_OAUTH_SERVER,
    FakeProvider,
    mock_token_and_userinfo,
    start_provider_auth,
)

_CODE_CHALLENGE = "n4bQgYhMfWWaL-qgxVrQFaO_TxsrC4Is0V1sFbDwCgg"
_REDIRECT_URI = "http://client.example/cb"


class MFATestUser(SQLModel, table=True):
    """The row SQLModelMFAStorage locks; the users live in memory."""

    __tablename__ = "mfa_test_user"
    id: str = Field(primary_key=True)


class MFATestFactor(SQLModelMFAFactor, table=True):
    __tablename__ = "mfa_test_factor"
    id: int | None = Field(default=None, primary_key=True)
    user_id: str = Field(foreign_key="mfa_test_user.id", index=True)
    data: dict[str, Any] = Field(default_factory=dict, sa_column=Column(JSON))


class MFATestRecoveryCode(SQLModelRecoveryCode, table=True):
    __tablename__ = "mfa_test_recovery_code"
    id: int | None = Field(default=None, primary_key=True)
    user_id: str = Field(foreign_key="mfa_test_user.id", index=True)


class MFATestIntRecoveryCode(SQLModelRecoveryCode, table=True):
    """Recovery codes whose ``user_id`` is not the factor table's type."""

    __tablename__ = "mfa_test_int_recovery_code"
    id: int | None = Field(default=None, primary_key=True)
    user_id: int = Field(index=True)


@pytest.fixture(autouse=True)
def _start_of_a_totp_step() -> Iterator[None]:
    """Freeze each test one second into a TOTP step.

    The step a test enrolls in then lasts the whole test, so "this step's
    code" stays the code a replay check expects.
    """
    with time_machine.travel(
        datetime(2026, 1, 1, 12, 0, 1, tzinfo=timezone.utc), tick=False
    ):
        yield


@pytest.fixture
def engine() -> Iterator[Any]:
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    SQLModel.metadata.create_all(
        engine,
        tables=[
            SQLModel.metadata.tables["mfa_test_user"],
            SQLModel.metadata.tables["mfa_test_factor"],
            SQLModel.metadata.tables["mfa_test_recovery_code"],
        ],
    )
    with Session(engine) as db:
        db.add(MFATestUser(id="test"))
        db.commit()
    yield engine
    engine.dispose()


@pytest.fixture
def auth(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
) -> CrossAuth:
    return make_auth(
        engine, secondary_storage, accounts_storage, session_storage, fake_provider
    )


def make_auth(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: OAuth2Provider,
    oauth_server: Any = LEGACY_APP_OAUTH_SERVER,
    user_can_authenticate: Callable[[Any], bool | CrossAuthException] | None = None,
    password_hasher: PasswordHasher | None = None,
    **mfa: Any,
) -> CrossAuth:
    return CrossAuth(
        providers=[fake_provider],
        secondary_storage=secondary_storage,
        accounts_storage=accounts_storage,
        session_storage=session_storage,
        config={
            "session": {"cookies": {"auth": True}},
            "mfa": {
                "issuer": "Acme",
                "secret_keys": ["test-key"],
                "verify_url": "/login/2fa",
                **mfa,
            },
        },
        mfa_storage=SQLModelMFAStorage(
            MFATestFactor,
            MFATestRecoveryCode,
            session_factory=lambda: Session(engine),
        ),
        oauth_server=oauth_server,
        user_can_authenticate=user_can_authenticate,
        password_hasher=password_hasher,
    )


def app_for(auth: CrossAuth) -> TestClient:
    app = FastAPI()
    app.include_router(auth.router)

    @app.post("/login")
    def login(request: Request, response: Response) -> Any:
        user = auth.authenticate("test@example.com", TEST_PASSWORD)
        assert user is not None
        try:
            auth.login(user.id, response=response, login_method="password")
        except MFARequired as required:
            return JSONResponse(
                {
                    "challenge": required.challenge,
                    "methods": required.methods,
                    "enrollment_required": required.enrollment_required,
                },
                status_code=401,
            )
        return {"ok": True}

    @app.get("/login/2fa")
    def pending(request: Request) -> Any:
        waiting = auth.get_pending_mfa(request)
        return {"pending": None if waiting is None else asdict(waiting)}

    @app.post("/login/2fa")
    def complete(request: Request, response: Response, body: dict[str, str]) -> Any:
        try:
            auth.complete_mfa_login(
                request, body["challenge"], response=response, code=body.get("code")
            )
        except CrossAuthException as error:
            return JSONResponse({"error": error.error}, status_code=error.status_code)
        return {"ok": True}

    @app.post("/settings/recovery-codes")
    def regenerate(request: Request) -> Any:
        try:
            return {"recovery_codes": auth.regenerate_recovery_codes(request)}
        except CrossAuthException as error:
            return JSONResponse({"error": error.error}, status_code=error.status_code)

    @app.post("/change-password")
    def change_password(request: Request) -> Any:
        auth.change_password(
            request, current_password=TEST_PASSWORD, new_password="a new password"
        )
        return {"ok": True}

    return TestClient(app, base_url="https://testserver", follow_redirects=False)


def newest(session_storage: MemorySessionStorage) -> Any:
    # The clock is frozen, so the last session stored is the newest.
    return list(session_storage.records.values())[-1]


def code_now(secret: str, offset_steps: int = 0) -> str:
    step = _totp.time_step(datetime.now(tz=timezone.utc)) + offset_steps
    return _totp.code_at(secret, step)


def enroll(client: TestClient) -> tuple[str, list[str]]:
    """Turn on 2FA for the signed-in user; return the secret and the codes."""
    started = client.post("/mfa/totp/enroll", json={"name": "Phone"})
    assert started.status_code == 200, started.text
    secret = started.json()["secret"]
    confirmed = client.post(
        "/mfa/totp/confirm",
        json={
            "enrollment_id": started.json()["enrollment_id"],
            "code": code_now(secret),
        },
    )
    assert confirmed.status_code == 201, confirmed.text
    return secret, confirmed.json()["recovery_codes"]


@pytest.fixture
def enrolled(auth: CrossAuth) -> tuple[str, list[str]]:
    with app_for(auth) as client:
        assert client.post("/login").status_code == 200
        return enroll(client)


def test_totp_matches_rfc_6238() -> None:
    # RFC 6238 appendix B, SHA1, truncated to the 6 digits apps show.
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # "12345678901234567890"
    for timestamp, expected in [
        (59, "287082"),
        (1111111109, "081804"),
        (1234567890, "005924"),
        (20000000000, "353130"),
    ]:
        assert _totp.code_at(secret, timestamp // 30) == expected


def test_enrolling_gives_recovery_codes_and_revokes_other_sessions(
    auth: CrossAuth, session_storage: MemorySessionStorage, engine: Any
) -> None:
    with app_for(auth) as other, app_for(auth) as client:
        assert other.post("/login").status_code == 200
        assert client.post("/login").status_code == 200

        secret, codes = enroll(client)

        assert len(codes) == 10 and len(set(codes)) == 10
        with Session(engine) as db:
            hashes = db.exec(select(MFATestRecoveryCode.code_hash)).all()
            [factor] = db.exec(select(MFATestFactor)).all()
        assert not set(codes) & set(hashes)
        # The secret is stored encrypted.
        assert secret not in str(factor.data)
        assert other.get("/mfa").status_code == 401
        status = client.get("/mfa").json()
        assert status["enabled"] is True
        assert status["recovery_codes_remaining"] == 10


def test_cookie_login_waits_for_the_code(
    auth: CrossAuth,
    enrolled: tuple[str, list[str]],
    session_storage: MemorySessionStorage,
) -> None:
    secret, _ = enrolled
    with app_for(auth) as client:
        before = len(session_storage.records)
        paused = client.post("/login")
        assert paused.status_code == 401
        assert paused.json()["methods"] == ["totp", "recovery_code"]
        assert len(session_storage.records) == before
        challenge = paused.json()["challenge"]

        wrong = client.post(
            "/login/2fa", json={"challenge": challenge, "code": "000000"}
        )
        assert wrong.status_code == 400
        assert wrong.json()["error"] == "invalid_code"

        # This step's code was spent on enrolling; the next one is accepted.
        done = client.post(
            "/login/2fa", json={"challenge": challenge, "code": code_now(secret, 1)}
        )
        assert done.status_code == 200
        record = newest(session_storage)
        assert record.mfa_method == "totp"
        assert client.get("/mfa").status_code == 200
        # A challenge works once.
        again = client.post(
            "/login/2fa", json={"challenge": challenge, "code": code_now(secret, -1)}
        )
        assert again.status_code == 400
        assert again.json()["error"] == "invalid_challenge"


def test_bearer_login_waits_and_a_code_works_once(
    auth: CrossAuth, enrolled: tuple[str, list[str]]
) -> None:
    secret, _ = enrolled
    # The enrollment used this step's code already.
    with pytest.raises(MFARequired) as first:
        auth.issue_session_token("test")
    with pytest.raises(CrossAuthException) as replayed:
        auth.complete_mfa_token_login(first.value.challenge, code=code_now(secret))
    assert replayed.value.error == "invalid_code"

    token, record = auth.complete_mfa_token_login(
        first.value.challenge, code=code_now(secret, 1)
    )
    assert token and record.mfa_method == "totp"

    with pytest.raises(MFARequired) as second:
        auth.issue_session_token("test")
    with pytest.raises(CrossAuthException):
        auth.complete_mfa_token_login(second.value.challenge, code=code_now(secret, 1))


def test_recovery_codes_work_once(
    auth: CrossAuth, enrolled: tuple[str, list[str]]
) -> None:
    _, codes = enrolled
    with pytest.raises(MFARequired) as first:
        auth.issue_session_token("test")
    _, record = auth.complete_mfa_token_login(
        first.value.challenge, recovery_code=codes[0].upper()
    )
    assert record.mfa_method == "recovery_code"
    assert auth.get_mfa_status_for("test").recovery_codes_remaining == 9

    with pytest.raises(MFARequired) as second:
        auth.issue_session_token("test")
    with pytest.raises(CrossAuthException) as used:
        auth.complete_mfa_token_login(second.value.challenge, recovery_code=codes[0])
    assert used.value.error == "invalid_code"


def test_a_challenge_ends_after_five_wrong_codes_and_the_account_locks_after_ten(
    auth: CrossAuth, enrolled: tuple[str, list[str]]
) -> None:
    secret, _ = enrolled
    for _ in range(2):
        with pytest.raises(MFARequired) as paused:
            auth.issue_session_token("test")
        errors = []
        for _ in range(6):
            with pytest.raises(CrossAuthException) as wrong:
                auth.complete_mfa_token_login(paused.value.challenge, code="000000")
            errors.append(wrong.value.error)
        # The sixth try finds the challenge gone, and does not count.
        assert errors[-1] == "invalid_challenge"

    with pytest.raises(MFARequired) as paused:
        auth.issue_session_token("test")
    with pytest.raises(CrossAuthException) as locked:
        auth.complete_mfa_token_login(paused.value.challenge, code=code_now(secret, 1))
    assert (locked.value.error, locked.value.status_code) == ("mfa_locked", 429)


def test_password_grant_needs_the_mfa_grant(
    auth: CrossAuth, enrolled: tuple[str, list[str]]
) -> None:
    secret, _ = enrolled
    issued: list[Any] = []
    auth.after("token.password")(issued.append)
    with app_for(auth) as client:
        with legacy_password_grant():
            paused = client.post(
                "/token",
                data={
                    "grant_type": "password",
                    "client_id": "app-client",
                    "username": "test@example.com",
                    "password": TEST_PASSWORD,
                },
            )
        assert paused.status_code == 403
        body = paused.json()
        assert body["error"] == "mfa_required"
        assert "access_token" not in body
        # It carries a token, as the success does.
        assert paused.headers["pragma"] == "no-cache"

        done = client.post(
            "/token",
            data={
                "grant_type": "urn:cross-auth:grant-type:mfa",
                "client_id": "app-client",
                "mfa_token": body["mfa_token"],
                "otp": code_now(secret, 1),
            },
        )
        assert done.status_code == 200, done.text
        assert done.json()["access_token"]
        assert (done.headers["cache-control"], done.headers["pragma"]) == (
            "no-store",
            "no-cache",
        )
    # The hook a password grant without 2FA runs, without the password.
    [event] = issued
    assert (event.client_id, event.username) == ("app-client", "test@example.com")
    assert event.token_response.access_token == done.json()["access_token"]


def test_an_id_token_sign_in_waits_for_its_code(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    enrolled: tuple[str, list[str]],
) -> None:
    secret, _ = enrolled
    _link_identity(accounts_storage, provider="stub")
    native = make_auth(
        engine,
        secondary_storage,
        accounts_storage,
        session_storage,
        StubOIDCProvider(
            {"sub": "fake-user-1", "email": "test@example.com", "email_verified": True}
        ),
    )
    before = len(session_storage.records)

    with pytest.raises(MFARequired) as paused:
        native.sign_in_with_id_token("stub", VALID_TOKEN)

    assert paused.value.login_method == "stub"
    assert len(session_storage.records) == before
    token, record = native.complete_mfa_token_login(
        paused.value.challenge, code=code_now(secret, 1)
    )
    assert token
    assert (record.login_method, record.mfa_method) == ("stub", "totp")


def _link_identity(
    accounts_storage: MemoryAccountsStorage, provider: str = "fake"
) -> None:
    accounts_storage.create_social_account(
        user_id="test",
        provider=provider,
        provider_user_id="fake-user-1",
        access_token=None,
        refresh_token=None,
        access_token_expires_at=None,
        refresh_token_expires_at=None,
        scope=None,
        user_info={},
        provider_email="test@example.com",
        provider_email_verified=True,
        is_login_method=True,
    )


@respx.mock
def test_provider_sign_in_goes_through_the_verify_page(
    auth: CrossAuth,
    enrolled: tuple[str, list[str]],
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
) -> None:
    secret, _ = enrolled
    _link_identity(accounts_storage)
    with app_for(auth) as client:
        mock_token_and_userinfo(email="test@example.com")
        _, state = start_provider_auth(client, "/fake/login")
        before = len(session_storage.records)
        callback = client.get("/fake/callback", params={"code": "c", "state": state})

        assert callback.status_code == 302
        assert callback.headers["location"] == "/login/2fa"
        assert "mfa_challenge" in client.cookies
        assert len(session_storage.records) == before

        verified = client.post("/mfa/verify", data={"code": code_now(secret, 1)})
        assert verified.status_code == 303
        assert verified.headers["location"] == "/"
        record = newest(session_storage)
        assert (record.login_method, record.mfa_method) == ("fake", "totp")


@respx.mock
def test_apps_can_skip_2fa_for_provider_sign_ins(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
    enrolled: tuple[str, list[str]],
) -> None:
    _link_identity(accounts_storage)
    relaxed = make_auth(
        engine,
        secondary_storage,
        accounts_storage,
        session_storage,
        fake_provider,
        require_for_providers=False,
    )
    with app_for(relaxed) as client:
        mock_token_and_userinfo(email="test@example.com")
        _, state = start_provider_auth(client, "/fake/login")
        callback = client.get("/fake/callback", params={"code": "c", "state": state})
        assert callback.status_code == 302
        assert callback.headers["location"] == "/"
        # Passwords are still challenged.
        assert client.post("/login").status_code == 401


@respx.mock
def test_client_sign_in_gets_its_code_only_after_2fa(
    auth: CrossAuth,
    enrolled: tuple[str, list[str]],
    accounts_storage: MemoryAccountsStorage,
) -> None:
    secret, _ = enrolled
    _link_identity(accounts_storage)
    with app_for(auth) as client:
        mock_token_and_userinfo(email="test@example.com")
        _, state = start_provider_auth(
            client,
            "/fake/authorize",
            params={
                "client_id": "app-client",
                "redirect_uri": _REDIRECT_URI,
                "response_type": "code",
                "code_challenge": _CODE_CHALLENGE,
                "code_challenge_method": "S256",
                "state": "client-state",
            },
        )
        callback = client.get("/fake/callback", params={"code": "c", "state": state})
        assert callback.headers["location"] == "/login/2fa"

        verified = client.post("/mfa/verify", json={"code": code_now(secret, 1)})
        assert verified.status_code == 200, verified.text
        redirect = urlparse(verified.json()["redirect_to"])
        params = parse_qs(redirect.query)
        assert params["state"] == ["client-state"]

        token = client.post(
            "/token",
            data={
                "grant_type": "authorization_code",
                "client_id": "app-client",
                "code": params["code"][0],
                "redirect_uri": _REDIRECT_URI,
                "code_verifier": "test",
            },
        )
        assert token.status_code == 200, token.text


def test_2fa_changes_need_a_recent_sign_in(
    auth: CrossAuth,
    enrolled: tuple[str, list[str]],
    session_storage: MemorySessionStorage,
) -> None:
    secret, _ = enrolled
    with app_for(auth) as client:
        challenge = client.post("/login").json()["challenge"]
        client.post(
            "/login/2fa", json={"challenge": challenge, "code": code_now(secret, 1)}
        )
        for record in session_storage.records.values():
            record.created_at -= timedelta(minutes=10)
        factor_id = client.get("/mfa").json()["factors"][0]["id"]

        refused = client.post(f"/mfa/factors/{factor_id}/remove", json={})
        assert refused.status_code == 403
        assert refused.json() == {
            "error": "reauthentication_required",
            "error_description": "Confirm it is you before changing two-factor authentication",
            "methods": ["password", "totp", "recovery_code", "sign_in_again"],
        }
        assert client.post("/mfa/recovery-codes", json={}).status_code == 403

        assert (
            client.post("/reauthenticate", json={"password": "nope"}).status_code == 400
        )
        assert (
            client.post("/reauthenticate", json={"password": TEST_PASSWORD}).status_code
            == 200
        )

        removed = client.post(f"/mfa/factors/{factor_id}/remove", json={})
        assert removed.json() == {
            "enabled": False,
            "factors": [],
            "recovery_codes_remaining": 0,
        }
        # 2FA is off: the next login needs no code.
        assert client.post("/login").status_code == 200


def test_a_challenge_is_held_while_its_code_is_checked(
    auth: CrossAuth, enrolled: tuple[str, list[str]]
) -> None:
    """A second request on the same challenge cannot spend another code."""
    _, codes = enrolled
    with pytest.raises(MFARequired) as paused:
        auth.issue_session_token("test")
    challenge = paused.value.challenge
    raced: list[str] = []

    @auth.after("mfa.verify")
    def race(event: Any) -> None:
        if raced or not event.success:
            return
        try:
            auth.complete_mfa_token_login(challenge, recovery_code=codes[1])
            raced.append("passed")
        except CrossAuthException as error:
            raced.append(error.error)

    _, record = auth.complete_mfa_token_login(challenge, recovery_code=codes[0])

    assert record.mfa_method == "recovery_code"
    assert raced == ["invalid_challenge"]
    # Only the winner's code is spent.
    assert auth.get_mfa_status_for("test").recovery_codes_remaining == 9


def test_codes_with_other_digits_are_wrong_codes(
    auth: CrossAuth, enrolled: tuple[str, list[str]]
) -> None:
    with pytest.raises(MFARequired) as paused:
        auth.issue_session_token("test")
    with pytest.raises(CrossAuthException) as wrong:
        # Arabic-Indic digits pass str.isdigit().
        auth.complete_mfa_token_login(paused.value.challenge, code="١٢٣٤٥٦")
    assert wrong.value.error == "invalid_code"


def test_enrolling_refuses_a_name_the_factor_table_cannot_hold(
    auth: CrossAuth,
) -> None:
    with app_for(auth) as client:
        assert client.post("/login").status_code == 200
        refused = client.post("/mfa/totp/enroll", json={"name": "x" * 256})
        assert refused.status_code == 400
        assert refused.json()["error"] == "invalid_request"
        assert client.post("/mfa/totp/enroll", json={"name": "x" * 255}).is_success


def test_secret_keys_must_be_a_list(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
) -> None:
    with pytest.raises(ValueError, match="list of keys"):
        make_auth(
            engine,
            secondary_storage,
            accounts_storage,
            session_storage,
            fake_provider,
            secret_keys="test-key",
        )


def test_regenerating_codes_needs_a_factor_and_removal_takes_them(
    auth: CrossAuth, enrolled: tuple[str, list[str]], engine: Any
) -> None:
    with app_for(auth) as client:
        assert client.post("/login").status_code == 401
    store = SQLModelMFAStorage(
        MFATestFactor, MFATestRecoveryCode, session_factory=lambda: Session(engine)
    )
    [factor] = store.list_factors("test")
    assert store.delete_factor(user_id="test", factor_id=factor.id) == 0
    assert store.count_recovery_codes("test") == 0
    assert not store.replace_recovery_codes(
        "test", ["hash"], created_at=datetime.now(tz=timezone.utc)
    )
    assert store.count_recovery_codes("test") == 0


def test_only_the_first_factor_brings_recovery_codes(
    auth: CrossAuth, enrolled: tuple[str, list[str]], engine: Any
) -> None:
    secret, _ = enrolled
    # As if every code were used: a second factor still brings none.
    with Session(engine) as db:
        for row in db.exec(select(MFATestRecoveryCode)).all():
            db.delete(row)
        db.commit()
    created: list[Any] = []
    auth.after("mfa.factor.create")(created.append)
    with app_for(auth) as client:
        challenge = client.post("/login").json()["challenge"]
        client.post(
            "/login/2fa", json={"challenge": challenge, "code": code_now(secret, 1)}
        )
        started = client.post("/mfa/totp/enroll", json={"name": "Tablet"}).json()
        confirmed = client.post(
            "/mfa/totp/confirm",
            json={
                "enrollment_id": started["enrollment_id"],
                "code": code_now(started["secret"]),
            },
        )
    assert confirmed.status_code == 201, confirmed.text
    assert confirmed.json()["recovery_codes"] is None
    assert [event.enabled_mfa for event in created] == [False]
    assert auth.get_mfa_status_for("test").recovery_codes_remaining == 0


@respx.mock
def test_login_hooks_shape_the_verify_pages_response(
    auth: CrossAuth,
    enrolled: tuple[str, list[str]],
    accounts_storage: MemoryAccountsStorage,
) -> None:
    secret, _ = enrolled
    _link_identity(accounts_storage)

    @auth.before("login")
    def welcome(event: BeforeLoginEvent) -> BeforeLoginEvent:
        return replace(
            event,
            response=CrossWebResponse(
                status_code=303, headers={"Location": "/welcome", "X-Hook": "1"}
            ),
        )

    with app_for(auth) as client:
        mock_token_and_userinfo(email="test@example.com")
        _, state = start_provider_auth(client, "/fake/login")
        client.get("/fake/callback", params={"code": "c", "state": state})

        verified = client.post("/mfa/verify", data={"code": code_now(secret, 1)})

    assert verified.status_code == 303
    assert verified.headers["location"] == "/welcome"
    assert verified.headers["x-hook"] == "1"
    # The session cookie and the cleared challenge are still set.
    assert "mfa_challenge" not in client.cookies
    assert client.get("/mfa").status_code == 200


def test_enrolling_keeps_the_codes_when_sign_out_elsewhere_is_refused(
    auth: CrossAuth,
) -> None:
    @auth.before("session.revoke")
    def refuse(event: Any) -> None:
        raise CrossAuthException("access_denied", "Not now")

    with app_for(auth) as other, app_for(auth) as client:
        assert other.post("/login").status_code == 200
        assert client.post("/login").status_code == 200
        _, codes = enroll(client)

    assert len(codes) == 10


def test_the_mfa_grant_ends_with_the_password_grant(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
    enrolled: tuple[str, list[str]],
) -> None:
    secret, _ = enrolled
    stores = (engine, secondary_storage, accounts_storage, session_storage)
    with app_for(make_auth(*stores, fake_provider)) as client:
        with legacy_password_grant():
            paused = client.post(
                "/token",
                data={
                    "grant_type": "password",
                    "client_id": "app-client",
                    "username": "test@example.com",
                    "password": TEST_PASSWORD,
                },
            )
    mfa_token = paused.json()["mfa_token"]

    # The application turns the password grant off before the user answers.
    off = make_auth(*stores, fake_provider, oauth_server=APP_OAUTH_SERVER)
    with app_for(off) as client:
        refused = client.post(
            "/token",
            data={
                "grant_type": "urn:cross-auth:grant-type:mfa",
                "client_id": "app-client",
                "mfa_token": mfa_token,
                "otp": code_now(secret, 1),
            },
        )
    assert refused.status_code == 400
    assert refused.json()["error"] == "unsupported_grant_type"


def test_a_wrong_code_just_before_expiry_leaves_the_last_retry(
    auth: CrossAuth, enrolled: tuple[str, list[str]]
) -> None:
    secret, _ = enrolled
    with pytest.raises(MFARequired) as paused:
        auth.issue_session_token("test")
    challenge = paused.value.challenge

    # 0.8 s before the challenge's 300 s run out.
    with time_machine.travel(
        datetime.now(tz=timezone.utc) + timedelta(seconds=299.2), tick=False
    ):
        with pytest.raises(CrossAuthException) as wrong:
            auth.complete_mfa_token_login(challenge, code="000000")
        assert wrong.value.error == "invalid_code"
        _, record = auth.complete_mfa_token_login(challenge, code=code_now(secret))
    assert record.mfa_method == "totp"


# Revoking a user's sessions --------------------------------------------------
#
# Each of these is a way a user locks out someone who knows their password.
# They get the owner's client and the owner's session, which "others" keeps.


def _change_password(auth: CrossAuth, owner: TestClient, kept: Any) -> None:
    assert owner.post("/change-password").status_code == 200


def _revoke_all_sessions(auth: CrossAuth, owner: TestClient, kept: Any) -> None:
    auth.revoke_all_sessions(user_id="test")


def _revoke_other_sessions(auth: CrossAuth, owner: TestClient, kept: Any) -> None:
    auth.revoke_other_sessions(user_id="test", keep_session_id=kept.id)


def _sessions_route(auth: CrossAuth, owner: TestClient, kept: Any) -> None:
    assert owner.post("/sessions/revoke-others").status_code == 200


def _logout_everywhere(auth: CrossAuth, owner: TestClient, kept: Any) -> None:
    assert owner.post("/logout", json={"scope": "all"}).status_code == 204


@pytest.mark.parametrize(
    "revoke",
    [
        _change_password,
        _revoke_all_sessions,
        _revoke_other_sessions,
        _sessions_route,
        _logout_everywhere,
    ],
)
def test_revoking_the_users_sessions_ends_sign_ins_waiting_for_a_code(
    revoke: Callable[[CrossAuth, TestClient, Any], None],
    engine: Any,
    secondary_storage: Any,
    test_password_hash: str,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
) -> None:
    """A sign-in that passed the password before the user locked others out
    holds no session yet, only its challenge: it must not finish either."""
    accounts = PasswordAccountsStorage(test_password_hash)
    auth = make_auth(
        engine, secondary_storage, accounts, session_storage, fake_provider
    )
    verified: list[Any] = []
    with app_for(auth) as owner, app_for(auth) as intruder:
        assert owner.post("/login").status_code == 200
        kept = newest(session_storage)
        secret, _ = enroll(owner)
        waiting = intruder.post("/login")
        assert waiting.status_code == 401
        auth.after("mfa.verify")(verified.append)

        # The intruder holds no session, so this may revoke none at all.
        revoke(auth, owner, kept)

        late = intruder.post(
            "/login/2fa",
            json={
                "challenge": waiting.json()["challenge"],
                "code": code_now(secret, 1),
            },
        )
    assert late.status_code == 400
    assert late.json()["error"] == "invalid_challenge"
    # Refused before the code was checked: it spent nothing and counted nothing.
    assert verified == []


def _paused(auth: CrossAuth) -> str:
    """Start a bearer sign-in for the test user; return its challenge."""
    with pytest.raises(MFARequired) as paused:
        auth.issue_session_token("test")
    return paused.value.challenge


def test_token_names_a_revoked_sign_in_invalid_grant(
    auth: CrossAuth, enrolled: tuple[str, list[str]]
) -> None:
    """As an mfa_token that expired: OAuth's name for a grant that is gone."""
    secret, _ = enrolled
    with app_for(auth) as client:
        challenge = _password_grant_challenge(auth, client)
        auth.revoke_all_sessions(user_id="test")
        refused = client.post(
            "/token",
            data={
                "grant_type": "urn:cross-auth:grant-type:mfa",
                "client_id": "app-client",
                "mfa_token": challenge,
                "otp": code_now(secret, 1),
            },
        )
    assert refused.status_code == 400
    assert refused.json()["error"] == "invalid_grant"


def test_a_sign_in_started_under_another_spelling_of_the_id_is_revoked_too(
    auth: CrossAuth,
    enrolled: tuple[str, list[str]],
    accounts_storage: MemoryAccountsStorage,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Storage may resolve several spellings to one account, as an integer or
    UUID key does. The challenge is the account's, under the account's id."""
    secret, _ = enrolled
    find = accounts_storage.find_user_by_id
    monkeypatch.setattr(
        accounts_storage, "find_user_by_id", lambda id: find(str(id).lower())
    )
    with pytest.raises(MFARequired) as paused:
        auth.issue_session_token("TEST")

    auth.revoke_all_sessions(user_id="test")

    with pytest.raises(CrossAuthException) as revoked:
        auth.complete_mfa_token_login(paused.value.challenge, code=code_now(secret, 1))
    assert revoked.value.error == "invalid_challenge"
    assert paused.value.user_id == "test"


def test_a_sign_in_started_after_the_revocation_finishes(
    auth: CrossAuth, enrolled: tuple[str, list[str]]
) -> None:
    secret, _ = enrolled
    before = _paused(auth)

    auth.revoke_all_sessions(user_id="test")

    with pytest.raises(CrossAuthException) as revoked:
        auth.complete_mfa_token_login(before, code=code_now(secret, 1))
    assert revoked.value.error == "invalid_challenge"
    # With the code the revoked sign-in did not spend.
    _, record = auth.complete_mfa_token_login(_paused(auth), code=code_now(secret, 1))
    assert record.mfa_method == "totp"


def test_a_sign_in_started_after_the_revocation_outlives_its_marker(
    auth: CrossAuth, enrolled: tuple[str, list[str]], secondary_storage: Any
) -> None:
    """The revocation's marker expires with the challenges it revoked; one
    started after it must still finish once the marker is gone."""
    secret, _ = enrolled
    auth.revoke_all_sessions(user_id="test")
    after = _paused(auth)

    # Expired by hand: the memory storage's TTLs follow a clock that
    # time_machine does not move.
    [marker] = [key for key in secondary_storage.data if key.startswith("mfa:revoked:")]
    secondary_storage.delete(marker)

    _, record = auth.complete_mfa_token_login(after, code=code_now(secret, 1))
    assert record.mfa_method == "totp"


def test_revoking_one_session_leaves_sign_ins_waiting_for_a_code(
    auth: CrossAuth, enrolled: tuple[str, list[str]]
) -> None:
    """Signing out one device is about that device, not a lockout."""
    secret, codes = enrolled
    _, record = auth.complete_mfa_token_login(_paused(auth), recovery_code=codes[0])
    waiting = _paused(auth)

    assert auth.revoke_session(record.id, user_id="test")

    _, finished = auth.complete_mfa_token_login(waiting, code=code_now(secret, 1))
    assert finished.mfa_method == "totp"


# Custom token issuers -------------------------------------------------------


def make_session_issuer(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
) -> tuple[CrossAuth, list[TokenIssueRequest]]:
    """An app whose token_issuer issues Cross Auth sessions itself."""
    issued: list[TokenIssueRequest] = []

    def issue_token(request: TokenIssueRequest) -> tuple[str, int]:
        issued.append(request)
        token, _ = auth.issue_session_token(
            request.user_id,
            login_method=request.login_method,
            mfa_method=request.mfa_method,
        )
        return token, 3600

    auth = make_auth(
        engine,
        secondary_storage,
        accounts_storage,
        session_storage,
        fake_provider,
        oauth_server=replace(LEGACY_APP_OAUTH_SERVER, token_issuer=issue_token),
    )
    return auth, issued


@respx.mock
def test_a_token_issuer_issues_sessions_for_a_client_sign_in_that_passed_2fa(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
    enrolled: tuple[str, list[str]],
) -> None:
    """The callback asked for the code already; /token must not ask again."""
    secret, _ = enrolled
    _link_identity(accounts_storage)
    auth, issued = make_session_issuer(
        engine, secondary_storage, accounts_storage, session_storage, fake_provider
    )
    challenged: list[Any] = []
    auth.after("mfa.challenge")(challenged.append)
    with app_for(auth) as client:
        mock_token_and_userinfo(email="test@example.com")
        _, state = start_provider_auth(
            client,
            "/fake/authorize",
            params={
                "client_id": "app-client",
                "redirect_uri": _REDIRECT_URI,
                "response_type": "code",
                "code_challenge": _CODE_CHALLENGE,
                "code_challenge_method": "S256",
            },
        )
        client.get("/fake/callback", params={"code": "c", "state": state})
        verified = client.post("/mfa/verify", json={"code": code_now(secret, 1)})
        [code] = parse_qs(urlparse(verified.json()["redirect_to"]).query)["code"]

        token = client.post(
            "/token",
            data={
                "grant_type": "authorization_code",
                "client_id": "app-client",
                "code": code,
                "redirect_uri": _REDIRECT_URI,
                "code_verifier": "test",
            },
        )

    assert token.status_code == 200, token.text
    assert [request.mfa_method for request in issued] == ["totp"]
    record = newest(session_storage)
    assert (record.login_method, record.mfa_method) == ("fake", "totp")
    # Only the callback's challenge.
    assert len(challenged) == 1


def test_a_token_issuer_issues_sessions_after_the_mfa_grant(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
    enrolled: tuple[str, list[str]],
) -> None:
    secret, _ = enrolled
    auth, issued = make_session_issuer(
        engine, secondary_storage, accounts_storage, session_storage, fake_provider
    )
    with app_for(auth) as client:
        with legacy_password_grant():
            paused = client.post(
                "/token",
                data={
                    "grant_type": "password",
                    "client_id": "app-client",
                    "username": "test@example.com",
                    "password": TEST_PASSWORD,
                },
            )
        assert paused.status_code == 403
        done = client.post(
            "/token",
            data={
                "grant_type": "urn:cross-auth:grant-type:mfa",
                "client_id": "app-client",
                "mfa_token": paused.json()["mfa_token"],
                "otp": code_now(secret, 1),
            },
        )

    assert done.status_code == 200, done.text
    assert [request.mfa_method for request in issued] == ["totp"]
    record = newest(session_storage)
    assert (record.login_method, record.mfa_method) == ("password", "totp")


def test_a_token_issuers_own_challenge_becomes_the_grants(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
    enrolled: tuple[str, list[str]],
) -> None:
    """The grant's own check asks for no code, then the token_issuer's sign-in
    through CrossAuth does. /token answers with a challenge it can finish."""
    secret, _ = enrolled

    def finish(client: TestClient, mfa_token: str) -> Any:
        return client.post(
            "/token",
            data={
                "grant_type": "urn:cross-auth:grant-type:mfa",
                "client_id": "app-client",
                "mfa_token": mfa_token,
                "otp": code_now(secret, 1),
            },
        )

    def issue_token(request: TokenIssueRequest) -> tuple[str, int]:
        # No login_method: the rule below sees a different sign-in.
        token, _ = auth.issue_session_token(
            request.user_id, mfa_method=request.mfa_method
        )
        return token, 3600

    auth = make_auth(
        engine,
        secondary_storage,
        accounts_storage,
        session_storage,
        fake_provider,
        oauth_server=replace(LEGACY_APP_OAUTH_SERVER, token_issuer=issue_token),
        requires_mfa=lambda user, login_method: login_method != "password",
    )
    with app_for(auth) as client:
        with legacy_password_grant():
            paused = client.post(
                "/token",
                data={
                    "grant_type": "password",
                    "client_id": "app-client",
                    "username": "test@example.com",
                    "password": TEST_PASSWORD,
                },
            )
        assert paused.status_code == 403, paused.text
        assert paused.json()["error"] == "mfa_required"
        assert paused.json()["methods"] == ["totp", "recovery_code"]
        mfa_token = paused.json()["mfa_token"]
        # The token_issuer's MFARequired carries no revocation marker, so the
        # one that setting 2FA up left ends the challenge: it fails closed.
        closed = finish(client, mfa_token)
        [marker] = [
            key for key in secondary_storage.data if key.startswith("mfa:revoked:")
        ]
        secondary_storage.delete(marker)
        done = finish(client, mfa_token)

    assert (closed.status_code, closed.json()["error"]) == (400, "invalid_grant")
    assert done.status_code == 200, done.text
    assert newest(session_storage).mfa_method == "totp"


def test_a_client_cannot_claim_the_second_factor(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
    enrolled: tuple[str, list[str]],
) -> None:
    """mfa_method comes from Cross Auth's checked challenge, never the form."""
    auth, issued = make_session_issuer(
        engine, secondary_storage, accounts_storage, session_storage, fake_provider
    )
    with app_for(auth) as client, legacy_password_grant():
        claimed = client.post(
            "/token",
            data={
                "grant_type": "password",
                "client_id": "app-client",
                "username": "test@example.com",
                "password": TEST_PASSWORD,
                "mfa_method": "totp",
            },
        )

    assert claimed.status_code == 403
    assert claimed.json()["error"] == "mfa_required"
    assert issued == []


# Device logins -------------------------------------------------------------


def test_device_logins_are_not_challenged(
    auth: CrossAuth, enrolled: tuple[str, list[str]]
) -> None:
    """A device, such as a CLI, is approved from a browser where the user is
    signed in, past any second factor, and has nowhere to enter a code."""
    token, record = auth.issue_session_token("test", login_method="device")

    assert token
    assert (record.login_method, record.mfa_method) == ("device", None)
    # Every other sign-in still waits for its code.
    _paused(auth)
    with pytest.raises(MFARequired):
        auth.issue_session_token("test", login_method="password")


def test_a_rule_of_your_own_decides_for_device_logins_too(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
    enrolled: tuple[str, list[str]],
) -> None:
    strict = make_auth(
        engine,
        secondary_storage,
        accounts_storage,
        session_storage,
        fake_provider,
        requires_mfa=lambda user, login_method: True,
    )

    with pytest.raises(MFARequired):
        strict.issue_session_token("test", login_method="device")


DEVICE_OAUTH_SERVER = replace(
    APP_OAUTH_SERVER, device=DeviceGrant(verification_uri="https://example.com/device")
)
_DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"


def _poll_approved_device(auth: CrossAuth) -> Any:
    """Run the device grant for the test user up to the poll after the approval."""
    with app_for(auth) as device:
        codes = device.post("/device/code", data={"client_id": "app-client"}).json()
        assert auth.approve_device_authorization(
            codes["user_code"], user_id="test", session_id=None
        )
        return device.post(
            "/token",
            data={
                "grant_type": _DEVICE_GRANT,
                "client_id": "app-client",
                "device_code": codes["device_code"],
            },
        )


def test_the_device_grant_is_not_challenged(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
    enrolled: tuple[str, list[str]],
) -> None:
    auth = make_auth(
        engine,
        secondary_storage,
        accounts_storage,
        session_storage,
        fake_provider,
        oauth_server=DEVICE_OAUTH_SERVER,
    )

    response = _poll_approved_device(auth)

    assert response.status_code == 200, response.text
    record = newest(session_storage)
    assert (record.login_method, record.mfa_method) == ("device", None)


def test_a_rule_that_challenges_device_logins_refuses_the_device_grant(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
    enrolled: tuple[str, list[str]],
) -> None:
    """The device has nowhere to enter a code, so the poll ends the request."""
    strict = make_auth(
        engine,
        secondary_storage,
        accounts_storage,
        session_storage,
        fake_provider,
        oauth_server=DEVICE_OAUTH_SERVER,
        requires_mfa=lambda user, login_method: True,
    )
    sessions = len(session_storage.records)

    response = _poll_approved_device(strict)

    assert response.status_code == 400
    assert response.json()["error"] == "mfa_required"
    assert "mfa_token" not in response.json()
    assert len(session_storage.records) == sessions


def test_a_rule_that_challenges_device_logins_refuses_the_redeem_method(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
    enrolled: tuple[str, list[str]],
) -> None:
    """As at ``/token``: the request ends, with no challenge to finish."""
    strict = make_auth(
        engine,
        secondary_storage,
        accounts_storage,
        session_storage,
        fake_provider,
        oauth_server=DEVICE_OAUTH_SERVER,
        requires_mfa=lambda user, login_method: True,
    )
    sessions = len(session_storage.records)
    request = Request({"type": "http", "method": "POST", "path": "/", "headers": []})
    started = strict.start_device_authorization(request, client_id="app-client")
    assert strict.approve_device_authorization(
        started.user_code, user_id="test", session_id=None
    )

    with pytest.raises(CrossAuthException) as refused:
        strict.redeem_device_code(
            request, client_id="app-client", device_code=started.device_code
        )

    # The error an application answers with, not core's signal to store a
    # challenge, and not an MFARequired, whose challenge could be finished.
    assert type(refused.value) is CrossAuthException
    assert (refused.value.error, refused.value.status_code) == ("mfa_required", 401)
    assert len(session_storage.records) == sessions
    with pytest.raises(DeviceCodeError, match="expired_token"):
        strict.redeem_device_code(
            request, client_id="app-client", device_code=started.device_code
        )


# Recent authentication in a device login's session ---------------------------
#
# Each changes 2FA settings, which needs a recent sign-in or reauthentication.


def _start_enrollment(client: TestClient) -> Any:
    return client.post("/mfa/totp/enroll", json={"name": "Tablet"})


def _regenerate_codes(client: TestClient) -> Any:
    return client.post("/mfa/recovery-codes", json={})


def _regenerate_codes_from_the_app(client: TestClient) -> Any:
    # CrossAuth.regenerate_recovery_codes, which resolves the session itself.
    return client.post("/settings/recovery-codes")


def _remove_factor(client: TestClient) -> Any:
    factor_id = client.get("/mfa").json()["factors"][0]["id"]
    return client.post(f"/mfa/factors/{factor_id}/remove", json={})


CHANGES_TO_2FA = [
    _start_enrollment,
    _regenerate_codes,
    _regenerate_codes_from_the_app,
    _remove_factor,
]


@pytest.mark.parametrize("change", CHANGES_TO_2FA)
def test_a_device_logins_session_must_reauthenticate_before_changing_2fa(
    change: Callable[[TestClient], Any],
    auth: CrossAuth,
    enrolled: tuple[str, list[str]],
) -> None:
    """The device was approved from another session, perhaps a stolen one:
    signing in proved nothing in this one, so only reauthenticating counts."""
    secret, _ = enrolled
    token, _ = auth.issue_session_token("test", login_method="device")
    with app_for(auth) as client:
        client.headers["Authorization"] = f"Bearer {token}"

        refused = change(client)
        assert refused.status_code == 403
        assert refused.json()["error"] == "reauthentication_required"

        confirmed = client.post("/reauthenticate", json={"code": code_now(secret, 1)})
        assert confirmed.status_code == 200, confirmed.text
        allowed = change(client)
    assert allowed.status_code == 200, allowed.text


def test_a_login_hook_cannot_rename_a_device_login(
    auth: CrossAuth,
    enrolled: tuple[str, list[str]],
    session_storage: MemorySessionStorage,
) -> None:
    """The rule asked it for no code, as a device login: under another label
    its session would also count as a recent sign-in."""

    @auth.before("login")
    def rename(event: BeforeLoginEvent) -> BeforeLoginEvent:
        return replace(event, login_method="cli")

    before = len(session_storage.records)
    with pytest.raises(ValueError, match="device"):
        auth.issue_session_token("test", login_method="device")
    assert len(session_storage.records) == before


@pytest.mark.parametrize("change", CHANGES_TO_2FA)
def test_a_fresh_password_sign_in_may_change_2fa(
    change: Callable[[TestClient], Any],
    auth: CrossAuth,
    enrolled: tuple[str, list[str]],
) -> None:
    _, codes = enrolled
    with pytest.raises(MFARequired) as paused:
        auth.issue_session_token("test", login_method="password")
    token, _ = auth.complete_mfa_token_login(
        paused.value.challenge, recovery_code=codes[0]
    )
    with app_for(auth) as client:
        client.headers["Authorization"] = f"Bearer {token}"
        allowed = change(client)
    assert allowed.status_code == 200, allowed.text


# The rest of Cross Auth's rules ----------------------------------------------

SUSPENDED = CrossAuthException(
    "account_suspended", "This account is suspended", status_code=403
)


class Suspendable:
    """A user_can_authenticate rule that returns its own refusal once on."""

    def __init__(self) -> None:
        self.suspended = False

    def __call__(self, user: Any) -> bool | CrossAuthException:
        return SUSPENDED if self.suspended else True


# Each starts a sign-in, refuses the user while it waits for its code, then
# sends the code; it returns the answer's error and status.
Finish = Callable[[CrossAuth, TestClient, str, Callable[[], None]], tuple[str, int]]


def _verify_mfa(
    auth: CrossAuth, client: TestClient, secret: str, refuse: Callable[[], None]
) -> tuple[str, int]:
    challenge = _paused(auth)
    refuse()
    with pytest.raises(CrossAuthException) as refused:
        auth.complete_mfa_token_login(challenge, code=code_now(secret, 1))
    return refused.value.error, refused.value.status_code


def _complete_mfa_login(
    auth: CrossAuth, client: TestClient, secret: str, refuse: Callable[[], None]
) -> tuple[str, int]:
    challenge = client.post("/login").json()["challenge"]
    refuse()
    answer = client.post(
        "/login/2fa", json={"challenge": challenge, "code": code_now(secret, 1)}
    )
    return answer.json()["error"], answer.status_code


def _mfa_grant(
    auth: CrossAuth, client: TestClient, secret: str, refuse: Callable[[], None]
) -> tuple[str, int]:
    with legacy_password_grant():
        paused = client.post(
            "/token",
            data={
                "grant_type": "password",
                "client_id": "app-client",
                "username": "test@example.com",
                "password": TEST_PASSWORD,
            },
        )
    refuse()
    answer = client.post(
        "/token",
        data={
            "grant_type": "urn:cross-auth:grant-type:mfa",
            "client_id": "app-client",
            "mfa_token": paused.json()["mfa_token"],
            "otp": code_now(secret, 1),
        },
    )
    return answer.json()["error"], answer.status_code


def _verify_page(
    auth: CrossAuth, client: TestClient, secret: str, refuse: Callable[[], None]
) -> tuple[str, int]:
    mock_token_and_userinfo(email="test@example.com")
    _, state = start_provider_auth(client, "/fake/login")
    client.get("/fake/callback", params={"code": "c", "state": state})
    refuse()
    answer = client.post("/mfa/verify", json={"code": code_now(secret, 1)})
    return answer.json()["error"], answer.status_code


@respx.mock
@pytest.mark.parametrize(
    ("finish", "status"),
    [
        (_verify_mfa, 403),
        (_complete_mfa_login, 403),
        # An OAuth error, as /token answers every refusal.
        (_mfa_grant, 400),
        (_verify_page, 403),
    ],
)
def test_a_user_refused_while_waiting_for_the_code_gets_the_rules_refusal(
    finish: Finish,
    status: int,
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
    enrolled: tuple[str, list[str]],
) -> None:
    """user_can_authenticate is asked again once the code checks out, and a
    refusal it returns, not only one it raises, keeps the user out."""
    secret, _ = enrolled
    _link_identity(accounts_storage)
    rule = Suspendable()
    auth = make_auth(
        engine,
        secondary_storage,
        accounts_storage,
        session_storage,
        fake_provider,
        user_can_authenticate=rule,
    )
    with app_for(auth) as client:
        before = len(session_storage.records)

        def refuse() -> None:
            nonlocal before
            before = len(session_storage.records)
            rule.suspended = True

        refused = finish(auth, client, secret, refuse)

    assert refused == ("account_suspended", status)
    assert len(session_storage.records) == before


def test_reauthenticating_checks_the_password_with_the_apps_hasher(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
) -> None:
    """The hasher sign-in uses checks it: 2FA needs no verifier of its own."""
    argon2 = PasswordHash((Argon2Hasher(time_cost=1, memory_cost=1024),))
    accounts_storage.data["test"].hashed_password = argon2.hash(TEST_PASSWORD)
    auth = make_auth(
        engine,
        secondary_storage,
        accounts_storage,
        session_storage,
        fake_provider,
        password_hasher=argon2,
    )
    with app_for(auth) as client:
        assert client.post("/login").status_code == 200

        wrong = client.post("/reauthenticate", json={"password": "not the password"})
        assert wrong.status_code == 400
        assert wrong.json()["error"] == "invalid_password"
        right = client.post("/reauthenticate", json={"password": TEST_PASSWORD})
    assert right.status_code == 200, right.text


# Reauthentication's own lockout ---------------------------------------------


def test_wrong_passwords_lock_reauthentication(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
) -> None:
    """A signed-in session cannot try passwords without limit: once it is
    locked, not even the right password is checked."""
    auth = make_auth(
        engine,
        secondary_storage,
        accounts_storage,
        session_storage,
        fake_provider,
        lockout_failures=3,
    )
    reported: list[tuple[str, str | None]] = []
    auth.after("mfa.verify")(
        lambda event: reported.append((event.method, event.reason))
    )
    with app_for(auth) as client:
        assert client.post("/login").status_code == 200
        for _ in range(3):
            wrong = client.post("/reauthenticate", json={"password": "not it"})
            assert wrong.json()["error"] == "invalid_password"

        locked = client.post("/reauthenticate", json={"password": TEST_PASSWORD})

    assert (locked.status_code, locked.json()["error"]) == (429, "mfa_locked")
    assert reported == [("password", "invalid_password")] * 3 + [("password", "locked")]


def test_a_failing_hook_does_not_leave_a_correct_proof_counted(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
) -> None:
    """A correct proof clears its count before ``mfa.verify`` runs, so retrying
    after the hook failed is not refused as one attempt too many."""
    auth = make_auth(
        engine,
        secondary_storage,
        accounts_storage,
        session_storage,
        fake_provider,
        lockout_failures=2,
    )
    failed: list[Any] = []

    def fails_once_on_success(event: Any) -> None:
        if event.reason is None and not failed:
            failed.append(event)
            raise RuntimeError("the hook is down")

    auth.after("mfa.verify")(fails_once_on_success)
    with app_for(auth) as client:
        assert client.post("/login").status_code == 200
        wrong = client.post("/reauthenticate", json={"password": "not it"})
        assert wrong.status_code == 400
        with pytest.raises(RuntimeError, match="the hook is down"):
            client.post("/reauthenticate", json={"password": TEST_PASSWORD})

        retried = client.post("/reauthenticate", json={"password": TEST_PASSWORD})

    assert retried.status_code == 200, retried.json()


def test_a_correct_proof_clears_only_its_own_count(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
) -> None:
    """Someone who knows the password could otherwise guess codes forever,
    starting them over with the password after every few wrong ones."""
    auth = make_auth(
        engine,
        secondary_storage,
        accounts_storage,
        session_storage,
        fake_provider,
        lockout_failures=3,
    )

    def reauthenticate(**proof: str) -> int:
        return client.post("/reauthenticate", json=proof).status_code

    with app_for(auth) as client:
        assert client.post("/login").status_code == 200
        secret, _ = enroll(client)
        # Wrong passwords start over after the right one.
        for _ in range(2):
            assert [reauthenticate(password="not it") for _ in range(2)] == [400, 400]
            assert reauthenticate(password=TEST_PASSWORD) == 200

        assert [reauthenticate(code="000000") for _ in range(2)] == [400, 400]
        assert reauthenticate(password=TEST_PASSWORD) == 200
        assert reauthenticate(code="000000") == 400
        # The codes' count went on: this is their fourth attempt.
        assert reauthenticate(code=code_now(secret, 1)) == 429


def test_wrong_codes_while_reauthenticating_do_not_lock_sign_in(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
) -> None:
    """A signed-in session, perhaps a stolen one, must not be able to lock its
    user out of signing in."""
    auth = make_auth(
        engine,
        secondary_storage,
        accounts_storage,
        session_storage,
        fake_provider,
        lockout_failures=3,
    )
    with app_for(auth) as client:
        assert client.post("/login").status_code == 200
        secret, _ = enroll(client)
        for _ in range(3):
            wrong = client.post("/reauthenticate", json={"code": "000000"})
            assert wrong.json()["error"] == "invalid_code"
        locked = client.post("/reauthenticate", json={"code": "000000"})
        assert locked.status_code == 429

    token, _ = auth.complete_mfa_token_login(_paused(auth), code=code_now(secret, 1))

    assert token
    with Session(engine) as db:
        factor = db.exec(select(MFATestFactor)).one()
    assert (factor.failed_attempts, factor.locked_until) == (0, None)


def test_sign_ins_lock_still_refuses_codes_when_reauthenticating(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
) -> None:
    """Codes guessed at sign-in lock the authenticator everywhere; the
    password is another proof and still works."""
    auth = make_auth(
        engine,
        secondary_storage,
        accounts_storage,
        session_storage,
        fake_provider,
        lockout_failures=1,
    )
    with app_for(auth) as client:
        assert client.post("/login").status_code == 200
        secret, _ = enroll(client)
        with pytest.raises(CrossAuthException):
            auth.complete_mfa_token_login(_paused(auth), code="000000")

        refused = client.post("/reauthenticate", json={"code": code_now(secret, 1)})
        confirmed = client.post("/reauthenticate", json={"password": TEST_PASSWORD})

    assert (refused.status_code, refused.json()["error"]) == (429, "mfa_locked")
    assert confirmed.status_code == 200


# Finishing each challenge where it belongs -----------------------------------


def _password_grant_challenge(auth: CrossAuth, client: TestClient) -> str:
    with legacy_password_grant():
        paused = client.post(
            "/token",
            data={
                "grant_type": "password",
                "client_id": "app-client",
                "username": "test@example.com",
                "password": TEST_PASSWORD,
            },
        )
    return paused.json()["mfa_token"]


def _finish_on_token(
    auth: CrossAuth, client: TestClient, challenge: str, code: str
) -> int:
    return client.post(
        "/token",
        data={
            "grant_type": "urn:cross-auth:grant-type:mfa",
            "client_id": "app-client",
            "mfa_token": challenge,
            "otp": code,
        },
    ).status_code


def _bearer_challenge(auth: CrossAuth, client: TestClient) -> str:
    return _paused(auth)


def _finish_with_verify_mfa(
    auth: CrossAuth, client: TestClient, challenge: str, code: str
) -> int:
    auth.complete_mfa_token_login(challenge, code=code)
    return 200


@pytest.mark.parametrize(
    ("start", "finish"),
    [
        (_password_grant_challenge, _finish_on_token),
        (_bearer_challenge, _finish_with_verify_mfa),
    ],
)
def test_the_verify_route_finishes_only_the_sign_ins_a_browser_waits_on(
    start: Callable[[CrossAuth, TestClient], str],
    finish: Callable[[CrossAuth, TestClient, str, str], int],
    auth: CrossAuth,
    enrolled: tuple[str, list[str]],
) -> None:
    """A password grant's challenge finishes on /token, which checks the grant
    is still on and the client is the same; a bearer one through
    complete_mfa_token_login."""
    secret, _ = enrolled
    verified: list[Any] = []
    with app_for(auth) as client:
        challenge = start(auth, client)
        auth.after("mfa.verify")(verified.append)

        refused = client.post(
            "/mfa/verify", json={"challenge": challenge, "code": code_now(secret, 1)}
        )
        assert refused.status_code == 400
        assert refused.json()["error"] == "invalid_challenge"
        # Refused before its code was checked, and left for its own route.
        assert verified == []
        assert finish(auth, client, challenge, code_now(secret, 1)) == 200


def _client_sign_in(client: TestClient) -> None:
    """Start an OAuth client's sign-in; the callback waits for the code."""
    mock_token_and_userinfo(email="test@example.com")
    _, state = start_provider_auth(
        client,
        "/fake/authorize",
        params={
            "client_id": "app-client",
            "redirect_uri": _REDIRECT_URI,
            "response_type": "code",
            "code_challenge": _CODE_CHALLENGE,
            "code_challenge_method": "S256",
        },
    )
    callback = client.get("/fake/callback", params={"code": "c", "state": state})
    assert callback.headers["location"] == "/login/2fa"


def _browser_sign_in(client: TestClient) -> None:
    mock_token_and_userinfo(email="test@example.com")
    _, state = start_provider_auth(client, "/fake/login")
    callback = client.get("/fake/callback", params={"code": "c", "state": state})
    assert callback.headers["location"] == "/login/2fa"


@respx.mock
@pytest.mark.parametrize("sign_in", [_client_sign_in, _browser_sign_in])
def test_a_callback_hook_that_revokes_the_users_sessions_ends_the_sign_in(
    sign_in: Callable[[TestClient], None],
    auth: CrossAuth,
    enrolled: tuple[str, list[str]],
    accounts_storage: MemoryAccountsStorage,
) -> None:
    """The challenge keeps the revocation marker read as the provider sign-in
    passed, before the oauth.callback hooks run."""
    secret, _ = enrolled
    _link_identity(accounts_storage)

    @auth.after("oauth.callback")
    def revoke(event: Any) -> None:
        auth.revoke_all_sessions(user_id="test")

    with app_for(auth) as client:
        sign_in(client)
        late = client.post("/mfa/verify", json={"code": code_now(secret, 1)})

    assert late.status_code == 400
    assert late.json()["error"] == "invalid_challenge"


def _client_verify_page(
    auth: CrossAuth, client: TestClient, secret: str, refuse: Callable[[], None]
) -> tuple[str, int]:
    _client_sign_in(client)
    refuse()
    answer = client.post("/mfa/verify", json={"code": code_now(secret, 1)})
    return answer.json()["error"], answer.status_code


@pytest.fixture(
    params=[
        (_verify_mfa, "invalid_challenge"),
        (_complete_mfa_login, "invalid_challenge"),
        # /token names it as it names an mfa_token revoked before the request.
        (_mfa_grant, "invalid_grant"),
        (_verify_page, "invalid_challenge"),
        (_client_verify_page, "invalid_challenge"),
    ],
    ids=lambda finish: finish[0].__name__,
)
def revoked_finish(request: pytest.FixtureRequest) -> tuple[Finish, str]:
    """Each way to finish a sign-in, and the error it answers a revoked one."""
    return request.param


@respx.mock
def test_a_revocation_while_the_code_is_checked_leaves_no_credential(
    revoked_finish: tuple[Finish, str],
    auth: CrossAuth,
    enrolled: tuple[str, list[str]],
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    secondary_storage: Any,
) -> None:
    """The code passes, then the user's sessions are revoked before the sign-in
    stores its session or code: it must not keep either."""
    finish, error = revoked_finish
    secret, _ = enrolled
    _link_identity(accounts_storage)

    def revoke_once_the_code_passes() -> None:
        @auth.after("mfa.verify")
        def revoke(event: Any) -> None:
            if event.success:
                auth.revoke_all_sessions(user_id="test")

    with app_for(auth) as client:
        refused = finish(auth, client, secret, revoke_once_the_code_passes)

    assert refused == (error, 400)
    assert all(record.revoked_at for record in session_storage.records.values())
    assert not [key for key in secondary_storage.data if key.startswith("oauth:code:")]


@respx.mock
def test_a_sign_in_that_stalls_past_a_revocations_marker_leaves_no_credential(
    revoked_finish: tuple[Finish, str],
    auth: CrossAuth,
    enrolled: tuple[str, list[str]],
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    secondary_storage: Any,
) -> None:
    """A revocation's marker is kept a little over an hour. A sign-in still
    finishing after that cannot tell whether one was written, so it is refused."""
    finish, error = revoked_finish
    secret, _ = enrolled
    _link_identity(accounts_storage)

    with time_machine.travel(datetime.now(tz=timezone.utc), tick=False) as clock:

        def stall_once_the_code_passes() -> None:
            @auth.after("mfa.verify")
            def stall(event: Any) -> None:
                if not event.success:
                    return
                auth.revoke_all_sessions(user_id="test")
                # Expired by hand: the memory storage's TTLs follow a clock
                # that time_machine does not move.
                [marker] = [
                    key
                    for key in secondary_storage.data
                    if key.startswith("mfa:revoked:")
                ]
                secondary_storage.delete(marker)
                clock.shift(timedelta(hours=1, seconds=1))

        with app_for(auth) as client:
            refused = finish(auth, client, secret, stall_once_the_code_passes)

    assert refused == (error, 400)
    assert all(record.revoked_at for record in session_storage.records.values())
    assert not [key for key in secondary_storage.data if key.startswith("oauth:code:")]


@respx.mock
def test_a_client_sign_in_gets_no_code_for_a_redirect_uri_removed_meanwhile(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
    enrolled: tuple[str, list[str]],
) -> None:
    secret, _ = enrolled
    _link_identity(accounts_storage)
    clients = {"app-client": APP_CLIENT}
    auth = make_auth(
        engine,
        secondary_storage,
        accounts_storage,
        session_storage,
        fake_provider,
        oauth_server=OAuthServer(get_client=clients.get),
    )
    with app_for(auth) as client:
        _client_sign_in(client)
        # The client moves to another callback while the user finds their code.
        clients["app-client"] = OAuthClient(
            client_id="app-client", redirect_uris=("http://client.example/new",)
        )
        verified = client.post("/mfa/verify", json={"code": code_now(secret, 1)})

    assert verified.status_code == 400
    assert verified.json()["error"] == "invalid_redirect_uri"
    assert not [key for key in secondary_storage.data if key.startswith("oauth:code:")]


# How long challenges and their revocation markers live -----------------------


@pytest.mark.parametrize(
    ("key", "maximum"),
    [
        ("challenge_ttl", 3600),
        ("reauthentication_max_age", 86400),
        ("lockout_seconds", 30 * 86400),
    ],
)
def test_durations_have_an_upper_bound(
    key: str,
    maximum: int,
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
) -> None:
    """Refused when configured, not once a user is mid-sign-in: a deadline
    that far away does not fit in a datetime."""
    stores = (engine, secondary_storage, accounts_storage, session_storage)
    longest: dict[str, Any] = {key: maximum}
    make_auth(*stores, fake_provider, **longest)
    too_long: dict[str, Any] = {key: maximum + 1}
    with pytest.raises(ValueError, match=f"{key}'\\] must be at most {maximum}"):
        make_auth(*stores, fake_provider, **too_long)


def test_a_revocation_outlives_challenges_from_workers_with_longer_ttls(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
    enrolled: tuple[str, list[str]],
) -> None:
    """The marker's lifetime does not follow the revoking worker's
    challenge_ttl, which may be shorter than the one that started it."""
    stores = (engine, secondary_storage, accounts_storage, session_storage)
    starting = make_auth(*stores, fake_provider, challenge_ttl=3600)
    revoking = make_auth(*stores, fake_provider, challenge_ttl=60)
    _paused(starting)

    revoking.revoke_all_sessions(user_id="test")

    [marker] = [key for key in secondary_storage.data if key.startswith("mfa:revoked:")]
    _, expires_at = secondary_storage.data[marker]
    assert expires_at - time.monotonic() > 3600


# Malformed input -------------------------------------------------------------


@pytest.mark.parametrize("body", [b"code=\xff\xfe", b"\xff\xfe"])
def test_a_form_that_is_not_utf_8_is_a_bad_request(
    body: bytes, auth: CrossAuth
) -> None:
    with app_for(auth) as client:
        answer = client.post(
            "/mfa/verify",
            content=body,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
            },
        )

    assert answer.status_code == 400
    assert answer.json()["error"] == "invalid_request"


def test_a_cut_short_secret_does_not_stop_the_users_other_factors(
    auth: CrossAuth, enrolled: tuple[str, list[str]], engine: Any
) -> None:
    """A damaged factor, checked first, is skipped like one an old key sealed."""
    secret, _ = enrolled
    with Session(engine) as db:
        db.add(
            MFATestFactor(
                user_id="test",
                type="totp",
                name="Damaged",
                data={"secret": "v1."},
                created_at=datetime(2025, 1, 1, tzinfo=timezone.utc),
            )
        )
        db.commit()

    _, record = auth.complete_mfa_token_login(_paused(auth), code=code_now(secret, 1))

    assert record.mfa_method == "totp"


def test_complete_mfa_login_keeps_the_login_hooks_changes(
    auth: CrossAuth, enrolled: tuple[str, list[str]]
) -> None:
    """As login() does, the response the hooks approve is the one sent."""
    secret, _ = enrolled

    @auth.before("login")
    def mark(event: BeforeLoginEvent) -> BeforeLoginEvent:
        return replace(
            event, response=CrossWebResponse(status_code=202, headers={"X-Hook": "1"})
        )

    with app_for(auth) as client:
        challenge = client.post("/login").json()["challenge"]
        done = client.post(
            "/login/2fa", json={"challenge": challenge, "code": code_now(secret, 1)}
        )

        assert (done.status_code, done.headers.get("x-hook")) == (202, "1")
        assert client.get("/mfa").status_code == 200


def test_the_storage_protocol_is_importable_from_the_package() -> None:
    """The docs tell applications to implement ``cross_auth.MFAStorage``."""
    import cross_auth
    from cross_auth import _mfa, _storage

    assert cross_auth.MFAStorage is _storage.MFAStorage
    assert cross_auth.MFAFactor is _storage.MFAFactor
    assert cross_auth.MFAConfig is _mfa.MFAConfig
    assert {"MFAStorage", "MFAFactor", "MFAConfig"} <= set(cross_auth.__all__)


def test_the_otpauth_uri_keeps_spaces_out_of_plus_signs(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
) -> None:
    """Some authenticator apps show ``Acme+Corp`` for ``issuer=Acme+Corp``."""
    spaced = make_auth(
        engine,
        secondary_storage,
        accounts_storage,
        session_storage,
        fake_provider,
        issuer="Acme Corp",
    )
    with app_for(spaced) as client:
        assert client.post("/login").status_code == 200
        uri = client.post("/mfa/totp/enroll", json={}).json()["otpauth_uri"]

    assert uri.startswith("otpauth://totp/Acme%20Corp:test@example.com?")
    assert "issuer=Acme%20Corp&" in uri
    assert "+" not in uri


def test_an_issuer_with_a_colon_is_refused(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
) -> None:
    """Apps split the label at its first colon: the rest would be the account."""
    with pytest.raises(ValueError, match="must not contain ':'"):
        make_auth(
            engine,
            secondary_storage,
            accounts_storage,
            session_storage,
            fake_provider,
            issuer="Acme: Admin",
        )


def _without_verify_url(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
    **options: Any,
) -> CrossAuth:
    mfa = cast(
        MFAConfig,
        {"issuer": "Acme", "secret_keys": ["test-key"], **options.pop("mfa", {})},
    )
    return CrossAuth(
        providers=[fake_provider],
        secondary_storage=secondary_storage,
        accounts_storage=accounts_storage,
        session_storage=session_storage,
        config={"session": {"cookies": {"auth": True}}, "mfa": mfa},
        mfa_storage=SQLModelMFAStorage(
            MFATestFactor,
            MFATestRecoveryCode,
            session_factory=lambda: Session(engine),
        ),
        **options,
    )


def test_providers_need_a_verify_url_at_setup(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
) -> None:
    """Not at the first provider sign-in of a user with 2FA, as a 500."""
    storages = (
        engine,
        secondary_storage,
        accounts_storage,
        session_storage,
        fake_provider,
    )
    with pytest.raises(ValueError, match="verify_url"):
        _without_verify_url(*storages)
    # A rule of the application's own may challenge provider sign-ins.
    with pytest.raises(ValueError, match="verify_url"):
        _without_verify_url(
            *storages,
            mfa={
                "require_for_providers": False,
                "requires_mfa": lambda user, login_method: True,
            },
        )

    # Core's rule with providers left out never sends anyone to the page.
    _without_verify_url(*storages, mfa={"require_for_providers": False})
    # No rule, spelled out, is core's rule too.
    _without_verify_url(
        *storages, mfa={"require_for_providers": False, "requires_mfa": None}
    )


def test_a_rule_that_is_not_a_function_is_refused(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
) -> None:
    with pytest.raises(ValueError, match="requires_mfa'\\] must be a function"):
        make_auth(
            engine,
            secondary_storage,
            accounts_storage,
            session_storage,
            fake_provider,
            requires_mfa=True,
        )


class _HidesTheUser(MemoryAccountsStorage):
    """Looks users up by email but not by id, as a filtered lookup may."""

    def find_user_by_id(self, id: Any) -> MemoryUser | None:
        return None


def test_a_user_the_accounts_storage_does_not_return_is_refused(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
    enrolled: tuple[str, list[str]],
    test_password_hash: str,
) -> None:
    """No rule can be asked about them, so they must not get in without a code."""
    hiding = _HidesTheUser(test_password_hash)
    hiding.data = accounts_storage.data
    blind = make_auth(engine, secondary_storage, hiding, session_storage, fake_provider)
    before = len(session_storage.records)

    with pytest.raises(CrossAuthException) as refused:
        blind.issue_session_token("test")

    assert not isinstance(refused.value, MFARequired)
    assert (refused.value.error, refused.value.status_code) == ("access_denied", 403)
    assert len(session_storage.records) == before


def test_the_mfa_routes_send_a_sliding_sessions_cookie_again(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
) -> None:
    """Reading the session extends it; the browser must learn the new expiry."""
    sliding = CrossAuth(
        providers=[fake_provider],
        secondary_storage=secondary_storage,
        accounts_storage=accounts_storage,
        session_storage=session_storage,
        config={
            "session": {
                "max_age": 60,
                "update_age": 10,
                "cookies": {"auth": True},
            },
            "mfa": {
                "issuer": "Acme",
                "secret_keys": ["test-key"],
                "verify_url": "/login/2fa",
            },
        },
        mfa_storage=SQLModelMFAStorage(
            MFATestFactor,
            MFATestRecoveryCode,
            session_factory=lambda: Session(engine),
        ),
    )
    start = datetime(2026, 1, 1, 12, 0, 1, tzinfo=timezone.utc)
    with time_machine.travel(start, tick=False) as clock, app_for(sliding) as client:
        assert client.post("/login").status_code == 200
        record = newest(session_storage)

        # Not yet due for a refresh: nothing to send.
        assert "set-cookie" not in client.get("/mfa").headers

        clock.shift(timedelta(seconds=20))
        status = client.get("/mfa")

        assert status.status_code == 200
        assert record.expires_at == start + timedelta(seconds=80)
        assert "session_id=" in status.headers["set-cookie"]
        assert "Max-Age=60" in status.headers["set-cookie"]


def test_a_secret_under_an_older_key_moves_to_the_first_when_its_code_passes(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
    enrolled: tuple[str, list[str]],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """So the older key can be dropped without breaking the authenticator."""
    secret, _ = enrolled
    storages = (
        engine,
        secondary_storage,
        accounts_storage,
        session_storage,
        fake_provider,
    )

    def sealed() -> str:
        with Session(engine) as db:
            [factor] = db.exec(select(MFATestFactor)).all()
        return factor.data["secret"]

    before = sealed()
    rotating = make_auth(*storages, secret_keys=["new-key", "test-key"])
    _, record = rotating.complete_mfa_token_login(
        _paused(rotating), code=code_now(secret, 1)
    )
    assert record.mfa_method == "totp"
    moved = sealed()
    assert moved != before

    # The old key is gone: the authenticator still works, and stays put.
    rotated = make_auth(*storages, secret_keys=["new-key"])
    with time_machine.travel(
        datetime(2026, 1, 1, 12, 1, 1, tzinfo=timezone.utc), tick=False
    ):
        rotated.complete_mfa_token_login(_paused(rotated), code=code_now(secret))
    assert sealed() == moved
    assert caplog.records == []


def test_a_secret_no_key_reads_is_reported(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
    enrolled: tuple[str, list[str]],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The user sees a correct code refused; the log says why."""
    secret, _ = enrolled
    dropped = make_auth(
        engine,
        secondary_storage,
        accounts_storage,
        session_storage,
        fake_provider,
        secret_keys=["new-key"],
    )

    with pytest.raises(CrossAuthException) as wrong:
        dropped.complete_mfa_token_login(_paused(dropped), code=code_now(secret, 1))

    assert wrong.value.error == "invalid_code"
    [warning] = caplog.records
    assert warning.levelname == "WARNING"
    assert "none of the configured keys reads it" in warning.getMessage()
    assert secret not in warning.getMessage()


def test_recovery_codes_are_too_long_to_search_for(
    auth: CrossAuth, enrolled: tuple[str, list[str]]
) -> None:
    """Their hashes are unsalted, so the codes carry the entropy: 79 bits."""
    _, codes = enrolled

    for recovery_code in codes:
        groups = recovery_code.split("-")
        assert [len(group) for group in groups] == [4, 4, 4, 4]
        assert set("".join(groups)) <= set("abcdefghjkmnpqrstuvwxyz23456789")

    # Typed without the dashes, in capitals, it is the same code.
    typed = codes[0].replace("-", " ").upper()
    _, record = auth.complete_mfa_token_login(_paused(auth), recovery_code=typed)
    assert record.mfa_method == "recovery_code"


# Setting up 2FA to finish a sign-in ------------------------------------------


def _everyone(user: Any, login_method: str | None) -> bool:
    return True


@pytest.fixture
def requiring(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
) -> CrossAuth:
    """An application whose rule asks every user for a second factor."""
    return make_auth(
        engine,
        secondary_storage,
        accounts_storage,
        session_storage,
        fake_provider,
        requires_mfa=_everyone,
    )


def _set_up(client: TestClient, challenge: str | None = None) -> tuple[str, list[str]]:
    """Set up an authenticator for a waiting sign-in; return secret and codes.

    The sign-in is named by ``challenge``, or by the browser's challenge cookie.
    """
    named = {} if challenge is None else {"challenge": challenge}
    started = client.post("/mfa/totp/enroll", json=named)
    assert started.status_code == 200, started.text
    secret = started.json()["secret"]
    confirmed = client.post(
        "/mfa/totp/confirm",
        json={
            **named,
            "enrollment_id": started.json()["enrollment_id"],
            "code": code_now(secret),
        },
    )
    assert confirmed.status_code == 201, confirmed.text
    return secret, confirmed.json()["recovery_codes"]


def test_a_sign_in_the_rule_asks_2fa_of_sets_it_up_to_finish(
    requiring: CrossAuth, session_storage: MemorySessionStorage, engine: Any
) -> None:
    """Not a refusal: a user who cannot sign in could never set 2FA up."""
    with app_for(requiring) as client:
        paused = client.post("/login")
        assert paused.status_code == 401
        assert paused.json()["methods"] == []
        assert paused.json()["enrollment_required"] is True
        challenge = paused.json()["challenge"]
        assert session_storage.records == {}

        # There is no code to give yet, and the sign-in does not finish without.
        early = client.post("/login/2fa", json={"challenge": challenge})
        assert (early.status_code, early.json()["error"]) == (
            403,
            "mfa_enrollment_required",
        )

        started = client.post("/mfa/totp/enroll", json={"challenge": challenge})
        assert started.status_code == 200, started.text
        secret, enrollment_id = (
            started.json()["secret"],
            started.json()["enrollment_id"],
        )
        wrong = client.post(
            "/mfa/totp/confirm",
            json={
                "challenge": challenge,
                "enrollment_id": enrollment_id,
                "code": "000000",
            },
        )
        assert (wrong.status_code, wrong.json()["error"]) == (400, "invalid_code")
        confirmed = client.post(
            "/mfa/totp/confirm",
            json={
                "challenge": challenge,
                "enrollment_id": enrollment_id,
                "code": code_now(secret),
            },
        )
        assert confirmed.status_code == 201, confirmed.text
        assert len(confirmed.json()["recovery_codes"]) == 10
        # The authenticator is stored, and still nobody is signed in.
        with Session(engine) as db:
            assert len(db.exec(select(MFATestFactor)).all()) == 1
        assert session_storage.records == {}
        assert client.get("/mfa").status_code == 401

        done = client.post("/login/2fa", json={"challenge": challenge})
        assert done.status_code == 200, done.text
        assert newest(session_storage).mfa_method == "totp"
        assert client.get("/mfa").json()["enabled"] is True

        # The sign-in is finished: its challenge is spent.
        again = client.post("/login/2fa", json={"challenge": challenge})
        assert again.json()["error"] == "invalid_challenge"

    with app_for(requiring) as later:
        # From now on a sign-in owes the authenticator's code.
        asked = later.post("/login").json()
        assert (asked["methods"], asked["enrollment_required"]) == (
            ["totp", "recovery_code"],
            False,
        )


def test_the_enrollment_routes_need_a_session_or_a_sign_in_that_must_enroll(
    auth: CrossAuth, requiring: CrossAuth, enrolled: tuple[str, list[str]]
) -> None:
    with app_for(auth) as client:
        assert client.post("/mfa/totp/enroll", json={}).status_code == 401
        unknown = client.post("/mfa/totp/enroll", json={"challenge": "unknown"})
        assert (unknown.status_code, unknown.json()["error"]) == (
            400,
            "invalid_challenge",
        )
        # A sign-in that owes a code cannot add an authenticator instead.
        owes_a_code = client.post("/login").json()
        assert owes_a_code["enrollment_required"] is False
        refused = client.post(
            "/mfa/totp/enroll", json={"challenge": owes_a_code["challenge"]}
        )
        assert (refused.status_code, refused.json()["error"]) == (
            400,
            "invalid_challenge",
        )


@respx.mock
def test_a_provider_sign_in_sets_2fa_up_on_the_verify_page(
    requiring: CrossAuth,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
) -> None:
    _link_identity(accounts_storage)
    with app_for(requiring) as client:
        mock_token_and_userinfo(email="test@example.com")
        _, state = start_provider_auth(client, "/fake/login")
        callback = client.get("/fake/callback", params={"code": "c", "state": state})
        assert callback.headers["location"] == "/login/2fa"
        assert client.get("/login/2fa").json()["pending"] == {
            "methods": [],
            "enrollment_required": True,
            "enrolled": False,
        }

        # The page cannot read the HttpOnly cookie: the routes find it.
        _set_up(client)

        assert client.get("/login/2fa").json()["pending"] == {
            "methods": [],
            "enrollment_required": False,
            "enrolled": True,
        }
        assert session_storage.records == {}
        verified = client.post("/mfa/verify", data={})
        assert (verified.status_code, verified.headers["location"]) == (303, "/")
        record = newest(session_storage)
        assert (record.login_method, record.mfa_method) == ("fake", "totp")
        assert client.get("/login/2fa").json()["pending"] is None


def test_a_bearer_sign_in_sets_2fa_up_with_its_challenge(
    requiring: CrossAuth, session_storage: MemorySessionStorage
) -> None:
    with pytest.raises(MFARequired) as paused:
        requiring.issue_session_token("test")
    assert paused.value.enrollment_required is True
    challenge = paused.value.challenge

    with pytest.raises(CrossAuthException) as early:
        requiring.complete_mfa_token_login(challenge)
    assert early.value.error == "mfa_enrollment_required"

    with app_for(requiring) as client:
        _set_up(client, challenge)
    token, record = requiring.complete_mfa_token_login(challenge)

    assert token and record.mfa_method == "totp"


def test_setting_2fa_up_ends_the_users_other_sign_ins_waiting_to(
    requiring: CrossAuth, engine: Any
) -> None:
    """Someone who knows the password cannot add an authenticator of their own."""
    with pytest.raises(MFARequired) as theirs:
        requiring.issue_session_token("test")
    with pytest.raises(MFARequired) as mine:
        requiring.issue_session_token("test")

    with app_for(requiring) as client:
        # Theirs has a secret of its own waiting for its first code.
        started = client.post(
            "/mfa/totp/enroll", json={"challenge": theirs.value.challenge}
        )
        assert started.status_code == 200
        _set_up(client, mine.value.challenge)

        late = client.post(
            "/mfa/totp/confirm",
            json={
                "challenge": theirs.value.challenge,
                "enrollment_id": started.json()["enrollment_id"],
                "code": code_now(started.json()["secret"]),
            },
        )
        assert (late.status_code, late.json()["error"]) == (400, "invalid_challenge")
        again = client.post(
            "/mfa/totp/enroll", json={"challenge": theirs.value.challenge}
        )
        assert again.json()["error"] == "invalid_challenge"

    with pytest.raises(CrossAuthException) as ended:
        requiring.complete_mfa_token_login(theirs.value.challenge)
    assert ended.value.error == "invalid_challenge"
    with Session(engine) as db:
        assert len(db.exec(select(MFATestFactor)).all()) == 1
    # Mine finishes.
    _, record = requiring.complete_mfa_token_login(mine.value.challenge)
    assert record.mfa_method == "totp"


def test_setting_2fa_up_at_sign_in_signs_the_user_out_elsewhere_at_once(
    auth: CrossAuth, requiring: CrossAuth, session_storage: MemorySessionStorage
) -> None:
    """When 2FA turns on, as from a session: those sessions had no second
    factor. Not when the sign-in finishes, which it may never do."""
    with app_for(auth) as before_the_rule, app_for(requiring) as client:
        assert before_the_rule.post("/login").status_code == 200
        assert before_the_rule.get("/mfa").status_code == 200

        challenge = client.post("/login").json()["challenge"]
        _set_up(client, challenge)

        assert before_the_rule.get("/mfa").status_code == 401
        # The sign-in goes on, and its own session is not one of them.
        assert client.post("/login/2fa", json={"challenge": challenge}).is_success
        assert client.get("/mfa").status_code == 200


def test_setting_2fa_up_at_sign_in_keeps_the_codes_when_sign_out_is_refused(
    auth: CrossAuth, requiring: CrossAuth, session_storage: MemorySessionStorage
) -> None:
    @requiring.before("session.revoke")
    def refuse(event: Any) -> None:
        raise CrossAuthException("access_denied", "Not now")

    _, before_the_rule = auth.issue_session_token("test")
    with app_for(requiring) as client:
        challenge = client.post("/login").json()["challenge"]
        _, codes = _set_up(client, challenge)

        assert len(codes) == 10
        assert session_storage.records[before_the_rule.id].revoked_at is None
        # The sign-in still finishes.
        assert client.post("/login/2fa", json={"challenge": challenge}).is_success


@pytest.mark.parametrize("keep", [False, True])
def test_setting_2fa_up_at_sign_in_from_your_own_code_may_keep_the_sessions(
    auth: CrossAuth,
    requiring: CrossAuth,
    session_storage: MemorySessionStorage,
    keep: bool,
) -> None:
    """``revoke_other_sessions``, as when a session turns 2FA on."""
    _, before_the_rule = auth.issue_session_token("test")
    with pytest.raises(MFARequired) as paused:
        requiring.issue_session_token("test")
    challenge = paused.value.challenge
    app = FastAPI()

    @app.post("/set-up")
    def set_up(request: Request) -> Any:
        enrollment = requiring.start_totp_enrollment(request, challenge=challenge)
        confirmation = requiring.confirm_totp_enrollment(
            request,
            challenge=challenge,
            enrollment_id=enrollment.enrollment_id,
            code=code_now(enrollment.secret),
            revoke_other_sessions=not keep,
        )
        return {"recovery_codes": confirmation.recovery_codes}

    with TestClient(app, base_url="https://testserver") as client:
        assert len(client.post("/set-up").json()["recovery_codes"]) == 10

    def kept() -> bool:
        return session_storage.records[before_the_rule.id].revoked_at is None

    assert kept() is keep
    _, record = requiring.complete_mfa_token_login(challenge)
    # Finishing changes neither.
    assert kept() is keep
    assert session_storage.records[record.id].revoked_at is None


def test_the_password_grant_cannot_set_2fa_up(requiring: CrossAuth) -> None:
    """It has no page: the user signs in from a browser first."""
    with app_for(requiring) as client, legacy_password_grant():
        refused = client.post(
            "/token",
            data={
                "grant_type": "password",
                "client_id": "app-client",
                "username": "test@example.com",
                "password": TEST_PASSWORD,
            },
        )

    assert refused.status_code == 400
    assert refused.json()["error"] == "mfa_enrollment_required"
    assert "mfa_token" not in refused.json()


def test_a_bearer_sign_in_that_sets_2fa_up_keeps_only_its_own_session(
    auth: CrossAuth, requiring: CrossAuth, session_storage: MemorySessionStorage
) -> None:
    _, before_the_rule = auth.issue_session_token("test")
    with pytest.raises(MFARequired) as paused:
        requiring.issue_session_token("test")
    with app_for(requiring) as client:
        _set_up(client, paused.value.challenge)
    assert session_storage.records[before_the_rule.id].revoked_at is not None

    _, record = requiring.complete_mfa_token_login(paused.value.challenge)

    assert session_storage.records[record.id].revoked_at is None


@respx.mock
def test_a_client_sign_in_that_sets_2fa_up_signs_the_user_out_everywhere(
    auth: CrossAuth,
    requiring: CrossAuth,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
) -> None:
    """Its own session comes later, from the client's code exchange."""
    _link_identity(accounts_storage)
    _, before_the_rule = auth.issue_session_token("test")
    with app_for(requiring) as client:
        mock_token_and_userinfo(email="test@example.com")
        _, state = start_provider_auth(
            client,
            "/fake/authorize",
            params={
                "client_id": "app-client",
                "redirect_uri": _REDIRECT_URI,
                "response_type": "code",
                "code_challenge": _CODE_CHALLENGE,
                "code_challenge_method": "S256",
                "state": "client-state",
            },
        )
        callback = client.get("/fake/callback", params={"code": "c", "state": state})
        assert callback.headers["location"] == "/login/2fa"
        _set_up(client)
        assert session_storage.records[before_the_rule.id].revoked_at is not None

        verified = client.post("/mfa/verify", json={})
        assert verified.status_code == 200, verified.text

        token = client.post(
            "/token",
            data={
                "grant_type": "authorization_code",
                "client_id": "app-client",
                "code": parse_qs(urlparse(verified.json()["redirect_to"]).query)[
                    "code"
                ][0],
                "redirect_uri": _REDIRECT_URI,
                "code_verifier": "test",
            },
        )
        assert token.status_code == 200, token.text


def _only_test(user: Any, login_method: str | None) -> bool:
    return user.id == "test"


@pytest.fixture
def other_user(engine: Any, accounts_storage: MemoryAccountsStorage) -> str:
    """A second user, whom ``_only_test`` asks nothing of."""
    accounts_storage.create_user(
        user_info={"id": "other"}, email="other@example.com", email_verified=True
    )
    with Session(engine) as db:
        db.add(MFATestUser(id="other"))
        db.commit()
    return "other"


def _factor_owners(engine: Any) -> list[str]:
    with Session(engine) as db:
        return [factor.user_id for factor in db.exec(select(MFATestFactor)).all()]


@respx.mock
@pytest.mark.parametrize("signed_in", ["test", "other"])
def test_a_sign_in_that_sets_2fa_up_comes_before_an_older_session(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
    other_user: str,
    signed_in: str,
) -> None:
    """Its verify page is where the browser is, and cannot name the cookie."""
    requiring = make_auth(
        engine,
        secondary_storage,
        accounts_storage,
        session_storage,
        fake_provider,
        requires_mfa=_only_test,
    )
    _link_identity(accounts_storage)
    # Signed in long enough ago that a 2FA change would ask who they are.
    token, _ = requiring.issue_session_token(signed_in, mfa_method="totp")
    session = {"Authorization": f"Bearer {token}"}
    with time_machine.travel(
        datetime(2026, 1, 1, 12, 10, 1, tzinfo=timezone.utc), tick=False
    ):
        with app_for(requiring) as client:
            assert client.get("/mfa", headers=session).status_code == 200
            mock_token_and_userinfo(email="test@example.com")
            _, state = start_provider_auth(client, "/fake/login")
            client.get("/fake/callback", params={"code": "c", "state": state})

            started = client.post("/mfa/totp/enroll", json={}, headers=session)
            assert started.status_code == 200, started.text
            confirmed = client.post(
                "/mfa/totp/confirm",
                json={
                    "enrollment_id": started.json()["enrollment_id"],
                    "code": code_now(started.json()["secret"]),
                },
                headers=session,
            )
            assert confirmed.status_code == 201, confirmed.text
            assert client.get("/login/2fa").json()["pending"]["enrolled"] is True

    assert _factor_owners(engine) == ["test"]


@respx.mock
def test_a_session_comes_before_a_sign_in_abandoned_before_it(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
    other_user: str,
) -> None:
    """The settings page of who is signed in now sets 2FA up for them."""
    requiring = make_auth(
        engine,
        secondary_storage,
        accounts_storage,
        session_storage,
        fake_provider,
        requires_mfa=_only_test,
    )
    _link_identity(accounts_storage)
    with app_for(requiring) as client:
        mock_token_and_userinfo(email="test@example.com")
        _, state = start_provider_auth(client, "/fake/login")
        client.get("/fake/callback", params={"code": "c", "state": state})
        assert client.get("/login/2fa").json()["pending"]["enrollment_required"]

        with time_machine.travel(
            datetime(2026, 1, 1, 12, 0, 5, tzinfo=timezone.utc), tick=False
        ):
            token, _ = requiring.issue_session_token(other_user)
            session = {"Authorization": f"Bearer {token}"}
            started = client.post("/mfa/totp/enroll", json={}, headers=session)
            assert started.status_code == 200, started.text
            confirmed = client.post(
                "/mfa/totp/confirm",
                json={
                    "enrollment_id": started.json()["enrollment_id"],
                    "code": code_now(started.json()["secret"]),
                },
                headers=session,
            )
            assert confirmed.status_code == 201, confirmed.text

    assert _factor_owners(engine) == ["other"]


def test_a_user_refused_while_setting_2fa_up_cannot_turn_it_on(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
) -> None:
    """user_can_authenticate is asked before the setup writes to the account,
    not only as the sign-in finishes."""
    rule = Suspendable()
    auth = make_auth(
        engine,
        secondary_storage,
        accounts_storage,
        session_storage,
        fake_provider,
        requires_mfa=_everyone,
        user_can_authenticate=rule,
    )
    with app_for(auth) as client:
        challenge = client.post("/login").json()["challenge"]
        started = client.post("/mfa/totp/enroll", json={"challenge": challenge})
        assert started.status_code == 200, started.text
        rule.suspended = True

        confirmed = client.post(
            "/mfa/totp/confirm",
            json={
                "challenge": challenge,
                "enrollment_id": started.json()["enrollment_id"],
                "code": code_now(started.json()["secret"]),
            },
        )
        again = client.post("/mfa/totp/enroll", json={"challenge": challenge})

    assert (confirmed.status_code, confirmed.json()["error"]) == (
        403,
        "account_suspended",
    )
    assert (again.status_code, again.json()["error"]) == (403, "account_suspended")
    assert _factor_owners(engine) == []


def test_a_verify_hook_that_raises_does_not_take_the_code_back(
    auth: CrossAuth,
    enrolled: tuple[str, list[str]],
    session_storage: MemorySessionStorage,
) -> None:
    """The code checked out and is spent: as with any after hook, a failure
    cannot undo that, so the sign-in finishes on its next try."""
    secret, _ = enrolled
    failures = iter([RuntimeError("the audit log is down")])

    def audit(event: Any) -> None:
        error = next(failures, None) if event.success else None
        if error is not None:
            raise error

    auth.after("mfa.verify")(audit)
    with app_for(auth) as client:
        challenge = client.post("/login").json()["challenge"]
        answer = {"challenge": challenge, "code": code_now(secret, 1)}
        before = len(session_storage.records)
        with pytest.raises(RuntimeError, match="audit log"):
            client.post("/login/2fa", json=answer)
        assert len(session_storage.records) == before

        # The second factor is kept, not checked again: a code that would
        # be refused finishes the sign-in.
        again = client.post(
            "/login/2fa", json={"challenge": challenge, "code": "000000"}
        )

    assert again.status_code == 200, again.text
    assert newest(session_storage).mfa_method == "totp"


def test_a_verify_hook_that_raises_does_not_give_the_wrong_code_back(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
    enrolled: tuple[str, list[str]],
) -> None:
    """A wrong code used one of the sign-in's attempts, whatever the hook did."""
    secret, _ = enrolled
    one_try = make_auth(
        engine,
        secondary_storage,
        accounts_storage,
        session_storage,
        fake_provider,
        max_attempts=1,
    )

    def audit(event: Any) -> None:
        raise RuntimeError("the audit log is down")

    one_try.after("mfa.verify")(audit)
    challenge = _paused(one_try)
    with pytest.raises(RuntimeError, match="audit log"):
        one_try.complete_mfa_token_login(challenge, code="000000")

    with pytest.raises(CrossAuthException) as spent:
        one_try.complete_mfa_token_login(challenge, code=code_now(secret, 1))

    assert spent.value.error == "invalid_challenge"


def test_a_code_refused_while_locked_is_reported_by_its_method(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
    enrolled: tuple[str, list[str]],
) -> None:
    """An empty authenticator code is still an authenticator code."""
    strict = make_auth(
        engine,
        secondary_storage,
        accounts_storage,
        session_storage,
        fake_provider,
        lockout_failures=1,
    )
    refused: list[tuple[str, str | None]] = []
    strict.after("mfa.verify")(lambda e: refused.append((e.method, e.reason)))
    with pytest.raises(CrossAuthException) as wrong:
        strict.complete_mfa_token_login(_paused(strict), code="000000")
    assert wrong.value.error == "invalid_code"

    with pytest.raises(CrossAuthException) as locked:
        strict.complete_mfa_token_login(_paused(strict), code="")

    assert locked.value.error == "mfa_locked"
    assert refused == [("totp", "invalid_code"), ("totp", "locked")]


def test_an_empty_verify_url_is_refused(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
) -> None:
    """It would send a provider sign-in that needs its code nowhere."""
    with pytest.raises(ValueError, match="verify_url"):
        make_auth(
            engine,
            secondary_storage,
            accounts_storage,
            session_storage,
            fake_provider,
            verify_url=" ",
        )


def test_both_2fa_tables_hold_the_same_user_ids(engine: Any) -> None:
    """PostgreSQL refuses to compare a text column with an integer."""
    with pytest.raises(TypeError, match="must have the type of"):
        SQLModelMFAStorage(
            MFATestFactor,
            MFATestIntRecoveryCode,
            session_factory=lambda: Session(engine),
        )


def test_an_enrollment_started_under_an_older_key_is_stored_under_the_first(
    engine: Any,
    secondary_storage: Any,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    fake_provider: FakeProvider,
) -> None:
    """So dropping the older key cannot break an authenticator set up meanwhile."""
    storages = (
        engine,
        secondary_storage,
        accounts_storage,
        session_storage,
        fake_provider,
    )
    old = make_auth(*storages, requires_mfa=_everyone)
    new = make_auth(
        *storages, requires_mfa=_everyone, secret_keys=["new-key", "test-key"]
    )
    challenge = _paused(old)
    with app_for(old) as client:
        started = client.post("/mfa/totp/enroll", json={"challenge": challenge}).json()
    with app_for(new) as client:
        confirmed = client.post(
            "/mfa/totp/confirm",
            json={
                "challenge": challenge,
                "enrollment_id": started["enrollment_id"],
                "code": code_now(started["secret"]),
            },
        )
    assert confirmed.status_code == 201, confirmed.text

    rotated = make_auth(*storages, secret_keys=["new-key"])
    _, record = rotated.complete_mfa_token_login(
        _paused(rotated), code=code_now(started["secret"], 1)
    )
    assert record.mfa_method == "totp"
