from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Generator
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
import respx
from cross_web import HTTPRequest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from cross_auth import (
    AccountsStorage,
    Config,
    OAuthClient,
    OAuthServer,
    SecondaryStorage,
    SessionStorage,
    User,
    UserCanAuthenticate,
)
from cross_auth._auth_flow import AuthRequest, LinkCodeData
from cross_auth.fastapi import CrossAuth
from cross_auth.social_providers.oauth import OAuth2Provider

from ..conftest import MemoryAccountsStorage, SocialAccount
from ..conftest import User as MemoryUser


class FakeProvider(OAuth2Provider):
    """A minimal provider stand-in for router integration tests."""

    id = "fake"
    authorization_endpoint = "https://fake.example/oauth/authorize"
    token_endpoint = "https://fake.example/oauth/token"
    user_info_endpoint = "https://fake.example/user"
    scopes = ["email"]
    supports_pkce = True


@pytest.fixture
def fake_provider() -> FakeProvider:
    return FakeProvider(client_id="fake-client-id", client_secret="fake-secret")


def _bearer_user_resolver(
    accounts_storage: AccountsStorage,
) -> Callable[[HTTPRequest], User | None]:
    """Resolve a user from an `Authorization: Bearer <user_id>` header.

    Tests authenticate by sending `Authorization: Bearer test`, which refers to
    the seeded test user in `tests/conftest.py`.
    """

    def resolve(request: HTTPRequest) -> User | None:
        auth_header = request.headers.get("Authorization") or request.headers.get(
            "authorization"
        )
        if not auth_header or not auth_header.startswith("Bearer "):
            return None
        user_id = auth_header.removeprefix("Bearer ").strip()
        return accounts_storage.find_user_by_id(user_id)

    return resolve


APP_CLIENT = OAuthClient(
    client_id="app-client", redirect_uris=("http://client.example/cb",)
)
# Most router tests drive the OAuth server's /authorize, /token and /link flows.
APP_OAUTH_SERVER = OAuthServer(get_client={"app-client": APP_CLIENT}.get)
# The deprecated password grant is opt-in; tests that cover it use this server.
LEGACY_APP_OAUTH_SERVER = replace(APP_OAUTH_SERVER, password_grant=True)

# What the app client sends to a provider's /authorize.
AUTHZ_PARAMS = {
    "client_id": "app-client",
    "redirect_uri": "http://client.example/cb",
    "state": "client-csrf-state",
    "response_type": "code",
    "code_challenge": "client-challenge",
    "code_challenge_method": "S256",
}

# S256 challenge for the code verifier "test".
LINK_CODE_CHALLENGE = "n4bQgYhMfWWaL-qgxVrQFaO_TxsrC4Is0V1sFbDwCgg"
LINK_CODE_VERIFIER = "test"


def _build_auth(
    *,
    secondary_storage: SecondaryStorage,
    accounts_storage: AccountsStorage,
    session_storage: SessionStorage,
    providers: list[OAuth2Provider],
    config: Config | None = None,
    default_next_url: str = "/",
    normalize_email: Callable[[str], str] | None = None,
    oauth_server: OAuthServer | None = None,
    user_can_authenticate: UserCanAuthenticate | None = None,
) -> CrossAuth:
    if config is None:
        config = {"session": {"cookies": {"auth": True}}}
    return CrossAuth(
        providers=providers,
        secondary_storage=secondary_storage,
        accounts_storage=accounts_storage,
        session_storage=session_storage,
        config=config,
        default_next_url=default_next_url,
        get_user_from_request=_bearer_user_resolver(accounts_storage),
        normalize_email=normalize_email,
        oauth_server=oauth_server,
        user_can_authenticate=user_can_authenticate,
    )


@pytest.fixture
def auth(
    secondary_storage: SecondaryStorage,
    accounts_storage: AccountsStorage,
    session_storage: SessionStorage,
    fake_provider: FakeProvider,
) -> CrossAuth:
    return _build_auth(
        secondary_storage=secondary_storage,
        accounts_storage=accounts_storage,
        session_storage=session_storage,
        providers=[fake_provider],
        oauth_server=APP_OAUTH_SERVER,
    )


@pytest.fixture
def build_auth(
    secondary_storage: SecondaryStorage,
    accounts_storage: AccountsStorage,
    session_storage: SessionStorage,
    fake_provider: FakeProvider,
):
    def _make(**overrides: Any) -> CrossAuth:
        kwargs: dict[str, Any] = {
            "secondary_storage": secondary_storage,
            "accounts_storage": accounts_storage,
            "session_storage": session_storage,
            "providers": [fake_provider],
            "oauth_server": APP_OAUTH_SERVER,
            **overrides,
        }
        return _build_auth(**kwargs)

    return _make


@pytest.fixture
def client(auth: CrossAuth) -> Generator[TestClient, None, None]:
    app = FastAPI()
    app.include_router(auth.router)
    with TestClient(app, follow_redirects=False) as c:
        yield c


@pytest.fixture
def personal_account(accounts_storage):
    account = SocialAccount(
        id="personal-github",
        user_id="personal",
        provider="fake",
        provider_user_id="patrick91",
        access_token="personal-token",
        is_login_method=True,
    )
    accounts_storage.data["personal"] = MemoryUser(
        id="personal",
        email="personal@example.com",
        email_verified=True,
        hashed_password=None,
        social_accounts=[account],
    )
    return account


def client_for(auth: CrossAuth) -> TestClient:
    """A client of an app that serves only ``auth``'s routes."""
    app = FastAPI()
    app.include_router(auth.router)
    return TestClient(app, follow_redirects=False)


def auth_enabled_client(build_auth) -> TestClient:
    """A client of an app with account linking on."""
    return client_for(build_auth(config={"account_linking": {"enabled": True}}))


def linking_client(build_auth, accounts_storage, *, shared=True):
    """A client of an app that links accounts whose emails differ.

    ``shared`` turns shared connections on or off, in the storage too.
    """
    accounts_storage.shared_connections = shared
    auth = build_auth(
        config={
            "session": {"cookies": {"auth": True}},
            "account_linking": {
                "enabled": True,
                "allow_different_emails": True,
                "allow_shared_connections": shared,
            },
        }
    )
    return client_for(auth)


def all_social_accounts(accounts_storage: MemoryAccountsStorage) -> list[Any]:
    return [
        account
        for user in accounts_storage.data.values()
        for account in user.social_accounts
    ]


def add_other_user(accounts_storage: MemoryAccountsStorage) -> MemoryUser:
    other = MemoryUser(
        id="other",
        email="other@example.com",
        email_verified=True,
        hashed_password=None,
        social_accounts=[],
    )
    accounts_storage.data["other"] = other
    return other


def start_provider_auth(
    client: TestClient,
    path: str,
    params: dict[str, str] | None = None,
) -> tuple[httpx.Response, str]:
    """Send a request that kicks off a provider flow and return (response, state)."""
    resp = client.get(path, params=params)
    assert resp.status_code == 302, resp.text
    location = resp.headers["location"]
    qs = parse_qs(urlparse(location).query)
    return resp, qs["state"][0]


def load_auth_request(storage: SecondaryStorage, state: str) -> AuthRequest:
    raw = storage.get(f"oauth:authorization_request:v2:{state}")
    assert raw is not None, f"no auth request stored for state={state}"
    return AuthRequest.model_validate_json(raw)


def mock_token_and_userinfo(
    *,
    email: str | None = "alice@example.com",
    provider_user_id: str = "fake-user-1",
    email_verified: bool | None = True,
    name: str | None = None,
) -> None:
    """Register respx mocks for token + userinfo. Call inside @respx.mock context."""
    respx.post("https://fake.example/oauth/token").mock(
        return_value=httpx.Response(
            200,
            json={
                "access_token": "provider-access-token",
                "token_type": "Bearer",
                "scope": "email",
            },
        )
    )
    respx.get("https://fake.example/user").mock(
        return_value=httpx.Response(
            200,
            json={
                "id": provider_user_id,
                "email": email,
                "email_verified": email_verified,
                **({} if name is None else {"name": name}),
            },
        )
    )


def store_link_code(
    secondary_storage: SecondaryStorage,
    *,
    code: str = "link-code",
    user_id: str = "test",
    provider_code: str = "provider-code",
    expires_at: datetime | None = None,
) -> str:
    """Store a link code for ``user_id``, ready to finalize, and return it."""
    secondary_storage.set(
        f"oauth:link_request:v2:{code}",
        LinkCodeData(
            provider_id="fake",
            expires_at=expires_at
            or (datetime.now(tz=timezone.utc) + timedelta(minutes=10)),
            client_id="app-client",
            redirect_uri="http://client.example/cb",
            code_challenge=LINK_CODE_CHALLENGE,
            code_challenge_method="S256",
            user_id=user_id,
            provider_code=provider_code,
        ).model_dump_json(),
    )
    return code


def start_link(client: TestClient) -> str:
    """Start a link flow as the seeded test user and return its state."""
    resp = client.post(
        "/fake/link",
        headers={"Authorization": "Bearer test"},
        json={
            "redirect_uri": "http://client.example/cb",
            "code_challenge": LINK_CODE_CHALLENGE,
            "code_challenge_method": "S256",
            "client_id": "app-client",
        },
    )
    assert resp.status_code == 200, resp.text
    return parse_qs(urlparse(resp.json()["authorization_url"]).query)["state"][0]


def obtain_link_code(client: TestClient) -> str:
    """Run a link flow up to the provider callback and return its link code."""
    state = start_link(client)
    callback = client.get(
        "/fake/callback", params={"code": "provider-code", "state": state}
    )
    return parse_qs(urlparse(callback.headers["location"]).query)["link_code"][0]


def finalize_link(client: TestClient, link_code: str):
    return client.post(
        "/fake/finalize-link",
        headers={"Authorization": "Bearer test"},
        json={"link_code": link_code, "code_verifier": LINK_CODE_VERIFIER},
    )


def connect(client: TestClient):
    """Run a connect flow as the seeded test user and return the callback's response."""
    resp = client.get(
        "/fake/connect",
        params={"next": "/profile"},
        headers={"Authorization": "Bearer test"},
    )
    state = parse_qs(urlparse(resp.headers["location"]).query)["state"][0]
    return client.get(
        "/fake/callback",
        params={"code": "provider-code", "state": state},
        headers={"Authorization": "Bearer test"},
    )
