"""The device grant's device side through ``CrossAuth``'s methods.

An application that serves the device's endpoints itself calls
``start_device_authorization`` and ``redeem_device_code``. The one here takes
JSON at paths of its own and answers in a shape of its own. Tests that take
``endpoints`` run twice, once against Cross Auth's routes and once against the
application's, and expect the same of both.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from datetime import timedelta
from typing import Any

import httpx
import pytest
import time_machine
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
from pydantic import BaseModel

from cross_auth import (
    DeviceAuthorization,
    DeviceAuthorizationResponse,
    OAuthServer,
    TokenIssueRequest,
    TokenResponse,
)
from cross_auth._issuer import DeviceCodeGrantRequest
from cross_auth.exceptions import CrossAuthException, DeviceCodeError
from cross_auth.fastapi import CrossAuth
from cross_auth.hooks import (
    AfterDeviceCodeEvent,
    AfterLoginEvent,
    AfterTokenDeviceCodeEvent,
    BeforeDeviceCodeEvent,
    BeforeLoginEvent,
    BeforeTokenDeviceCodeEvent,
)

from ..conftest import MemoryAccountsStorage, MemorySessionStorage
from .test_device_grant import (
    CLIENTS,
    DEVICE_IP,
    DEVICE_USER_AGENT,
    GRANT_TYPE,
    NOW,
    USER_CODE,
    VERIFICATION_URI,
    InterleavingStorage,
    device_sessions,
    make_auth,
    wait,
)


class CliLogin(BaseModel):
    client: str = ""
    scope: str | None = None


class CliPoll(BaseModel):
    client: str = "cli"
    polling_code: str


def make_app(auth: CrossAuth) -> FastAPI:
    """Cross Auth's routes next to an application's own device endpoints."""
    app = FastAPI()
    app.include_router(auth.router)

    def problem(error: CrossAuthException) -> JSONResponse:
        return JSONResponse(
            {"problem": error.error, "detail": error.error_description},
            status_code=409,
        )

    @app.post("/cli/login")
    def cli_login(request: Request, body: CliLogin) -> Any:
        try:
            started = auth.start_device_authorization(
                request, client_id=body.client, scope=body.scope
            )
        except CrossAuthException as error:
            return problem(error)
        return {
            "polling_code": started.device_code,
            "code": started.user_code,
            "url": started.verification_uri,
            "url_with_code": started.verification_uri_complete,
            "ttl": started.expires_in,
            "poll_every": started.interval,
        }

    @app.post("/cli/login/token")
    def cli_token(request: Request, body: CliPoll) -> Any:
        try:
            token = auth.redeem_device_code(
                request, client_id=body.client, device_code=body.polling_code
            )
        except CrossAuthException as error:
            return problem(error)
        return {"token": token.access_token, "ttl": token.expires_in}

    return app


@dataclass(frozen=True)
class Answer:
    """What either pair of endpoints answered, under RFC 8628's names."""

    error: str | None = None
    description: str | None = None
    fields: dict[str, Any] = field(default_factory=dict)


class Routes:
    """Cross Auth's ``POST /device/code`` and ``POST /token``."""

    def start(
        self,
        device: TestClient,
        *,
        client_id: str = "cli",
        scope: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> Answer:
        form = {"client_id": client_id}
        if scope is not None:
            form["scope"] = scope
        return self._answer(device.post("/device/code", data=form, headers=headers))

    def poll(
        self, device: TestClient, device_code: str, *, client_id: str = "cli"
    ) -> Answer:
        return self._answer(
            device.post(
                "/token",
                data={
                    "grant_type": GRANT_TYPE,
                    "client_id": client_id,
                    "device_code": device_code,
                },
            )
        )

    @staticmethod
    def _answer(response: httpx.Response) -> Answer:
        body = response.json()
        if response.status_code == 200:
            return Answer(fields=body)
        assert response.status_code == 400, response.text
        return Answer(error=body["error"], description=body.get("error_description"))


class OwnEndpoints:
    """The application's ``POST /cli/login`` and ``POST /cli/login/token``."""

    def start(
        self,
        device: TestClient,
        *,
        client_id: str = "cli",
        scope: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> Answer:
        response = device.post(
            "/cli/login", json={"client": client_id, "scope": scope}, headers=headers
        )
        body = response.json()
        if response.status_code != 200:
            return self._problem(response)
        return Answer(
            fields={
                "device_code": body["polling_code"],
                "user_code": body["code"],
                "verification_uri": body["url"],
                "verification_uri_complete": body["url_with_code"],
                "expires_in": body["ttl"],
                "interval": body["poll_every"],
            }
        )

    def poll(
        self, device: TestClient, device_code: str, *, client_id: str = "cli"
    ) -> Answer:
        response = device.post(
            "/cli/login/token",
            json={"client": client_id, "polling_code": device_code},
        )
        if response.status_code != 200:
            return self._problem(response)
        body = response.json()
        return Answer(fields={"access_token": body["token"], "expires_in": body["ttl"]})

    @staticmethod
    def _problem(response: httpx.Response) -> Answer:
        assert response.status_code == 409, response.text
        body = response.json()
        return Answer(error=body["problem"], description=body["detail"])


Endpoints = Routes | OwnEndpoints
ROUTES = Routes()
OWN = OwnEndpoints()


@pytest.fixture(params=[ROUTES, OWN], ids=["routes", "methods"])
def endpoints(request: pytest.FixtureRequest) -> Endpoints:
    return request.param


@pytest.fixture(autouse=True)
def clock() -> Iterator[time_machine.Traveller]:
    with time_machine.travel(NOW, tick=False) as traveller:
        yield traveller


@pytest.fixture
def secondary_storage() -> InterleavingStorage:
    return InterleavingStorage()


@pytest.fixture
def auth(
    secondary_storage: InterleavingStorage,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
) -> CrossAuth:
    return make_auth(secondary_storage, accounts_storage, session_storage)


def device_client(auth: CrossAuth) -> TestClient:
    """The CLI: its own address and user agent, and no cookies."""
    return TestClient(
        make_app(auth),
        client=(DEVICE_IP, 50000),
        headers={"User-Agent": DEVICE_USER_AGENT},
    )


@pytest.fixture
def device(auth: CrossAuth) -> TestClient:
    return device_client(auth)


def device_request(**headers: str) -> Request:
    """The device's request, as an endpoint of the application receives it."""
    sent = {"user-agent": DEVICE_USER_AGENT, **headers}
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/cli/login",
            "query_string": b"",
            "headers": [
                (name.encode(), value.encode()) for name, value in sent.items()
            ],
            "client": (DEVICE_IP, 50000),
        }
    )


def approved(auth: CrossAuth, endpoints: Endpoints, device: TestClient) -> str:
    """Start a request the test user approves; return its device code."""
    codes = endpoints.start(device).fields
    assert auth.approve_device_authorization(
        codes["user_code"], user_id="test", session_id=None
    )
    return codes["device_code"]


def outcome(answer: Answer) -> tuple[str | None, str | None]:
    return answer.error, answer.description


# Starting a request


def test_both_start_a_request_and_answer_with_its_codes(
    endpoints: Endpoints, auth: CrossAuth, device: TestClient
) -> None:
    started = endpoints.start(device, scope="deploy")

    assert started.error is None
    codes = started.fields
    assert USER_CODE.fullmatch(codes["user_code"])
    assert len(codes["device_code"]) >= 43
    assert codes == {
        "device_code": codes["device_code"],
        "user_code": codes["user_code"],
        "verification_uri": VERIFICATION_URI,
        "verification_uri_complete": (
            f"{VERIFICATION_URI}?user_code={codes['user_code']}"
        ),
        "expires_in": 900,
        "interval": 5,
    }
    # The stored request describes the device, whichever endpoint it called.
    assert auth.get_device_authorization(codes["user_code"]) == DeviceAuthorization(
        client_id="cli",
        client_name="Example CLI",
        scope="deploy",
        ip=DEVICE_IP,
        user_agent=DEVICE_USER_AGENT,
        metadata={},
        created_at=NOW,
        expires_at=NOW + timedelta(seconds=900),
    )


def test_the_method_returns_the_routes_response_model(auth: CrossAuth) -> None:
    started = auth.start_device_authorization(device_request(), client_id="cli")

    assert isinstance(started, DeviceAuthorizationResponse)
    # Neither code is in the repr, so logging the answer logs no credential.
    assert started.device_code not in repr(started)
    assert started.user_code not in repr(started)


@pytest.mark.parametrize(
    ("client_id", "refusal"),
    [
        ("", ("invalid_request", "client_id is required")),
        ("unknown", ("invalid_client", "Unknown client")),
    ],
)
def test_both_refuse_a_request_without_a_registered_client(
    endpoints: Endpoints,
    device: TestClient,
    secondary_storage: InterleavingStorage,
    client_id: str,
    refusal: tuple[str, str],
) -> None:
    answer = endpoints.start(device, client_id=client_id)

    assert outcome(answer) == refusal
    assert secondary_storage.data == {}


def test_both_treat_an_empty_scope_as_none(
    endpoints: Endpoints, auth: CrossAuth, device: TestClient
) -> None:
    codes = endpoints.start(device, scope="").fields

    pending = auth.get_device_authorization(codes["user_code"])
    assert pending is not None
    assert pending.scope is None


def test_both_run_the_code_hooks_with_the_devices_request(
    endpoints: Endpoints, auth: CrossAuth, device: TestClient
) -> None:
    before: list[BeforeDeviceCodeEvent] = []
    after: list[AfterDeviceCodeEvent] = []

    @auth.before("device.code")
    def tag(event: BeforeDeviceCodeEvent) -> BeforeDeviceCodeEvent:
        before.append(event)
        return replace(event, metadata={"tool": event.request.headers.get("x-tool")})

    auth.after("device.code")(after.append)

    codes = endpoints.start(device, scope="deploy", headers={"X-Tool": "deploy"}).fields

    [asked] = before
    assert (asked.client_id, asked.scope) == ("cli", "deploy")
    assert asked.request.headers["user-agent"] == DEVICE_USER_AGENT
    assert asked.request.client_host == DEVICE_IP
    [stored] = after
    assert stored.device_authorization.metadata == {"tool": "deploy"}
    assert stored.device_authorization == auth.get_device_authorization(
        codes["user_code"]
    )


def test_both_answer_with_the_refusal_of_a_code_hook(
    endpoints: Endpoints,
    auth: CrossAuth,
    device: TestClient,
    secondary_storage: InterleavingStorage,
) -> None:
    @auth.before("device.code")
    def refuse(event: BeforeDeviceCodeEvent) -> None:
        raise CrossAuthException("unauthorized_client", "Not for this client")

    answer = endpoints.start(device)

    assert outcome(answer) == ("unauthorized_client", "Not for this client")
    assert secondary_storage.data == {}


def test_the_method_raises_the_refusal_a_code_hook_raised(
    auth: CrossAuth, secondary_storage: InterleavingStorage
) -> None:
    refusal = CrossAuthException("unauthorized_client", "Not for this client", 403)

    @auth.before("device.code")
    def refuse(event: BeforeDeviceCodeEvent) -> None:
        raise refusal

    with pytest.raises(CrossAuthException) as raised:
        auth.start_device_authorization(device_request(), client_id="cli")

    assert raised.value is refusal
    assert secondary_storage.data == {}


def test_a_failing_code_after_hook_propagates_from_the_route_and_the_method(
    auth: CrossAuth, device: TestClient, secondary_storage: InterleavingStorage
) -> None:
    @auth.after("device.code")
    def fail(event: AfterDeviceCodeEvent) -> None:
        raise CrossAuthException("server_error", "after hook failure")

    # Not answered as a refusal: the request is stored by then.
    with pytest.raises(CrossAuthException, match="server_error"):
        ROUTES.start(device)
    with pytest.raises(CrossAuthException, match="server_error"):
        auth.start_device_authorization(device_request(), client_id="cli")

    requests = [
        key
        for key in secondary_storage.device_entries()
        if key.startswith("oauth:device:request:")
    ]
    assert len(requests) == 2


# Redeeming a device code


def test_both_sign_the_device_in_once(
    endpoints: Endpoints,
    auth: CrossAuth,
    device: TestClient,
    session_storage: MemorySessionStorage,
    secondary_storage: InterleavingStorage,
    clock: time_machine.Traveller,
) -> None:
    device_code = approved(auth, endpoints, device)

    answer = endpoints.poll(device, device_code)

    assert answer.error is None
    assert answer.fields["expires_in"] == 86400
    authenticated = auth.authenticate_session_token(answer.fields["access_token"])
    assert authenticated is not None
    assert authenticated.user.id == "test"
    # The session describes the device, as other bearer logins do.
    record = authenticated.session
    assert record.login_method == "device"
    assert record.client_id == "cli"
    assert record.client_name == "Example CLI"
    assert record.user_agent == DEVICE_USER_AGENT
    assert record.ip == DEVICE_IP
    # One approval, one session: the request ended with the poll that got it.
    wait(clock)
    assert outcome(endpoints.poll(device, device_code)) == (
        "expired_token",
        "The device code has expired",
    )
    assert device_sessions(session_storage) == [record]
    assert secondary_storage.device_entries() == {}


def test_the_method_returns_the_token_as_the_route_sends_it(
    auth: CrossAuth, device: TestClient
) -> None:
    device_code = approved(auth, OWN, device)

    token = auth.redeem_device_code(
        device_request(), client_id="cli", device_code=device_code
    )

    assert isinstance(token, TokenResponse)
    assert (token.token_type, token.expires_in, token.scope) == ("Bearer", 86400, "")
    assert auth.authenticate_session_token(token.access_token) is not None
    assert token.access_token not in repr(token)


@pytest.mark.parametrize(
    ("starts", "polls"), [(ROUTES, OWN), (OWN, ROUTES)], ids=["route", "method"]
)
def test_a_request_started_at_one_is_redeemed_at_the_other(
    auth: CrossAuth,
    device: TestClient,
    session_storage: MemorySessionStorage,
    starts: Endpoints,
    polls: Endpoints,
) -> None:
    device_code = approved(auth, starts, device)

    answer = polls.poll(device, device_code)

    assert answer.error is None
    assert len(device_sessions(session_storage)) == 1


def test_both_answer_pending_until_the_user_decides(
    endpoints: Endpoints, device: TestClient, session_storage: MemorySessionStorage
) -> None:
    codes = endpoints.start(device).fields

    answer = endpoints.poll(device, codes["device_code"])

    assert outcome(answer) == (
        "authorization_pending",
        "The user has not approved the request yet",
    )
    assert session_storage.records == {}


def test_both_slow_down_a_device_that_polls_too_soon(
    endpoints: Endpoints,
    auth: CrossAuth,
    device: TestClient,
    session_storage: MemorySessionStorage,
    clock: time_machine.Traveller,
) -> None:
    codes = endpoints.start(device).fields
    # The first poll may come at once.
    assert endpoints.poll(device, codes["device_code"]).error == (
        "authorization_pending"
    )
    assert auth.approve_device_authorization(
        codes["user_code"], user_id="test", session_id=None
    )

    wait(clock, 4)
    answer = endpoints.poll(device, codes["device_code"])

    assert outcome(answer) == ("slow_down", "Wait 10 seconds between polls")
    # It did not consume the approval, and the interval is now 10 seconds.
    assert device_sessions(session_storage) == []
    wait(clock, 9)
    assert outcome(endpoints.poll(device, codes["device_code"])) == (
        "slow_down",
        "Wait 15 seconds between polls",
    )
    wait(clock, 15)
    assert endpoints.poll(device, codes["device_code"]).error is None


def test_both_end_a_denied_request(
    endpoints: Endpoints,
    auth: CrossAuth,
    device: TestClient,
    session_storage: MemorySessionStorage,
    clock: time_machine.Traveller,
) -> None:
    codes = endpoints.start(device).fields
    assert auth.deny_device_authorization(codes["user_code"])

    answer = endpoints.poll(device, codes["device_code"])

    assert outcome(answer) == ("access_denied", "The user denied the request")
    wait(clock)
    assert endpoints.poll(device, codes["device_code"]).error == "expired_token"
    assert device_sessions(session_storage) == []


def test_both_end_an_approval_whose_session_was_revoked(
    endpoints: Endpoints,
    auth: CrossAuth,
    device: TestClient,
    session_storage: MemorySessionStorage,
) -> None:
    codes = endpoints.start(device).fields
    approving = auth.issue_session_token("test")[1]
    assert auth.approve_device_authorization(
        codes["user_code"], user_id="test", session_id=approving.id
    )
    auth.revoke_all_sessions(user_id="test")

    answer = endpoints.poll(device, codes["device_code"])

    assert outcome(answer) == (
        "access_denied",
        "The session that approved the request has ended",
    )
    assert device_sessions(session_storage) == []


def test_both_answer_expired_token_for_an_expired_or_unknown_code(
    endpoints: Endpoints, device: TestClient, clock: time_machine.Traveller
) -> None:
    codes = endpoints.start(device).fields

    assert endpoints.poll(device, "not-a-device-code").error == "expired_token"
    clock.shift(timedelta(seconds=900))
    assert outcome(endpoints.poll(device, codes["device_code"])) == (
        "expired_token",
        "The device code has expired",
    )


def test_both_keep_a_device_code_to_its_client(
    endpoints: Endpoints,
    auth: CrossAuth,
    device: TestClient,
    clock: time_machine.Traveller,
) -> None:
    device_code = approved(auth, endpoints, device)

    other = endpoints.poll(device, device_code, client_id="other-cli")
    unknown = endpoints.poll(device, device_code, client_id="unknown")

    assert outcome(other) == (
        "invalid_grant",
        "The device code was issued to another client",
    )
    assert outcome(unknown) == ("invalid_client", "Unknown client")
    # Neither attempt consumed the approval.
    wait(clock)
    assert endpoints.poll(device, device_code).error is None


def test_both_run_the_grant_hooks_around_the_login(
    endpoints: Endpoints,
    auth: CrossAuth,
    device: TestClient,
    clock: time_machine.Traveller,
) -> None:
    trace: list[str] = []
    before: list[BeforeTokenDeviceCodeEvent] = []
    after: list[AfterTokenDeviceCodeEvent] = []
    logins: list[BeforeLoginEvent] = []

    @auth.before("token.device_code")
    def before_grant(event: BeforeTokenDeviceCodeEvent) -> None:
        trace.append("before:token.device_code")
        before.append(event)

    @auth.before("login")
    def before_login(event: BeforeLoginEvent) -> None:
        trace.append("before:login")
        logins.append(event)

    @auth.after("login")
    def after_login(event: AfterLoginEvent) -> None:
        trace.append("after:login")

    @auth.after("token.device_code")
    def after_grant(event: AfterTokenDeviceCodeEvent) -> None:
        trace.append("after:token.device_code")
        after.append(event)

    codes = endpoints.start(device, scope="deploy").fields
    assert auth.approve_device_authorization(
        codes["user_code"], user_id="test", session_id=None
    )
    wait(clock)
    answer = endpoints.poll(device, codes["device_code"])

    assert trace == [
        "before:token.device_code",
        "before:login",
        "after:login",
        "after:token.device_code",
    ]
    assert before == [
        BeforeTokenDeviceCodeEvent(client_id="cli", user_id="test", scope="deploy")
    ]
    [login] = logins
    assert login.credential == "bearer"
    assert login.login_method == "device"
    assert login.metadata == {
        "client_id": "cli",
        "client_name": "Example CLI",
        "user_agent": DEVICE_USER_AGENT,
        "ip": DEVICE_IP,
    }
    [event] = after
    assert event.request == DeviceCodeGrantRequest(
        grant_type=GRANT_TYPE, client_id="cli", device_code=codes["device_code"]
    )
    assert event.user_id == "test"
    assert event.device_authorization.scope == "deploy"
    assert event.token_response.access_token == answer.fields["access_token"]
    assert codes["device_code"] not in repr(event)


def test_both_end_the_request_when_a_grant_hook_refuses(
    endpoints: Endpoints,
    auth: CrossAuth,
    device: TestClient,
    session_storage: MemorySessionStorage,
    clock: time_machine.Traveller,
) -> None:
    @auth.before("token.device_code")
    def refuse(event: BeforeTokenDeviceCodeEvent) -> None:
        raise CrossAuthException("invalid_scope", "Deploy access is not enabled")

    device_code = approved(auth, endpoints, device)

    answer = endpoints.poll(device, device_code)

    assert outcome(answer) == ("invalid_scope", "Deploy access is not enabled")
    assert session_storage.records == {}
    wait(clock)
    assert endpoints.poll(device, device_code).error == "expired_token"


def test_both_call_a_token_issuer_with_the_devices_request(
    endpoints: Endpoints,
    secondary_storage: InterleavingStorage,
    accounts_storage: MemoryAccountsStorage,
) -> None:
    requests: list[TokenIssueRequest] = []

    def issue(request: TokenIssueRequest) -> tuple[str, int]:
        requests.append(request)
        return "minted", 600

    auth = make_auth(
        secondary_storage,
        accounts_storage,
        None,
        oauth_server_options={"token_issuer": issue},
    )
    device = device_client(auth)
    codes = endpoints.start(device, scope="deploy").fields
    assert auth.approve_device_authorization(
        codes["user_code"], user_id="test", session_id=None
    )

    answer = endpoints.poll(device, codes["device_code"])

    assert answer.fields["access_token"] == "minted"
    assert answer.fields["expires_in"] == 600
    [request] = requests
    assert request.grant_type == "device_code"
    assert request.login_method == "device"
    assert request.user_id == "test"
    assert request.client_id == "cli"
    assert request.scope == "deploy"
    assert request.http_request.headers["user-agent"] == DEVICE_USER_AGENT
    assert request.http_request.client_host == DEVICE_IP


# user_can_authenticate, asked again at the poll

# Not the generic refusal, so an answer shows whose error it has.
SUSPENDED = CrossAuthException("account_suspended", "Account suspended", 423)


@pytest.mark.parametrize(
    ("refuse", "refusal"),
    [
        (False, ("access_denied", "Sign-in is not allowed")),
        (SUSPENDED, ("account_suspended", "Account suspended")),
    ],
    ids=["false", "own error"],
)
def test_both_refuse_a_user_who_may_no_longer_sign_in(
    endpoints: Endpoints,
    secondary_storage: InterleavingStorage,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    clock: time_machine.Traveller,
    refuse: bool | CrossAuthException,
    refusal: tuple[str, str],
) -> None:
    refused: set[str] = set()
    auth = make_auth(
        secondary_storage,
        accounts_storage,
        session_storage,
        user_can_authenticate=lambda user: refuse if user.id in refused else True,
    )
    device = device_client(auth)
    device_code = approved(auth, endpoints, device)
    refused.add("test")

    answer = endpoints.poll(device, device_code)

    assert outcome(answer) == refusal
    assert session_storage.records == {}
    wait(clock)
    assert endpoints.poll(device, device_code).error == "expired_token"


# What the method raises


def redeem(
    auth: CrossAuth, device_code: str, *, client_id: str = "cli"
) -> TokenResponse:
    return auth.redeem_device_code(
        device_request(), client_id=client_id, device_code=device_code
    )


def test_the_method_raises_the_grants_own_answers_as_device_code_errors(
    auth: CrossAuth, clock: time_machine.Traveller
) -> None:
    started = auth.start_device_authorization(device_request(), client_id="cli")
    raised: list[DeviceCodeError] = []

    def poll(*, client_id: str = "cli") -> None:
        with pytest.raises(DeviceCodeError) as error:
            redeem(auth, started.device_code, client_id=client_id)
        raised.append(error.value)

    poll()
    poll()
    poll(client_id="other-cli")
    poll(client_id="unknown")
    assert auth.deny_device_authorization(started.user_code)
    wait(clock, 60)
    poll()
    wait(clock, 60)
    poll()

    assert [(error.error, error.error_description) for error in raised] == [
        ("authorization_pending", "The user has not approved the request yet"),
        ("slow_down", "Wait 10 seconds between polls"),
        ("invalid_grant", "The device code was issued to another client"),
        ("invalid_client", "Unknown client"),
        ("access_denied", "The user denied the request"),
        ("expired_token", "The device code has expired"),
    ]
    # OAuth token errors, and CrossAuthExceptions like every other refusal.
    assert {error.status_code for error in raised} == {400}
    assert all(isinstance(error, CrossAuthException) for error in raised)


def test_the_method_raises_a_rules_own_refusal_as_it_is(
    secondary_storage: InterleavingStorage,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
    clock: time_machine.Traveller,
) -> None:
    refused: set[str] = set()
    auth = make_auth(
        secondary_storage,
        accounts_storage,
        session_storage,
        user_can_authenticate=lambda user: SUSPENDED if user.id in refused else True,
    )
    started = auth.start_device_authorization(device_request(), client_id="cli")
    assert auth.approve_device_authorization(
        started.user_code, user_id="test", session_id=None
    )
    refused.add("test")

    with pytest.raises(CrossAuthException) as raised:
        redeem(auth, started.device_code)

    # The application's own error, status and all, not one of the grant's.
    assert raised.value is SUSPENDED
    assert session_storage.records == {}
    wait(clock)
    with pytest.raises(DeviceCodeError, match="expired_token"):
        redeem(auth, started.device_code)


def test_the_method_raises_the_refusal_a_grant_hook_raised(
    auth: CrossAuth, session_storage: MemorySessionStorage
) -> None:
    refusal = CrossAuthException("invalid_scope", "Deploy access is not enabled", 403)

    @auth.before("token.device_code")
    def refuse(event: BeforeTokenDeviceCodeEvent) -> None:
        raise refusal

    started = auth.start_device_authorization(device_request(), client_id="cli")
    assert auth.approve_device_authorization(
        started.user_code, user_id="test", session_id=None
    )

    with pytest.raises(CrossAuthException) as raised:
        redeem(auth, started.device_code)

    assert raised.value is refusal
    assert session_storage.records == {}


def test_a_failing_grant_after_hook_propagates_from_the_route_and_the_method(
    auth: CrossAuth, device: TestClient, session_storage: MemorySessionStorage
) -> None:
    @auth.after("token.device_code")
    def fail(event: AfterTokenDeviceCodeEvent) -> None:
        raise CrossAuthException("server_error", "after hook failure")

    through_route = approved(auth, ROUTES, device)
    through_method = approved(auth, OWN, device)

    # Not answered as a refusal: the token is issued by then.
    with pytest.raises(CrossAuthException, match="server_error"):
        ROUTES.poll(device, through_route)
    with pytest.raises(CrossAuthException, match="server_error"):
        redeem(auth, through_method)

    assert len(device_sessions(session_storage)) == 2


def test_the_methods_need_the_device_grant(
    secondary_storage: InterleavingStorage,
    accounts_storage: MemoryAccountsStorage,
    session_storage: MemorySessionStorage,
) -> None:
    auth = CrossAuth(
        providers=[],
        secondary_storage=secondary_storage,
        accounts_storage=accounts_storage,
        session_storage=session_storage,
        oauth_server=OAuthServer(get_client=CLIENTS.get),
    )

    with pytest.raises(RuntimeError, match="device grant is not enabled"):
        auth.start_device_authorization(device_request(), client_id="cli")
    with pytest.raises(RuntimeError, match="device grant is not enabled"):
        redeem(auth, "any-device-code")

    assert secondary_storage.data == {}
