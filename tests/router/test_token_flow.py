"""Router-level tests for the token (OAuth client) flow: /{provider}/authorize."""

from __future__ import annotations

import logging
from urllib.parse import parse_qs, urlparse

import pytest
import respx
from fastapi.testclient import TestClient

from cross_auth import OAuthServer, SecondaryStorage
from cross_auth._auth_flow import logger as auth_flow_logger
from cross_auth._issuer import AuthorizationCodeGrantData
from cross_auth.social_providers.oauth import logger as oauth_provider_logger

from .conftest import (
    AUTHZ_PARAMS,
    load_auth_request,
    mock_token_and_userinfo,
    start_provider_auth,
)


def test_authorize_stores_client_params(
    client: TestClient, secondary_storage: SecondaryStorage
):
    _, state = start_provider_auth(client, "/fake/authorize", params=AUTHZ_PARAMS)
    req = load_auth_request(secondary_storage, state)
    assert req.flow == "token"
    assert req.client_id == "app-client"
    assert req.client_redirect_uri == "http://client.example/cb"
    assert req.client_state == "client-csrf-state"
    assert req.client_code_challenge == "client-challenge"
    assert req.client_code_challenge_method == "S256"


def test_authorize_rejects_missing_redirect_uri(client: TestClient):
    resp = client.get("/fake/authorize", params={"response_type": "code"})
    assert resp.status_code == 400
    assert resp.json()["error"] == "invalid_request"


def test_authorize_rejects_untrusted_redirect_uri(client: TestClient):
    params = {**AUTHZ_PARAMS, "redirect_uri": "http://evil.example/cb"}
    resp = client.get("/fake/authorize", params=params)
    assert resp.status_code == 400
    assert resp.json()["error"] == "invalid_redirect_uri"


def test_authorize_rejects_missing_code_challenge(client: TestClient):
    params = {**AUTHZ_PARAMS}
    params.pop("code_challenge")
    resp = client.get("/fake/authorize", params=params)
    assert resp.status_code == 302
    location = resp.headers["location"]
    assert "error=invalid_request" in location
    assert "state=client-csrf-state" in location


def test_authorize_rejects_unsupported_challenge_method(client: TestClient):
    params = {**AUTHZ_PARAMS, "code_challenge_method": "plain"}
    resp = client.get("/fake/authorize", params=params)
    assert resp.status_code == 302
    assert "error=invalid_request" in resp.headers["location"]


@respx.mock
def test_token_callback_mints_authorization_code_and_redirects(
    client: TestClient, secondary_storage: SecondaryStorage
):
    mock_token_and_userinfo(email="bob@example.com", provider_user_id="bob-1")

    _, state = start_provider_auth(client, "/fake/authorize", params=AUTHZ_PARAMS)

    resp = client.get(
        "/fake/callback", params={"code": "provider-code", "state": state}
    )
    assert resp.status_code == 302

    location = resp.headers["location"]
    parsed = urlparse(location)
    assert (
        f"{parsed.scheme}://{parsed.netloc}{parsed.path}" == "http://client.example/cb"
    )

    qs = parse_qs(parsed.query)
    assert qs["state"] == ["client-csrf-state"]
    code = qs["code"][0]

    stored = secondary_storage.get(f"oauth:code:{code}")
    assert stored is not None
    grant = AuthorizationCodeGrantData.model_validate_json(stored)
    assert grant.client_id == "app-client"
    assert grant.redirect_uri == "http://client.example/cb"
    assert grant.code_challenge == "client-challenge"


@respx.mock
def test_token_callback_reports_provider_error_to_client(client: TestClient, caplog):
    _, state = start_provider_auth(client, "/fake/authorize", params=AUTHZ_PARAMS)

    # Simulate the provider bouncing us back with an error.
    mock_token_and_userinfo()  # not used, but keeps respx happy
    with caplog.at_level(logging.INFO, logger=auth_flow_logger.name):
        resp = client.get(
            "/fake/callback", params={"error": "access_denied", "state": state}
        )

    assert resp.status_code == 302
    location = urlparse(resp.headers["location"])
    assert (
        f"{location.scheme}://{location.netloc}{location.path}"
        == "http://client.example/cb"
    )
    qs = parse_qs(location.query)
    assert qs["error"] == ["access_denied"]
    assert qs["error_description"] == ["Authorization failed: access_denied"]
    assert qs["state"] == ["client-csrf-state"]

    flow_records = [r for r in caplog.records if r.name == auth_flow_logger.name]
    assert len(flow_records) == 1
    assert flow_records[0].levelno == logging.INFO
    assert flow_records[0].getMessage() == "OAuth error: access_denied"


@respx.mock
def test_token_callback_reports_expired_provider_code_to_client(
    client: TestClient, caplog
):
    respx.post("https://fake.example/oauth/token").mock(
        return_value=respx.MockResponse(
            200,
            json={
                "error": "bad_verification_code",
                "error_description": "The code passed is incorrect or expired.",
            },
        )
    )
    _, state = start_provider_auth(client, "/fake/authorize", params=AUTHZ_PARAMS)

    with caplog.at_level(logging.INFO, logger=oauth_provider_logger.name):
        resp = client.get(
            "/fake/callback", params={"code": "expired-code", "state": state}
        )

    assert resp.status_code == 302
    location = urlparse(resp.headers["location"])
    qs = parse_qs(location.query)
    assert qs["error"] == ["bad_verification_code"]
    assert qs["error_description"] == ["The code passed is incorrect or expired."]
    assert qs["state"] == ["client-csrf-state"]

    provider_records = [
        record for record in caplog.records if record.name == oauth_provider_logger.name
    ]
    assert len(provider_records) == 1
    assert provider_records[0].levelno == logging.INFO
    assert provider_records[0].__dict__["oauth_provider"] == "fake"
    assert provider_records[0].__dict__["oauth_error"] == "bad_verification_code"
    assert (
        provider_records[0].getMessage()
        == "Token exchange rejected by provider: bad_verification_code"
    )


@respx.mock
def test_token_callback_logs_unexpected_provider_error(client: TestClient, caplog):
    _, state = start_provider_auth(client, "/fake/authorize", params=AUTHZ_PARAMS)

    mock_token_and_userinfo()  # not used, but keeps respx happy
    with caplog.at_level(logging.ERROR, logger=auth_flow_logger.name):
        resp = client.get(
            "/fake/callback", params={"error": "invalid_request", "state": state}
        )

    assert resp.status_code == 302
    assert "error=invalid_request" in resp.headers["location"]
    assert len(caplog.records) == 1
    assert caplog.records[0].name == auth_flow_logger.name
    assert caplog.records[0].levelno == logging.ERROR
    assert caplog.records[0].getMessage() == "OAuth error: invalid_request"


@pytest.mark.parametrize("state", [None, "never-seen"])
def test_callback_without_stored_request_logs_error_at_info(
    client: TestClient, caplog, state: str | None
):
    # Anyone can send this callback, so its error is not worth an error log.
    params = {"error": "invalid_request"}
    if state is not None:
        params["state"] = state

    with caplog.at_level(logging.INFO, logger=auth_flow_logger.name):
        resp = client.get("/fake/callback", params=params)

    assert resp.status_code == 302
    qs = parse_qs(urlparse(resp.headers["location"]).query)
    assert qs["error"] == ["invalid_request"]
    assert qs["error_description"] == ["Authorization failed: invalid_request"]
    flow_records = [r for r in caplog.records if r.name == auth_flow_logger.name]
    assert [(r.levelno, r.getMessage()) for r in flow_records] == [
        (logging.INFO, "OAuth error: invalid_request")
    ]


@respx.mock
def test_token_callback_no_code_redirects_client_with_error(
    client: TestClient,
):
    _, state = start_provider_auth(client, "/fake/authorize", params=AUTHZ_PARAMS)
    resp = client.get("/fake/callback", params={"state": state})
    # Missing code → client redirect with error_description, preserving state
    assert resp.status_code == 302
    location = resp.headers["location"]
    assert location.startswith("http://client.example/cb")
    assert "error=server_error" in location
    assert "state=client-csrf-state" in location


@respx.mock
def test_token_flow_account_not_linked_when_email_conflicts(
    client: TestClient, accounts_storage
):
    # A user with this email exists (seeded as "test@example.com"); since
    # account_linking is disabled in config, we should get account_not_linked.
    mock_token_and_userinfo(
        email="test@example.com", provider_user_id="new-provider-id"
    )

    _, state = start_provider_auth(client, "/fake/authorize", params=AUTHZ_PARAMS)
    resp = client.get(
        "/fake/callback", params={"code": "provider-code", "state": state}
    )
    assert resp.status_code == 302
    assert "error=account_not_linked" in resp.headers["location"]


@pytest.mark.parametrize("provider_error", [None, "access_denied"])
def test_pending_callback_cannot_redirect_after_registration_is_removed(
    auth, client, provider_error
):
    _, state = start_provider_auth(client, "/fake/authorize", params=AUTHZ_PARAMS)
    auth.router.context.oauth_server = OAuthServer()
    params = {"state": state, "code": "provider-code"}
    if provider_error:
        params["error"] = provider_error

    response = client.get("/fake/callback", params=params)

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_redirect_uri"
    assert "location" not in response.headers
