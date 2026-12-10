import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, ClassVar, NotRequired, TypedDict
from urllib.parse import urlencode

import httpx
from cross_web import HTTPRequest, Response
from pydantic import BaseModel, Field, TypeAdapter, ValidationError


from .._context import Context
from ..exceptions import CrossAuthException
from ..models.oauth_token_response import (
    TokenErrorResponse,
    TokenResponse,
)

if TYPE_CHECKING:
    from cross_auth._authorization import AuthRequest, LinkCodeData

logger = logging.getLogger(__name__)

DEFAULT_TOKEN_EXCHANGE_TIMEOUT = 10.0
RECOVERABLE_TOKEN_EXCHANGE_ERRORS = {"bad_verification_code"}
_TOKEN_RESPONSE_ADAPTER = TypeAdapter(TokenResponse | TokenErrorResponse)
_TOKEN_ERROR_LOCATION_PARTS = frozenset(
    (
        "TokenResponse",
        "TokenErrorResponse",
        *TokenResponse.model_fields,
        *TokenErrorResponse.model_fields,
    )
)


def _describe_validation_error(error: ValidationError) -> str:
    """Name known token fields and error types, never provider-supplied keys.

    Validation locations can contain extra-field names and dictionary keys
    from a token response, so they are secret-bearing just like input values.
    """
    descriptions = []
    for detail in error.errors(
        include_url=False, include_context=False, include_input=False
    ):
        location = ".".join(
            part
            for part in detail["loc"]
            if isinstance(part, str) and part in _TOKEN_ERROR_LOCATION_PARTS
        )
        descriptions.append(
            f"{location}={detail['type']}" if location else detail["type"]
        )

    return ", ".join(descriptions)


class UserInfo(TypedDict, total=True):
    email: str | None
    id: str | int
    email_verified: bool | None
    name: NotRequired[str | None]


@dataclass(frozen=True)
class ValidatedUserInfo:
    email: str | None
    provider_user_id: str
    email_verified: bool | None


class TokenExchangeParams(TypedDict, total=False):
    grant_type: str
    code: str
    redirect_uri: str
    client_id: str
    client_secret: str
    code_verifier: str


class OAuth2Exception(CrossAuthException):
    """A step with the provider failed: its callback, the token exchange, the
    user info or an ``id_token``.

    Its status is 400, as an OAuth error response's is (RFC 6749, section
    5.2).
    """

    error_description: str

    def __init__(self, error: str, error_description: str):
        super().__init__(error, error_description, status_code=400)
        # str() and repr() show the description, not the error code: it is
        # what a log line or the traceback of an unhandled one needs.
        self.args = (error_description,)


class OAuth2TimeoutException(OAuth2Exception):
    pass


class CallbackData(BaseModel):
    code: str | None = Field(repr=False)
    state: str | None
    error: str | None
    extra: dict[str, Any] | None = None  # Provider-specific data


class OAuth2Provider:
    id: ClassVar[str]
    # Class defaults that a provider instance may override, as
    # GitHubProvider(token_endpoint=...) does.
    authorization_endpoint: str
    token_endpoint: str
    user_info_endpoint: str | None
    scopes: ClassVar[list[str]]
    supports_pkce: ClassVar[bool]

    def __init__(
        self,
        client_id: str,
        client_secret: str | None = None,
        trust_email: bool = False,
        *,
        extra_authorization_params: dict[str, str] | None = None,
        token_exchange_timeout: float | httpx.Timeout | None = (
            DEFAULT_TOKEN_EXCHANGE_TIMEOUT
        ),
    ):
        """
        Args:
            client_id: OAuth2 client ID.
            client_secret: OAuth2 client secret. None for providers that generate
                secrets dynamically (e.g., Apple).
            trust_email: If True, an email this provider sends without an
                email_verified claim counts as verified for linking to an existing
                account. An email the provider reports as unverified
                (email_verified=False) never does. Defaults to False, so linking
                requires email_verified=True.
            extra_authorization_params: Additional query parameters to append to
                the authorization URL (e.g., Google's ``access_type=offline``,
                ``prompt=consent``, ``hd``, ``include_granted_scopes``). Keys that
                conflict with provider-controlled params are ignored.
            token_exchange_timeout: Timeout for the provider token request. Set to
                None to disable it.
        """
        self.client_id = client_id
        self.client_secret = client_secret
        self.trust_email = trust_email
        self.extra_authorization_params = extra_authorization_params
        self.token_exchange_timeout = token_exchange_timeout

    def can_auto_link(self, context: Context, email_verified: bool | None) -> bool:
        """Check if auto-linking by email is allowed.

        Auto-linking requires account linking to be enabled AND an email that
        proves ownership (see trusts_email).
        """
        account_linking = context.config.get("account_linking", {})

        return account_linking.get("enabled", False) and self.trusts_email(
            email_verified
        )

    def trusts_email(self, email_verified: bool | None) -> bool:
        """Check if the provider's email proves the user owns it.

        True when the provider reports the email verified, or when it sends no
        verification claim and trust_email=True. An email the provider reports
        as unverified is never trusted.
        """
        return email_verified is True or (self.trust_email and email_verified is None)

    def allows_different_emails(
        self, context: Context, provider_email: str | None, user_email: str | None
    ) -> bool:
        """Check if linking is allowed when emails differ.

        Returns True if:
        - Either email is missing (no comparison possible), OR
        - Emails match after normalization (case-insensitive by default), OR
        - allow_different_emails is enabled
        """
        if not provider_email or not user_email:
            return True

        if context.normalize_email(provider_email) == context.normalize_email(
            user_email
        ):
            return True

        account_linking = context.config.get("account_linking", {})
        return account_linking.get("allow_different_emails", False)

    def get_authorization_data(self) -> dict[str, str]:
        """Return fresh provider data to store for one authorization attempt.

        The data is passed to URL construction and user-info fetching, and is
        retained through link redemption. Values must be strings.
        """
        return {}

    def build_authorization_params(
        self,
        state: str,
        redirect_uri: str,
        *,
        request: HTTPRequest | None = None,
        code_challenge: str | None = None,
        code_challenge_method: str | None = None,
        login_hint: str | None = None,
        provider_data: dict[str, str] | None = None,
    ) -> dict[str, str]:
        """Build the query-string params sent to the provider's authorization endpoint.

        Override for providers that need different params (e.g., Apple adds
        response_mode=form_post). The incoming `request` is forwarded so
        overrides can branch on its query params.
        """
        params: dict[str, str] = {
            "client_id": self.client_id,
            "scope": " ".join(self.scopes),
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "state": state,
        }

        if code_challenge:
            params["code_challenge"] = code_challenge

        if code_challenge_method:
            params["code_challenge_method"] = code_challenge_method

        if login_hint:
            params["login_hint"] = login_hint

        return params

    def build_authorization_url(
        self,
        state: str,
        redirect_uri: str,
        *,
        request: HTTPRequest | None = None,
        code_challenge: str | None = None,
        code_challenge_method: str | None = None,
        login_hint: str | None = None,
        provider_data: dict[str, str] | None = None,
    ) -> str:
        """Return the full URL to redirect the user to at the provider.

        Providers can override to return a different URL based on the incoming
        request.
        """
        params = self.build_authorization_params(
            state=state,
            redirect_uri=redirect_uri,
            request=request,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            login_hint=login_hint,
            provider_data=provider_data,
        )

        # Merge extras without overriding provider-controlled keys. setdefault
        # protects state, client_id, redirect_uri, code_challenge, etc.
        if self.extra_authorization_params:
            for k, v in self.extra_authorization_params.items():
                params.setdefault(k, v)

        return f"{self.authorization_endpoint}?{urlencode(params)}"

    def intercept_callback(
        self,
        request: HTTPRequest,
        context: Context,
    ) -> Response | None:
        """Inspect an incoming callback before the normal OAuth flow runs.

        Return a Response to short-circuit the callback handler (e.g., the
        provider sent a non-OAuth callback variant that should be routed
        elsewhere), or None to continue with the standard flow.
        """
        return None

    def finalize_redirect(
        self,
        request: HTTPRequest,
        response: Response,
    ) -> Response:
        """Post-process the Response a flow handler is about to return.

        Providers can rewrite the Location header or otherwise adjust the
        response (e.g., append a provider-specific query parameter to the
        final redirect). The default is a no-op.
        """
        return response

    def extract_callback_params(
        self,
        request: HTTPRequest,
    ) -> CallbackData:
        """Extract code, state, and error from callback request.

        Override for providers that use POST (e.g., Apple with response_mode=form_post).
        """
        return CallbackData(
            code=request.query_params.get("code"),
            state=request.query_params.get("state"),
            error=request.query_params.get("error"),
        )

    def build_token_exchange_params(
        self, code: str, redirect_uri: str, code_verifier: str | None = None
    ) -> TokenExchangeParams:
        """Build token exchange request parameters.

        Override this method to customize token exchange parameters.
        """
        params: TokenExchangeParams = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": self.client_id,
        }

        if self.client_secret:
            params["client_secret"] = self.client_secret

        if code_verifier:
            params["code_verifier"] = code_verifier

        return params

    def send_token_request(self, data: TokenExchangeParams) -> httpx.Response:
        """Send token exchange request.

        Override this method to customize how the request is sent.
        """
        return httpx.post(
            self.token_endpoint,
            headers={
                "Accept": "application/json",
                "Content-Type": "application/x-www-form-urlencoded",
            },
            data=data,
            timeout=self.token_exchange_timeout,
        )

    def parse_token_response(
        self, response: httpx.Response
    ) -> TokenResponse | TokenErrorResponse:
        """Parse token exchange response.

        Override this method to handle different response formats. Overrides must
        return a TokenResponse or TokenErrorResponse directly. Raise
        OAuth2Exception from a ValidationError so exchange_code logs which fields
        failed, without their values.

        Raises:
            OAuth2Exception: If the response cannot be parsed.
        """
        try:
            return _TOKEN_RESPONSE_ADAPTER.validate_json(response.text)
        except ValidationError as e:
            raise OAuth2Exception(
                error="server_error",
                error_description="Failed to parse token response",
            ) from e

    def exchange_code(
        self,
        code: str,
        redirect_uri: str,
        code_verifier: str | None = None,
    ) -> TokenResponse:
        """Exchange authorization code for tokens.

        Raises:
            OAuth2Exception: If the token exchange fails

        Token responses carry credentials, so failures are logged without the
        response body or validation inputs, and the raised exception does not
        chain them.
        """
        provider_error: str | None = None
        try:
            params = self.build_token_exchange_params(code, redirect_uri, code_verifier)

            response = self.send_token_request(params)
            try:
                token_response = self.parse_token_response(response)
            except OAuth2Exception as e:
                if response.is_error:
                    response.raise_for_status()

                cause = e.__cause__
                logger.error(
                    "Failed to parse token response (%s)",
                    _describe_validation_error(cause)
                    if isinstance(cause, ValidationError)
                    else e.error,
                    extra={"oauth_provider": self.id},
                )
                raise e from None

            if isinstance(token_response, TokenErrorResponse):
                if token_response.error in RECOVERABLE_TOKEN_EXCHANGE_ERRORS:
                    logger.info(
                        "Token exchange rejected by provider: %s",
                        token_response.error,
                        extra={
                            "oauth_provider": self.id,
                            "oauth_error": token_response.error,
                        },
                    )
                    raise OAuth2Exception(
                        error=token_response.error,
                        error_description=token_response.error_description
                        or "The authorization code is invalid or expired. Please try again.",
                    )

                provider_error = token_response.error
                response.raise_for_status()
                logger.error(
                    "Token exchange failed: %s",
                    token_response.error,
                    extra={"oauth_provider": self.id},
                )

                raise OAuth2Exception(
                    error="server_error",
                    error_description=f"Token exchange failed: {token_response.error}",
                )

            response.raise_for_status()

            logger.debug(
                "Token exchange succeeded (token_type=%s, scope=%s, expires_in=%s)",
                token_response.token_type,
                token_response.scope,
                token_response.expires_in,
            )

            return token_response

        except httpx.HTTPStatusError as e:
            logger.warning(
                "HTTP error during token exchange (status=%s, error=%s)",
                e.response.status_code,
                provider_error,
                extra={
                    "oauth_provider": self.id,
                    "oauth_status_code": e.response.status_code,
                    "oauth_error": provider_error,
                },
            )
            raise OAuth2Exception(
                error="server_error",
                error_description="Token exchange failed",
            ) from None
        except httpx.TimeoutException as e:
            logger.warning(
                "Token exchange timed out",
                extra={
                    "oauth_provider": self.id,
                    "oauth_error": "temporarily_unavailable",
                },
            )
            raise OAuth2TimeoutException(
                error="temporarily_unavailable",
                error_description=(
                    "The OAuth provider timed out. Please restart the authorization "
                    "flow."
                ),
            ) from e
        except httpx.RequestError as e:
            logger.error(
                "Failed to exchange code for token: %s",
                e,
                extra={"oauth_provider": self.id},
            )
            raise OAuth2Exception(
                error="server_error",
                error_description="Failed to exchange code for token",
            ) from e
        except ValidationError as e:
            # Raised by custom token parsers.
            logger.error(
                "Failed to exchange code for token (%s)",
                _describe_validation_error(e),
                extra={"oauth_provider": self.id},
            )
            raise OAuth2Exception(
                error="server_error",
                error_description="Failed to exchange code for token",
            ) from None

    def validate_auth_request(self, auth_request: "AuthRequest") -> None:
        """Validate the stored request before processing a browser callback.

        Raise OAuth2Exception if the authorization must be restarted.
        """

    def validate_link_data(self, link_data: "LinkCodeData") -> None:
        """Validate the stored link data before exchanging the provider code.

        Raise OAuth2Exception if linking must be restarted.
        """

    def fetch_user_info(
        self,
        token_response: TokenResponse,
        context: Context,
        extra: dict[str, Any] | None = None,
        *,
        provider_data: dict[str, str] | None = None,
    ) -> UserInfo:
        """Fetch user info after token exchange.

        Default implementation fetches from the userinfo endpoint using the access token.
        Override for providers that include user info in the token response (e.g., OIDC providers).

        Args:
            token_response: The token response from the provider.
            context: The request context.
            extra: Optional provider-specific data from extract_callback_params.
            provider_data: Stored data returned by get_authorization_data().
        """
        if not self.user_info_endpoint:
            raise NotImplementedError(
                f"{self.__class__.__name__} does not have a user_info_endpoint. "
                "Override fetch_user_info() instead."
            )

        try:
            response = httpx.get(
                self.user_info_endpoint,
                headers={"Authorization": f"Bearer {token_response.access_token}"},
            )
            response.raise_for_status()
            user_info = response.json()
        except httpx.HTTPStatusError as e:
            logger.error(
                "Failed to fetch user info (status=%d)",
                e.response.status_code,
                extra={
                    "oauth_provider": self.id,
                    "oauth_status_code": e.response.status_code,
                },
            )
            raise OAuth2Exception(
                error="server_error",
                error_description="Failed to fetch user info",
            ) from e
        except Exception as e:
            logger.error(
                "Failed to fetch user info (error_type=%s)",
                type(e).__name__,
                extra={"oauth_provider": self.id},
            )
            raise OAuth2Exception(
                error="server_error",
                error_description="Failed to fetch user info",
            ) from e

        return user_info

    def validate_user_info(self, user_info: UserInfo) -> ValidatedUserInfo:
        """
        Validate and extract user info from provider response.

        Raises:
            OAuth2Exception: If email or provider_user_id is missing
        """
        email = user_info.get("email")

        if not email:
            logger.error(
                "No email found in user info", extra={"oauth_provider": self.id}
            )
            raise OAuth2Exception(
                error="server_error",
                error_description="No email found in user info",
            )

        provider_user_id = user_info.get("id")

        if not provider_user_id:
            logger.error(
                "No provider user ID found in user info",
                extra={"oauth_provider": self.id},
            )
            raise OAuth2Exception(
                error="server_error",
                error_description="No provider user ID found in user info",
            )

        return ValidatedUserInfo(
            email=email,
            provider_user_id=str(provider_user_id),
            email_verified=user_info.get("email_verified"),
        )
