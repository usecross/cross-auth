import json
import logging
import time
from typing import Annotated, Any, Literal

import httpx
import jwt
from cross_web import HTTPRequest
from pydantic import BaseModel, BeforeValidator, EmailStr, ValidationError

from .oauth import (
    DEFAULT_TOKEN_EXCHANGE_TIMEOUT,
    CallbackData,
    OAuth2Exception,
    TokenExchangeParams,
    UserInfo,
)
from .oidc import OIDCProvider

logger = logging.getLogger(__name__)

_REAL_USER_STATUS_MAP: dict[int, Literal["unsupported", "unknown", "likely_real"]] = {
    0: "unsupported",
    1: "unknown",
    2: "likely_real",
}
_REAL_USER_STATUS_NAMES: dict[str, Literal["unsupported", "unknown", "likely_real"]] = {
    "unsupported": "unsupported",
    "unknown": "unknown",
    "likely_real": "likely_real",
}


def _parse_apple_bool_string(v: str | bool | None) -> bool:
    """Parse Apple's string booleans ("true"/"false") to actual booleans.

    Apple's id_token JSON contains these as strings, e.g.:
    {"email_verified": "true", "is_private_email": "false"}
    """

    if v is None:
        return False

    if isinstance(v, bool):
        return v

    if isinstance(v, str):
        return v.lower() == "true"

    return False


def _parse_real_user_status(
    v: int | str | None,
) -> Literal["unsupported", "unknown", "likely_real"] | None:
    """Convert Apple's integer real_user_status to descriptive string.

    Apple sends: 0=unsupported, 1=unknown, 2=likely_real
    """

    if v is None:
        return None

    if isinstance(v, str):
        if (name_result := _REAL_USER_STATUS_NAMES.get(v)) is None:
            raise ValueError(f"Invalid real_user_status value: {v}")
        return name_result

    if (result := _REAL_USER_STATUS_MAP.get(v)) is None:
        raise ValueError(f"Invalid real_user_status value: {v}")

    return result


class AppleIdTokenPayload(BaseModel):
    iss: Literal["https://appleid.apple.com"]
    sub: str
    aud: str
    iat: int
    exp: int
    email: EmailStr | None = None
    email_verified: Annotated[bool, BeforeValidator(_parse_apple_bool_string)] = False
    is_private_email: Annotated[bool, BeforeValidator(_parse_apple_bool_string)] = False
    auth_time: int | None = None
    nonce: str | None = None
    nonce_supported: bool | None = None
    real_user_status: Annotated[
        Literal["unsupported", "unknown", "likely_real"] | None,
        BeforeValidator(_parse_real_user_status),
    ] = None
    # transfer_sub is only present during the 60-day window after an app is
    # transferred between developer teams. It maps users from old to new team.
    # We parse it but don't handle migration - implement if you need app transfers.
    # See: https://developer.apple.com/documentation/technotes/tn3159
    transfer_sub: str | None = None


class AppleProvider(OIDCProvider):
    """Apple Sign In OAuth2 Provider.

    Key differences from standard OAuth:
    - client_secret is a JWT signed with your private key (ES256)
    - No userinfo endpoint - all data in id_token
    - Email is always in the id_token (when email scope is requested)
    - Uses POST callback (response_mode=form_post)
    """

    id = "apple"

    authorization_endpoint = "https://appleid.apple.com/auth/authorize"
    token_endpoint = "https://appleid.apple.com/auth/token"

    jwks_uri = "https://appleid.apple.com/auth/keys"
    issuer = "https://appleid.apple.com"
    jwks_cache_key = "apple:jwks"

    scopes = ["name", "email"]
    supports_pkce = True

    def __init__(
        self,
        client_id: str,
        *,
        team_id: str,
        key_id: str,
        private_key: str,
        token_exchange_timeout: float | httpx.Timeout | None = (
            DEFAULT_TOKEN_EXCHANGE_TIMEOUT
        ),
    ):
        self.team_id = team_id
        self.key_id = key_id
        self.private_key = private_key
        super().__init__(
            client_id=client_id,
            token_exchange_timeout=token_exchange_timeout,
        )

    def generate_client_secret(self) -> str:
        """Generate a JWT client secret for Apple.

        Apple requires client_secret to be a JWT signed with ES256.
        Generated fresh on each token exchange, so we use a short expiry.
        """
        now = int(time.time())

        payload = {
            "iss": self.team_id,
            "iat": now,
            "exp": now + 300,  # 5 minutes
            "aud": "https://appleid.apple.com",
            "sub": self.client_id,
        }

        return jwt.encode(
            payload,
            self.private_key,
            algorithm="ES256",
            headers={"kid": self.key_id, "alg": "ES256"},
        )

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
        """Request Apple's POST callback with name and email scopes."""
        params = super().build_authorization_params(
            state,
            redirect_uri,
            request=request,
            provider_data=provider_data,
        )
        params["scope"] = "name email"
        params["response_mode"] = "form_post"

        if code_challenge:
            params["code_challenge"] = code_challenge
            params["code_challenge_method"] = code_challenge_method or "S256"

        return params

    def build_token_exchange_params(
        self, code: str, redirect_uri: str, code_verifier: str | None = None
    ) -> TokenExchangeParams:
        """Build token exchange parameters with dynamic client_secret JWT."""
        params = super().build_token_exchange_params(code, redirect_uri, code_verifier)
        params["client_secret"] = self.generate_client_secret()
        return params

    def extract_user_info_from_claims(
        self,
        claims: dict[str, Any],
        extra: dict[str, Any] | None = None,
    ) -> UserInfo:
        """Extract user info from Apple's id_token claims.

        Email is always present in the id_token (when email scope is requested).
        The user's name is only available via the `extra` dict on first authorization.
        """
        try:
            id_token_payload = AppleIdTokenPayload.model_validate(claims)
        except ValidationError as e:
            # The callback answers OAuth errors; a ValidationError would escape
            # as a server error.
            raise OAuth2Exception(
                error="invalid_token",
                error_description="Apple id_token has invalid claims",
            ) from e

        info: UserInfo = {
            "id": id_token_payload.sub,
            "email": id_token_payload.email,
            "email_verified": id_token_payload.email_verified,
        }

        # The form field is whatever the browser posted, so check its shape.
        user = extra.get("user") if extra else None
        name = user.get("name") if isinstance(user, dict) else None
        if isinstance(name, dict):
            parts = (name.get("firstName"), name.get("lastName"))
            full_name = " ".join(part for part in parts if isinstance(part, str))
            if full_name.strip():
                info["name"] = full_name.strip()

        return info

    def extract_callback_params(
        self,
        request: HTTPRequest,
    ) -> CallbackData:
        """Extract callback data from Apple's POST form data.

        Apple uses response_mode=form_post, so callback data comes via POST.
        """
        if request.method != "POST":
            raise OAuth2Exception(
                error="invalid_request",
                error_description="Apple callback must be POST (response_mode=form_post)",
            )

        form_data = request.post_data

        def get_form_value(key: str) -> str | None:
            value = form_data.get(key)

            if isinstance(value, bytes):
                return value.decode()

            return value

        extra: dict[str, Any] = {}
        if user_json := get_form_value("user"):
            try:
                extra["user"] = json.loads(user_json)
            except json.JSONDecodeError:
                logger.warning(
                    "Failed to parse Apple user JSON",
                    extra={"oauth_provider": self.id},
                )

        return CallbackData(
            code=get_form_value("code"),
            state=get_form_value("state"),
            error=get_form_value("error"),
            extra=extra if extra else None,
        )
