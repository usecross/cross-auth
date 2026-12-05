import warnings
from typing import Annotated, Any, Literal

from cross_web import HTTPRequest, Response
from pydantic import (
    BaseModel,
    ConfigDict,
    Discriminator,
    Field,
    ValidationError,
)
from pydantic.type_adapter import TypeAdapter

from cross_auth.models.oauth_token_response import TokenResponse
from cross_auth.utils._pkce import validate_pkce

from ._authorization_code import (
    AUTH_CODE_KEY,
    AuthorizationCodeGrantData,
)
from ._context import Context
from ._device import DEVICE_CODE_GRANT_TYPE, redeem_device_code
from ._password import _verify_and_upgrade
from ._route import Route
from ._tokens import IssuedToken, TokenIssueRequest
from .exceptions import CrossAuthException
from .hooks import (
    AfterTokenAuthorizationCodeEvent,
    AfterTokenDeviceCodeEvent,
    AfterTokenPasswordEvent,
    BeforeTokenAuthorizationCodeEvent,
    BeforeTokenDeviceCodeEvent,
    BeforeTokenPasswordEvent,
    UserSnapshot,
)


class AuthorizationCodeGrantRequest(BaseModel):
    grant_type: Literal["authorization_code"] = Field(
        description="The OAuth 2.0 grant type"
    )
    client_id: str = Field(description="The client identifier")
    client_secret: str | None = Field(
        None, description="The client secret (for confidential clients)", repr=False
    )
    code: str = Field(
        description="The authorization code received from the authorization server",
        repr=False,
    )
    redirect_uri: str = Field(
        description="The redirect URI used in the authorization request"
    )
    code_verifier: str = Field(description="The PKCE code verifier", repr=False)
    scope: str | None = Field(None, description="Space-delimited list of scopes")


class PasswordGrantRequest(BaseModel):
    # RFC 9700 section 2.4: the resource owner password grant MUST NOT be used.
    model_config = ConfigDict(json_schema_extra={"deprecated": True})

    grant_type: Literal["password"] = Field(description="The OAuth 2.0 grant type")
    client_id: str = Field(description="The client identifier")
    client_secret: str | None = Field(
        None, description="The client secret (for confidential clients)", repr=False
    )
    username: str = Field(description="The resource owner username")
    password: str = Field(description="The resource owner password", repr=False)
    scope: str | None = Field(None, description="Space-delimited list of scopes")


class DeviceCodeGrantRequest(BaseModel):
    """A device's poll for its token (RFC 8628 section 3.4)."""

    grant_type: Literal["urn:ietf:params:oauth:grant-type:device_code"] = Field(
        description="The OAuth 2.0 grant type"
    )
    client_id: str = Field(description="The client identifier")
    device_code: str = Field(
        description="The device code from the device authorization response",
        repr=False,
    )


TokenRequest = Annotated[
    AuthorizationCodeGrantRequest | PasswordGrantRequest | DeviceCodeGrantRequest,
    Discriminator("grant_type"),
]
TokenRequestAdapter: TypeAdapter[TokenRequest] = TypeAdapter(TokenRequest)

PASSWORD_GRANT_DEPRECATION = (
    "The OAuth password grant is deprecated (RFC 9700 section 2.4) and will be "
    "removed in Cross Auth 1.0. Use the authorization code grant with PKCE for "
    "SPA and native clients, or your own sign-in endpoint with authenticate() "
    "for first-party password login, then drop OAuthServer(password_grant=True)."
)


KnownTokenErrorType = Literal[
    "invalid_request",
    "invalid_client",
    "invalid_grant",
    "unauthorized_client",
    "unsupported_grant_type",
    "invalid_scope",
]
TokenErrorType = KnownTokenErrorType | str


class TokenErrorResponse(BaseModel):
    error: TokenErrorType = Field(
        description="Error code as per OAuth 2.0 specification"
    )
    error_description: str | None = Field(
        default=None, description="Human-readable explanation of the error"
    )
    error_uri: str | None = Field(
        default=None,
        description="URI to a web page with more information about the error",
    )


def _bearer_token(issued: IssuedToken) -> TokenResponse:
    return TokenResponse(
        access_token=issued.token,
        token_type="Bearer",
        expires_in=issued.expires_in,
        scope="",
    )


def _token_success(data: TokenResponse) -> Response:
    return Response(
        status_code=200,
        body=data.model_dump_json(),
        headers={
            "Content-Type": "application/json",
            "Cache-Control": "no-store",
            "Pragma": "no-cache",
        },
        cookies=[],
    )


class Issuer:
    def _error_response(
        self,
        error: TokenErrorType,
        error_description: str | None = None,
        error_uri: str | None = None,
    ) -> Response:
        body = TokenErrorResponse(error=error)

        if error_description:
            body.error_description = error_description

        if error_uri:
            body.error_uri = error_uri

        return Response(
            status_code=400,
            body=body.model_dump_json(exclude_none=True),
            headers={"Content-Type": "application/json"},
        )

    def _format_validation_error(self, e: ValidationError) -> Response:
        errors = e.errors()

        error_type: TokenErrorType = "invalid_request"

        if not errors:
            return self._error_response(error_type, "Validation error")

        first_error = errors[0]
        field = first_error["loc"][-1] if first_error["loc"] else None

        match {"field": field, "type": first_error["type"]}:
            case {"type": "union_tag_not_found"}:
                message = "grant_type is required"
            case {"type": "union_tag_invalid"}:
                value = first_error["input"]["grant_type"]
                message = f"Grant type '{value}' is not supported"
                error_type = "unsupported_grant_type"
            case {"type": "missing", "field": field}:
                message = f"{field} is required"
            case _:
                message = f"Validation error: {first_error['type']}"

        return self._error_response(error_type, message)

    def token(
        self,
        request: HTTPRequest,
        context: Context,
    ) -> Response:
        input_data = dict(request.post_data)

        if input_data.get("grant_type") == "password":
            # Refused before validation, so no legacy field is required and no
            # account is looked up.
            oauth_server = context.oauth_server
            if oauth_server is None or not oauth_server.password_grant:
                return self._error_response(
                    "unsupported_grant_type", "Grant type 'password' is not supported"
                )
            warnings.warn(PASSWORD_GRANT_DEPRECATION, DeprecationWarning, stacklevel=2)
        elif input_data.get("grant_type") == DEVICE_CODE_GRANT_TYPE:
            # Refused before validation too, so without the device grant the
            # endpoint answers exactly as it did before it existed.
            oauth_server = context.oauth_server
            if oauth_server is None or oauth_server.device is None:
                return self._error_response(
                    "unsupported_grant_type",
                    f"Grant type '{DEVICE_CODE_GRANT_TYPE}' is not supported",
                )

        try:
            token_request = TokenRequestAdapter.validate_python(input_data)
        except ValidationError as e:
            return self._format_validation_error(e)

        # TODO: support confidential clients (client_secret)

        if isinstance(token_request, AuthorizationCodeGrantRequest):
            return self._authorization_code_grant(token_request, context, request)
        elif isinstance(token_request, PasswordGrantRequest):
            return self._password_grant(token_request, context, request)
        elif isinstance(token_request, DeviceCodeGrantRequest):
            return self._device_code_grant(token_request, context, request)

    def _authorization_code_grant(
        self,
        request: AuthorizationCodeGrantRequest,
        context: Context,
        http_request: HTTPRequest,
    ) -> Response:
        code = request.code

        raw_authorization_data = context.secondary_storage.pop(
            AUTH_CODE_KEY.format(code=code)
        )

        if raw_authorization_data is None:
            return self._error_response(
                "invalid_grant",
                "Authorization code not found",
            )

        try:
            authorization_data = AuthorizationCodeGrantData.model_validate_json(
                raw_authorization_data
            )
        except ValidationError:
            return self._error_response(
                "invalid_grant",
                "Invalid authorization code data",
            )

        if authorization_data.is_expired:
            return self._error_response(
                "invalid_grant",
                "Authorization code has expired",
            )

        if authorization_data.redirect_uri != request.redirect_uri:
            return self._error_response(
                "invalid_grant",
                "Redirect URI does not match",
            )

        if authorization_data.client_id != request.client_id:
            return self._error_response(
                "invalid_grant",
                "Client ID does not match",
            )

        if not context.is_valid_redirect_uri(
            request.redirect_uri, client_id=request.client_id
        ):
            return self._error_response(
                "invalid_grant",
                "Redirect URI is no longer registered for this client",
            )

        if not validate_pkce(
            authorization_data.code_challenge,
            authorization_data.code_challenge_method,
            request.code_verifier,
        ):
            return self._error_response(
                "invalid_grant",
                "Invalid code challenge",
            )

        try:
            context.hooks.run_before(
                "token.authorization_code",
                BeforeTokenAuthorizationCodeEvent(
                    client_id=authorization_data.client_id,
                    user_id=authorization_data.user_id,
                    scope=request.scope,
                ),
            )
        except CrossAuthException as e:
            return self._error_response(e.error, e.error_description)

        try:
            issued = context.issue_token_result(
                TokenIssueRequest(
                    user_id=authorization_data.user_id,
                    client_id=authorization_data.client_id,
                    grant_type="authorization_code",
                    scope=request.scope,
                    http_request=http_request,
                    login_method=authorization_data.login_method,
                )
            )
        except CrossAuthException as e:
            return self._error_response(e.error, e.error_description)

        token_data = _bearer_token(issued)

        after_event = AfterTokenAuthorizationCodeEvent(
            request=request,
            code=code,
            authorization_data=authorization_data,
            token_response=token_data,
        )
        issued.on_commit(
            lambda: context.hooks.run_after("token.authorization_code", after_event)
        )

        return _token_success(token_data)

    def _password_grant(
        self,
        request: PasswordGrantRequest,
        context: Context,
        http_request: HTTPRequest,
    ) -> Response:
        user = context.accounts_storage.find_user_by_email(
            context.normalize_email(request.username)
        )

        try:
            context.hooks.run_before(
                "token.password",
                BeforeTokenPasswordEvent(
                    client_id=request.client_id,
                    username=request.username,
                    user=None if user is None else UserSnapshot.of(user),
                    scope=request.scope,
                ),
            )
        except CrossAuthException as e:
            return self._error_response(e.error, e.error_description)

        matched_hash = _verify_and_upgrade(
            user, request.password, context.password_hasher, context.accounts_storage
        )
        if matched_hash is None or user is None:
            return self._error_response("invalid_grant", "Invalid username or password")

        try:
            issued = context.issue_token_result(
                TokenIssueRequest(
                    user_id=str(user.id),
                    client_id=request.client_id,
                    scope=request.scope,
                    username=request.username,
                    http_request=http_request,
                    grant_type="password",
                    login_method="password",
                )
            )
        except CrossAuthException as e:
            return self._error_response(e.error, e.error_description)

        token_data = _bearer_token(issued)

        after_event = AfterTokenPasswordEvent(
            request=request,
            client_id=request.client_id,
            username=request.username,
            user=user,
            token_response=token_data,
        )
        issued.on_commit(lambda: context.hooks.run_after("token.password", after_event))

        return _token_success(token_data)

    def _device_code_grant(
        self,
        request: DeviceCodeGrantRequest,
        context: Context,
        http_request: HTTPRequest,
    ) -> Response:
        try:
            user_id, authorization = redeem_device_code(
                context, client_id=request.client_id, device_code=request.device_code
            )
        except CrossAuthException as e:
            return self._error_response(e.error, e.error_description)

        # The poll has consumed the approval: from here a refusal ends the
        # request, as a refused code exchange does.
        try:
            context.hooks.run_before(
                "token.device_code",
                BeforeTokenDeviceCodeEvent(
                    client_id=request.client_id,
                    user_id=user_id,
                    scope=authorization.scope,
                ),
            )
        except CrossAuthException as e:
            return self._error_response(e.error, e.error_description)

        try:
            # The login hooks and user_can_authenticate run again here, at
            # the poll: the user may have been refused since approving.
            issued = context.issue_token_result(
                TokenIssueRequest(
                    user_id=user_id,
                    client_id=request.client_id,
                    grant_type="device_code",
                    scope=authorization.scope,
                    http_request=http_request,
                    login_method="device",
                ),
                client_name=authorization.client_name,
            )
        except CrossAuthException as e:
            return self._error_response(e.error, e.error_description)

        token_data = _bearer_token(issued)

        after_event = AfterTokenDeviceCodeEvent(
            request=request,
            user_id=user_id,
            device_authorization=authorization,
            token_response=token_data,
        )
        issued.on_commit(
            lambda: context.hooks.run_after("token.device_code", after_event)
        )

        return _token_success(token_data)

    def routes(
        self, *, password_grant: bool, device_grant: bool = False
    ) -> list[Route]:
        # The route reads its own form, so FastAPI adds no components for these
        # models: inline them so the schema resolves without extra_schemas.
        code_grant = AuthorizationCodeGrantRequest.model_json_schema()
        grant_schemas: dict[str, dict[str, Any]] = {
            "AuthorizationCodeGrantRequest": code_grant
        }
        if password_grant:
            grant_schemas["PasswordGrantRequest"] = (
                PasswordGrantRequest.model_json_schema()
            )
        if device_grant:
            grant_schemas["DeviceCodeGrantRequest"] = (
                DeviceCodeGrantRequest.model_json_schema()
            )
        request_schema = code_grant
        if len(grant_schemas) > 1:
            request_schema = {
                "oneOf": list(grant_schemas.values()),
                "title": "Request",
            }

        return [
            Route(
                path="/token",
                methods=["POST"],
                function=self.token,
                response_model=TokenResponse,
                operation_id="token",
                read_form_data=True,
                summary="OAuth 2.0 token endpoint",
                openapi={
                    "requestBody": {
                        "content": {
                            "application/x-www-form-urlencoded": {
                                "schema": request_schema
                            }
                        },
                        "required": True,
                    },
                    "responses": {
                        "200": {
                            "description": "Successful token response",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "$ref": "#/components/schemas/TokenResponse"
                                    }
                                }
                            },
                        },
                        "400": {
                            "description": "Bad request - invalid parameters or grant",
                            "content": {
                                "application/json": {
                                    "schema": TokenErrorResponse.model_json_schema()
                                }
                            },
                        },
                    },
                },
                # Published for applications that merge them into their schema.
                openapi_schemas={
                    **grant_schemas,
                    "HTTPValidationError": {
                        "properties": {
                            "detail": {
                                "items": {
                                    "$ref": "#/components/schemas/ValidationError"
                                },
                                "type": "array",
                                "title": "Detail",
                            }
                        },
                        "type": "object",
                        "title": "HTTPValidationError",
                    },
                    "TokenErrorResponse": TokenErrorResponse.model_json_schema(),
                    "TokenResponse": TokenResponse.model_json_schema(),
                },
            ),
        ]
