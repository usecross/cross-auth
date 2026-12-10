from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING, Any, Literal

if TYPE_CHECKING:
    from cross_web import HTTPRequest, Response
    from pydantic import JsonValue

    from .._authorization import AuthRequest, InitiateLinkRequest, LinkCodeData
    from .._authorization_code import AuthorizationCodeGrantData
    from .._device import DeviceAuthorization
    from .._issuer import AuthorizationCodeGrantRequest, DeviceCodeGrantRequest
    from .._session import SessionMetadata
    from .._storage import MFAFactor, SessionRecord
    from .._storage import SocialAccount, User
    from ..models.oauth_token_response import TokenResponse
    from ..social_providers.oauth import (
        CallbackData,
        OAuth2Provider,
        UserInfo,
        ValidatedUserInfo,
    )


# Before hooks receive these read-only views instead of the live provider and
# storage-backed records, so a hook cannot change an identity in place. They
# hold only immutable values; credentials and provider configuration stay out.


@dataclass(frozen=True, slots=True)
class ProviderSnapshot:
    """Read-only view of an OAuth provider given to before hooks."""

    id: str
    trust_email: bool

    @classmethod
    def of(cls, provider: OAuth2Provider) -> ProviderSnapshot:
        return cls(id=provider.id, trust_email=provider.trust_email)


@dataclass(frozen=True, slots=True)
class UserSnapshot:
    """Read-only view of a stored user given to before hooks."""

    id: Any
    email: str | None
    email_verified: bool

    @classmethod
    def of(cls, user: User) -> UserSnapshot:
        return cls(id=user.id, email=user.email, email_verified=user.email_verified)


@dataclass(frozen=True, slots=True)
class SocialAccountSnapshot:
    """Read-only view of a stored social account given to before hooks."""

    id: Any
    user_id: Any
    provider: str
    provider_user_id: str
    provider_email: str | None
    provider_email_verified: bool | None
    is_login_method: bool

    @classmethod
    def of(cls, social_account: SocialAccount) -> SocialAccountSnapshot:
        return cls(
            id=social_account.id,
            user_id=social_account.user_id,
            provider=social_account.provider,
            provider_user_id=social_account.provider_user_id,
            provider_email=social_account.provider_email,
            provider_email_verified=social_account.provider_email_verified,
            is_login_method=social_account.is_login_method,
        )


@dataclass(frozen=True, slots=True)
class BeforeAuthenticateEvent:
    email: str
    # Credentials are left out of event reprs so a hook or error handler that
    # logs an event does not log them.
    password: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class AfterAuthenticateEvent:
    email: str
    user: User | None


# "django_session" is a native Django session started by django.contrib.auth.
LoginCredential = Literal["cookie", "bearer", "django_session"]
# "current" revokes the request's session; "all" every session of its user.
LogoutScope = Literal["current", "all"]
# "one" revokes ``session_record``; "others" every session of the user except
# ``keep_session_id``; "all" every session of the user.
SessionRevokeScope = Literal["one", "others", "all"]


@dataclass(frozen=True, slots=True)
class BeforeLoginEvent:
    """A login that is about to issue a credential.

    ``user_id`` is the verified identity being logged in; hooks may deny the
    login by raising but cannot change who is logged in. ``max_age`` and
    ``metadata`` describe the Cross Auth session that will be created and may
    be adjusted; both are ``None`` when an application ``token_issuer`` or the
    web framework (``django_session``) creates the credential. ``response`` is
    the HTTP response of a browser login and ``None`` for bearer logins.

    ``login_method`` says how the user signed in: a provider's id, ``"password"``
    for the password grant, ``"device"`` for the device code grant, or what the
    application passed. It is set on every login, and a hook may replace it.
    The approved value is stored on the session, passed to a ``token_issuer``
    as ``TokenIssueRequest.login_method``, or stored in the Django session.
    """

    user_id: str
    credential: LoginCredential
    max_age: int | None
    metadata: SessionMetadata | None
    response: Response | None = None
    login_method: str | None = None
    # The second factor this sign-in passed, or None when it needed none.
    # Read-only: a hook cannot mark a sign-in as having passed 2FA.
    mfa_method: str | None = None


@dataclass(frozen=True, slots=True)
class AfterLoginEvent:
    # The raw token is deliberately not exposed to hooks. ``session_record`` is
    # ``None`` when a ``token_issuer`` or the web framework created it.
    # ``login_method`` is the value the before hooks approved.
    user_id: str
    credential: LoginCredential
    session_record: SessionRecord | None
    response: Response | None = None
    login_method: str | None = None
    mfa_method: str | None = None


@dataclass(frozen=True, slots=True)
class BeforeOAuthIdTokenEvent:
    provider: str
    id_token: str = field(repr=False)
    # Caller-supplied metadata: whatever the application posted.
    user_info: dict[str, Any] | None = field(repr=False)


@dataclass(frozen=True, slots=True)
class AfterOAuthIdTokenEvent:
    provider: str
    user: User
    created: bool
    social_account: SocialAccount


@dataclass(frozen=True, slots=True)
class BeforeUserCreateEvent:
    """A user about to be created.

    ``email`` is already canonicalized by ``normalize_email``. ``email``,
    ``email_verified`` and the ``id``, ``email`` and ``email_verified`` keys of
    ``user_info`` are read-only; hooks may adjust ``extra_fields`` and other
    ``user_info`` profile metadata.
    """

    user_info: dict[str, Any]
    email: str
    email_verified: bool
    extra_fields: dict[str, Any]


@dataclass(frozen=True, slots=True)
class AfterUserCreateEvent:
    user_info: dict[str, Any]
    user: User


@dataclass(frozen=True, slots=True)
class BeforeSocialAccountCreateEvent:
    user_id: Any
    provider: str
    provider_user_id: str
    access_token: str | None = field(repr=False)
    refresh_token: str | None = field(repr=False)
    access_token_expires_at: datetime | None
    refresh_token_expires_at: datetime | None
    scope: str | None
    user_info: dict[str, Any]
    provider_email: str | None
    provider_email_verified: bool | None
    is_login_method: bool
    extra_fields: dict[str, Any]
    operation: Literal["create"] = field(init=False, default="create")


@dataclass(frozen=True, slots=True)
class AfterSocialAccountCreateEvent:
    user_info: dict[str, Any]
    social_account: SocialAccount
    operation: Literal["create"] = field(init=False, default="create")


@dataclass(frozen=True, slots=True)
class BeforeSocialAccountUpdateEvent:
    social_account: SocialAccountSnapshot
    user_id: Any
    provider: str
    provider_user_id: str
    access_token: str | None = field(repr=False)
    refresh_token: str | None = field(repr=False)
    access_token_expires_at: datetime | None
    refresh_token_expires_at: datetime | None
    scope: str | None
    user_info: dict[str, Any]
    provider_email: str | None
    provider_email_verified: bool | None
    is_login_method: bool
    extra_fields: dict[str, Any]
    operation: Literal["update"] = field(init=False, default="update")


@dataclass(frozen=True, slots=True)
class AfterSocialAccountUpdateEvent:
    user_info: dict[str, Any]
    social_account: SocialAccount
    operation: Literal["update"] = field(init=False, default="update")


@dataclass(frozen=True, slots=True)
class BeforeLogoutEvent:
    request: HTTPRequest
    response: Response
    session_record: SessionRecord | None
    scope: LogoutScope = "current"


@dataclass(frozen=True, slots=True)
class AfterLogoutEvent:
    """A logout that revoked at least one session.

    A logout without a session, or whose session was already gone, still
    clears the cookie but sends no after event. ``session_record`` is the
    request's session as read before it was revoked.
    """

    request: HTTPRequest
    response: Response
    session_record: SessionRecord
    scope: LogoutScope = "current"
    revoked_count: int = 0


@dataclass(frozen=True, slots=True)
class BeforeSessionRevokeEvent:
    """Sessions of ``user_id`` that are about to be revoked.

    A hook may deny the revocation by raising; it cannot change what is
    revoked. ``session_record`` is the session for scope ``"one"`` and
    ``keep_session_id`` the session that ``"others"`` keeps; both are ``None``
    otherwise. ``request`` is ``None`` when the application calls a
    ``CrossAuth.revoke_*`` method.
    """

    user_id: Any
    scope: SessionRevokeScope
    session_record: SessionRecord | None
    keep_session_id: Any | None
    request: HTTPRequest | None


@dataclass(frozen=True, slots=True)
class AfterSessionRevokeEvent:
    """Sessions of ``user_id`` that were revoked.

    Sent only when at least one session was revoked: ``revoked_count`` is 1
    for scope ``"one"`` and the number of active sessions revoked otherwise.
    ``session_record`` is the record as it was read before the revocation, so
    its ``revoked_at`` may still be ``None``; re-read it with
    ``SessionStorage.get_any`` if you need the stored state.
    """

    user_id: Any
    scope: SessionRevokeScope
    session_record: SessionRecord | None
    keep_session_id: Any | None
    request: HTTPRequest | None
    revoked_count: int


@dataclass(frozen=True, slots=True)
class BeforeOAuthAuthorizeEvent:
    provider: ProviderSnapshot
    request: HTTPRequest
    login_hint: str | None


@dataclass(frozen=True, slots=True)
class AfterOAuthAuthorizeEvent:
    provider: OAuth2Provider
    request: HTTPRequest
    redirect_uri: str
    client_id: str
    client_state: str | None
    login_hint: str | None
    code_challenge: str
    code_challenge_method: Literal["S256"]
    state: str
    authorization_url: str


@dataclass(frozen=True, slots=True)
class BeforeOAuthCallbackEvent:
    """Provider data about to sign a user in.

    ``provider`` and the verified ``validated_user_info`` claims select,
    auto-link or create the account; hooks may read them but not change them.
    ``user_info`` profile metadata may be adjusted, except its ``id``, ``email``
    and ``email_verified`` keys.
    """

    provider: ProviderSnapshot
    request: HTTPRequest
    user_info: UserInfo
    validated_user_info: ValidatedUserInfo


@dataclass(frozen=True, slots=True)
class AfterOAuthCallbackEvent:
    provider: OAuth2Provider
    request: HTTPRequest
    auth_request: AuthRequest
    callback_data: CallbackData
    token_response: TokenResponse
    user_info: UserInfo
    validated_user_info: ValidatedUserInfo
    user: User
    social_account: SocialAccount
    created_user: User | None
    created_social_account: SocialAccount | None
    authorization_code: str | None = field(repr=False)
    redirect_uri: str | None
    client_state: str | None


@dataclass(frozen=True, slots=True)
class BeforeOAuthLinkEvent:
    provider: ProviderSnapshot
    request: HTTPRequest
    user: UserSnapshot


@dataclass(frozen=True, slots=True)
class AfterOAuthLinkEvent:
    provider: OAuth2Provider
    request: HTTPRequest
    user: User
    link_request: InitiateLinkRequest
    state: str
    authorization_url: str


@dataclass(frozen=True, slots=True)
class BeforeOAuthFinalizeLinkEvent:
    """Provider data about to be linked to the signed-in ``user``.

    ``provider``, ``user`` and the verified ``validated_user_info`` claims are
    read-only; ``allow_login`` and the ``user_info`` profile metadata may be
    adjusted, except its ``id``, ``email`` and ``email_verified`` keys.
    """

    provider: ProviderSnapshot
    request: HTTPRequest
    user: UserSnapshot
    allow_login: bool
    user_info: UserInfo
    validated_user_info: ValidatedUserInfo


@dataclass(frozen=True, slots=True)
class AfterOAuthFinalizeLinkEvent:
    provider: OAuth2Provider
    request: HTTPRequest
    user: User
    link_data: LinkCodeData
    allow_login: bool
    token_response: TokenResponse
    user_info: UserInfo
    validated_user_info: ValidatedUserInfo
    social_account: SocialAccount
    created_social_account: SocialAccount | None


@dataclass(frozen=True, slots=True)
class BeforeOAuthDisconnectEvent:
    provider: ProviderSnapshot
    request: HTTPRequest
    user: UserSnapshot
    social_account: SocialAccountSnapshot


@dataclass(frozen=True, slots=True)
class AfterOAuthDisconnectEvent:
    provider: OAuth2Provider
    request: HTTPRequest
    user: User
    social_account: SocialAccount


@dataclass(frozen=True, slots=True)
class BeforeDeviceCodeEvent:
    """A device authorization request about to be stored.

    ``client_id`` is a registered client and ``scope`` what it asked for;
    ``request`` is the device's own request, so a hook can read a header or
    form field it sent. A hook may refuse the request by raising, or return
    the event with another ``metadata``: JSON values the approval page reads
    back from the lookup, such as which tool started the flow. The other
    fields are read-only.
    """

    client_id: str
    scope: str | None
    request: HTTPRequest
    metadata: dict[str, JsonValue] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class AfterDeviceCodeEvent:
    """A device authorization request that was stored and sent to the device."""

    request: HTTPRequest
    device_authorization: DeviceAuthorization


@dataclass(frozen=True, slots=True)
class BeforeDeviceApproveEvent:
    """A signed-in user about to approve a device authorization request.

    A hook may refuse the approval by raising; the request then stays pending.
    ``session_record`` is the session the user approves from, or ``None`` when
    Cross Auth does not store it: a hook can refuse, for example, a session
    whose ``login_method`` is ``"device"``. ``request`` is the approving
    browser's request, or ``None`` when the application calls
    ``CrossAuth.approve_device_authorization``.
    """

    user_id: str
    device_authorization: DeviceAuthorization
    session_record: SessionRecord | None
    request: HTTPRequest | None


@dataclass(frozen=True, slots=True)
class AfterDeviceApproveEvent:
    """A device authorization request the user approved.

    The device gets its token at its next poll, if it polls before the request
    expires and while ``session_record``, the session that approved it, is
    still active.
    """

    user_id: str
    device_authorization: DeviceAuthorization
    session_record: SessionRecord | None
    request: HTTPRequest | None


@dataclass(frozen=True, slots=True)
class BeforeTokenPasswordEvent:
    client_id: str
    username: str
    user: UserSnapshot | None
    scope: str | None


@dataclass(frozen=True, slots=True)
class AfterTokenPasswordEvent:
    client_id: str
    username: str
    user: User
    scope: str | None
    token_response: TokenResponse


@dataclass(frozen=True, slots=True)
class BeforeTokenAuthorizationCodeEvent:
    client_id: str
    user_id: str
    scope: str | None


@dataclass(frozen=True, slots=True)
class AfterTokenAuthorizationCodeEvent:
    request: AuthorizationCodeGrantRequest
    code: str = field(repr=False)
    authorization_data: AuthorizationCodeGrantData
    token_response: TokenResponse


@dataclass(frozen=True, slots=True)
class BeforeTokenDeviceCodeEvent:
    client_id: str
    user_id: str
    scope: str | None


@dataclass(frozen=True, slots=True)
class AfterTokenDeviceCodeEvent:
    request: DeviceCodeGrantRequest
    user_id: str
    device_authorization: DeviceAuthorization
    token_response: TokenResponse


# What a second factor was checked for: finishing a sign-in, confirming a new
# authenticator, or recent authentication before a 2FA change.
MFAVerifyPurpose = Literal["sign_in", "enrollment", "reauthenticate"]


@dataclass(frozen=True, slots=True)
class AfterMFAChallengeEvent:
    """A sign-in passed its first factor and now waits for its second."""

    user_id: str
    login_method: str | None
    methods: list[str]


@dataclass(frozen=True, slots=True)
class AfterMFAVerifyEvent:
    """A code was checked. Runs for failures too, for audit logs.

    ``method`` is ``"totp"``, ``"recovery_code"`` or, for reauthentication,
    ``"password"``. ``reason`` is ``"invalid_code"``, ``"invalid_password"`` or
    ``"locked"`` when ``success`` is False. ``recovery_codes_remaining`` is set after a recovery
    code is used, so the application can warn a user who is running out.
    """

    user_id: str
    purpose: MFAVerifyPurpose
    method: str
    success: bool
    reason: str | None = None
    recovery_codes_remaining: int | None = None


@dataclass(frozen=True, slots=True)
class BeforeMFAFactorCreateEvent:
    """A confirmed factor about to be stored. Raise to refuse it."""

    user: UserSnapshot
    type: str
    name: str | None


@dataclass(frozen=True, slots=True)
class AfterMFAFactorCreateEvent:
    user_id: str
    factor: MFAFactor
    # True when this was the user's first factor, so 2FA was just turned on
    # and recovery codes were created.
    enabled_mfa: bool


@dataclass(frozen=True, slots=True)
class BeforeMFAFactorDeleteEvent:
    """A factor about to be removed. Raise to refuse it."""

    user: UserSnapshot
    factor_id: Any
    type: str


@dataclass(frozen=True, slots=True)
class AfterMFAFactorDeleteEvent:
    user_id: str
    factor_id: Any
    type: str
    # False when this was the last factor, so 2FA is now off.
    mfa_enabled: bool


@dataclass(frozen=True, slots=True)
class AfterMFARecoveryCodesRegenerateEvent:
    user_id: str
    count: int
