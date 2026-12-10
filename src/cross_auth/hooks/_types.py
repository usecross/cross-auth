from __future__ import annotations

from typing import Literal, TypeAlias, get_args

HookEventName: TypeAlias = Literal[
    "authenticate",
    "login",
    "logout",
    "session.revoke",
    "user.create",
    "social_account.create",
    "social_account.update",
    "oauth.authorize",
    "oauth.callback",
    "oauth.id_token",
    "oauth.link",
    "oauth.finalize_link",
    "oauth.disconnect",
    "device.code",
    "device.approve",
    "token.password",
    "token.authorization_code",
    "token.device_code",
    "mfa.challenge",
    "mfa.verify",
    "mfa.factor.create",
    "mfa.factor.delete",
    "mfa.recovery_codes.regenerate",
]

_ALL_EVENT_NAMES: frozenset[str] = frozenset(get_args(HookEventName))
_RETURNABLE_BEFORE_EVENT_NAMES: frozenset[str] = frozenset(
    {
        "authenticate",
        "login",
        "logout",
        "user.create",
        "social_account.create",
        "social_account.update",
        "oauth.authorize",
        "oauth.callback",
        "oauth.id_token",
        "oauth.finalize_link",
        "device.code",
    }
)
