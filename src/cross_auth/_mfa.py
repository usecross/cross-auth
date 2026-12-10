"""Two-factor authentication: TOTP authenticators and recovery codes.

Every 2FA rule lives here and works on already-resolved users, never on a
framework request, so FastAPI and Django share it. Storages only keep rows
(``MFAStorage``); short-lived state (sign-in challenges and enrollments still
waiting for their first code) lives in ``SecondaryStorage``.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import math
import secrets
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Literal, TypedDict

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import AwareDatetime, BaseModel, ValidationError

from . import _totp
from ._password import DEFAULT_PASSWORD_HASHER, PasswordHasher, _verify_password
from ._session import sign_in_refused
from ._storage import AccountsStorage, MFAFactor, MFAStorage, SecondaryStorage, User
from .exceptions import CrossAuthException, MFARequired
from .hooks import (
    AfterMFAChallengeEvent,
    AfterMFAFactorCreateEvent,
    AfterMFAFactorDeleteEvent,
    AfterMFARecoveryCodesRegenerateEvent,
    AfterMFAVerifyEvent,
    BeforeMFAFactorCreateEvent,
    BeforeMFAFactorDeleteEvent,
    HookRegistry,
    MFAVerifyPurpose,
    UserSnapshot,
)


logger = logging.getLogger(__name__)


# Decides whether this sign-in needs 2FA, from the user and the sign-in's
# login_method. Returning True for a user without a factor makes the sign-in
# wait while they set one up.
RequiresMFA = Callable[[User, str | None], bool]


class MFAConfig(TypedDict, total=False):
    """``config["mfa"]``: two-factor authentication settings."""

    # Shown as the account's name in authenticator apps. Required.
    issuer: str
    # The application's page where a browser sign-in enters its code. The
    # OAuth callback redirects there; it posts to ``POST /mfa/verify``.
    verify_url: str
    # Keys that encrypt TOTP secrets with AES-GCM: the first encrypts, every
    # one decrypts, so add a new key first to rotate. A secret under an older
    # key is encrypted again with the first when its authenticator is next
    # used; a secret no key reads stops working, so keep an old key until
    # then. Give either these or both ``encrypt`` and ``decrypt``.
    secret_keys: Sequence[str]
    encrypt: Callable[[str], str]
    # Return None when the text cannot be decrypted, e.g. after a key change.
    decrypt: Callable[[str], str | None]
    # Seconds a sign-in may wait for its second factor. Default 300, at most
    # 3600.
    challenge_ttl: int
    # Wrong codes one sign-in may try before it must start over. Default 5.
    max_attempts: int
    # Wrong codes, across sign-ins and factors, that lock a user's 2FA, and
    # for how many seconds. Defaults 10 and 900; at most 30 days locked.
    # Reauthenticating has budgets of its own with the same numbers, one for
    # passwords and one for codes: each allows that many attempts in that
    # many seconds from the first, and a correct proof clears its own.
    lockout_failures: int
    lockout_seconds: int
    # Seconds after signing in or reauthenticating during which the user may
    # change their 2FA settings. Default 300, at most a day (86400).
    reauthentication_max_age: int
    # TOTP time steps accepted either side of now. Default 1.
    totp_tolerance: int
    # Whether provider sign-ins (Google, GitHub, ...) need 2FA. Default True.
    require_for_providers: bool
    # Your own rule for which sign-ins need 2FA. It then decides alone, in
    # place of the default rule and ``require_for_providers``.
    requires_mfa: RequiresMFA | None
    # Allow users whose email is unverified to turn on 2FA. Default False.
    allow_unverified_email: bool
    # Name of the cookie a browser sign-in keeps its challenge in.
    challenge_cookie: str


# The longest each duration may be, in seconds. Beyond them, datetime
# arithmetic can overflow; the challenge bound also sets how long a revocation
# marker is kept, whatever the revoking worker's own challenge_ttl.
MAX_CHALLENGE_TTL = 60 * 60
_MAX_SECONDS: dict[str, int] = {
    "challenge_ttl": MAX_CHALLENGE_TTL,
    "reauthentication_max_age": 24 * 60 * 60,
    "lockout_seconds": 30 * 24 * 60 * 60,
}
# Outlives any challenge started before the revocation, with a minute to spare
# for clocks.
_REVOKED_MARKER_TTL = MAX_CHALLENGE_TTL + 60

_DEFAULTS: dict[str, Any] = {
    "challenge_ttl": 300,
    "max_attempts": 5,
    "lockout_failures": 10,
    "lockout_seconds": 15 * 60,
    "reauthentication_max_age": 300,
    "totp_tolerance": 1,
    "require_for_providers": True,
    "allow_unverified_email": False,
    "challenge_cookie": "mfa_challenge",
}

# The login_method of a device a user approves from a browser where they are
# signed in, such as a CLI in the device authorization flow (RFC 8628). The
# default rule does not challenge it: the approving session passed any second
# factor already, and a device has nowhere to enter a code.
DEVICE_LOGIN_METHOD = "device"
PasswordVerifier = Callable[[User, str], bool]
UserPredicate = Callable[[User], bool]

ENROLLMENT_TTL = 600
RECOVERY_CODE_COUNT = 10
FACTOR_NAME_MAX_LENGTH = 255
# No 0/o, 1/l/i: codes are often typed from paper.
_RECOVERY_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"
# About 79 bits. Only an unsalted SHA-256 of each code is stored, so the codes
# themselves must be too many to try against a copy of the table: 10
# characters (50 bits) could all be hashed in a day.
_RECOVERY_LENGTH = 16
_RECOVERY_GROUP = 4

_CHALLENGE_KEY = "mfa:challenge:{digest}"
_ENROLLMENT_KEY = "mfa:enrollment:{digest}"
# A marker that changes each time the user's sessions are revoked; challenges
# started under an older one are void.
_REVOKED_KEY = "mfa:revoked:{digest}"
# Reauthentication attempts, counted apart from sign-in's failures so that a
# signed-in session cannot lock its user out of signing in. ``proof`` is
# "password" or "code" (a TOTP or recovery code): a correct password must not
# clear the count of wrong codes, nor the other way round.
_REAUTH_ATTEMPTS_KEY = "mfa:reauth-attempts:{proof}:{digest}"

# What a challenge finishes: a cookie or bearer session, a password grant's
# token, an OAuth client's authorization code, an OAuth callback's browser
# login, or a login a framework completes itself (Django's guard).
ChallengeKind = Literal[
    "cookie", "bearer", "token", "authorization_code", "browser", "framework"
]


def _now() -> datetime:
    return datetime.now(tz=timezone.utc)


def aware(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def hash_recovery_code(code: str) -> str:
    normalized = code.replace("-", "").replace(" ", "").strip().lower()
    return digest(normalized)


def generate_recovery_codes() -> list[str]:
    codes = []
    for _ in range(RECOVERY_CODE_COUNT):
        raw = "".join(
            secrets.choice(_RECOVERY_ALPHABET) for _ in range(_RECOVERY_LENGTH)
        )
        codes.append(
            "-".join(
                raw[start : start + _RECOVERY_GROUP]
                for start in range(0, _RECOVERY_LENGTH, _RECOVERY_GROUP)
            )
        )
    return codes


_NONCE_BYTES = 12
_TAG_BYTES = 16


class _Cipher:
    """Encrypts TOTP secrets with the application's keys."""

    _PREFIX = "v1."

    def __init__(self, config: MFAConfig) -> None:
        encrypt = config.get("encrypt")
        decrypt = config.get("decrypt")
        raw_keys = config.get("secret_keys") or []
        # list("key") would split one key into characters.
        if isinstance(raw_keys, str):
            raise ValueError(
                "config['mfa']['secret_keys'] must be a list of keys, not a string"
            )
        keys = list(raw_keys)
        if (encrypt is None) != (decrypt is None):
            raise ValueError("config['mfa'] needs both encrypt and decrypt, or neither")
        if encrypt is not None and keys:
            raise ValueError(
                "config['mfa'] takes secret_keys or encrypt/decrypt, not both"
            )
        if encrypt is None and not keys:
            raise ValueError(
                "config['mfa'] needs secret_keys, or encrypt and decrypt, to "
                "store TOTP secrets"
            )
        if any(not isinstance(key, str) or not key for key in keys):
            raise ValueError("config['mfa']['secret_keys'] must be non-empty strings")
        self._encrypt = encrypt
        self._decrypt = decrypt
        self._keys = [
            AESGCM(hashlib.sha256(f"cross-auth-mfa:{key}".encode()).digest())
            for key in keys
        ]

    def encrypt(self, plaintext: str) -> str:
        if self._encrypt is not None:
            return self._encrypt(plaintext)
        nonce = secrets.token_bytes(_NONCE_BYTES)
        sealed = self._keys[0].encrypt(nonce, plaintext.encode("utf-8"), None)
        return self._PREFIX + base64.urlsafe_b64encode(nonce + sealed).decode()

    def decrypt(self, text: str) -> str | None:
        if self._decrypt is not None:
            return self._decrypt(text)
        opened = self._open(text)
        return None if opened is None else opened[0]

    def rotated(self, text: str) -> str | None:
        """``text`` encrypted with the first key, when only an older one reads it.

        ``None`` when there is nothing to do: the first key reads it, or none
        does. Also with the application's own ``encrypt`` and ``decrypt``,
        which rotate their keys themselves.
        """
        if self._decrypt is not None:
            return None
        opened = self._open(text)
        if opened is None or opened[1] == 0:
            return None
        return self.encrypt(opened[0])

    def _open(self, text: str) -> tuple[str, int] | None:
        """The plaintext and the position of the key that reads ``text``."""
        if not text.startswith(self._PREFIX):
            return None
        try:
            raw = base64.urlsafe_b64decode(text[len(self._PREFIX) :])
        except ValueError:
            return None
        # A nonce and a tag at least: AES-GCM raises ValueError on a cut-short
        # value rather than failing to authenticate it, which would stop the
        # check before the user's other factors.
        if len(raw) < _NONCE_BYTES + _TAG_BYTES:
            return None
        nonce, sealed = raw[:_NONCE_BYTES], raw[_NONCE_BYTES:]
        for position, key in enumerate(self._keys):
            try:
                return key.decrypt(nonce, sealed, None).decode("utf-8"), position
            except InvalidTag:
                continue
        return None


@dataclass(frozen=True)
class MFAFactorInfo:
    """A factor as the API shows it: never its secret."""

    id: str
    type: str
    name: str | None
    created_at: datetime
    last_used_at: datetime | None

    @classmethod
    def of(cls, factor: MFAFactor) -> MFAFactorInfo:
        last_used_at = factor.last_used_at
        return cls(
            id=str(factor.id),
            type=factor.type,
            name=factor.name,
            created_at=aware(factor.created_at),
            last_used_at=None if last_used_at is None else aware(last_used_at),
        )

    def to_json(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "type": self.type,
            "name": self.name,
            "created_at": self.created_at.isoformat(),
            "last_used_at": (
                None if self.last_used_at is None else self.last_used_at.isoformat()
            ),
        }


@dataclass(frozen=True)
class MFAStatus:
    # True when the user has at least one factor.
    enabled: bool
    factors: list[MFAFactorInfo]
    recovery_codes_remaining: int

    def to_json(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "factors": [factor.to_json() for factor in self.factors],
            "recovery_codes_remaining": self.recovery_codes_remaining,
        }


@dataclass(frozen=True)
class TotpEnrollment:
    enrollment_id: str
    # Base32, for typing into an authenticator app by hand.
    secret: str
    # otpauth://totp/...: render it as a QR code, locally.
    otpauth_uri: str
    expires_at: datetime

    def to_json(self) -> dict[str, Any]:
        return {
            "enrollment_id": self.enrollment_id,
            "secret": self.secret,
            "otpauth_uri": self.otpauth_uri,
            "expires_at": self.expires_at.isoformat(),
        }


@dataclass(frozen=True)
class _Checked:
    """A second-factor code, checked against the stores."""

    method: str
    # Why it was refused: "locked" or "invalid_code". None when it passed.
    reason: str | None
    recovery_codes_remaining: int | None = None


@dataclass(frozen=True)
class TotpConfirmation:
    factor: MFAFactorInfo
    # New codes, shown once: when the user had none, as on their first
    # factor. None when they already have codes.
    recovery_codes: list[str] | None

    @property
    def enabled_mfa(self) -> bool:
        return self.recovery_codes is not None

    def to_json(self) -> dict[str, Any]:
        return {"factor": self.factor.to_json(), "recovery_codes": self.recovery_codes}


class Challenge(BaseModel):
    """A sign-in waiting for its second factor, and how to finish it."""

    user_id: str
    login_method: str | None
    kind: ChallengeKind
    # What finishing needs: the session settings, the client's redirect, or
    # what a framework stored.
    data: dict[str, Any]
    attempts_left: int
    expires_at: AwareDatetime
    # The user's revocation marker when the challenge started, if any.
    revoked_marker: str | None = None
    # When the first factor passed.
    started_at: AwareDatetime
    # The user had no factor when the sign-in started, and requires_mfa asks
    # for one: they set up an authenticator to finish.
    enrollment: bool = False
    # The second factor this sign-in passed already: the first code of the
    # authenticator it set up. It then finishes without another code.
    passed: str | None = None


class _Enrollment(BaseModel):
    user_id: str
    session_id: str
    secret: str
    name: str | None
    expires_at: AwareDatetime


class ReauthenticationRequired(CrossAuthException):
    """A 2FA change needs the user to prove who they are again."""

    def __init__(self, methods: list[str]) -> None:
        super().__init__(
            "reauthentication_required",
            "Confirm it is you before changing two-factor authentication",
            status_code=403,
        )
        # What the user can reauthenticate with: "password", "totp",
        # "recovery_code", or "sign_in_again" (sign in with a provider).
        self.methods = methods


class SecondFactorRequired(CrossAuthException):
    """``check_sign_in``'s answer for a sign-in that needs a second factor.

    Cross Auth's own. The layer that started the sign-in catches it and stores
    a challenge with ``start_challenge``, which returns the ``MFARequired``
    that applications see. It has ``MFARequired``'s error, description and
    status, so a handler of ``CrossAuthException`` answers the two alike.
    """

    def __init__(
        self,
        *,
        user_id: str,
        login_method: str | None,
        methods: list[str],
        revoked_marker: str | None,
        enrollment_required: bool,
    ) -> None:
        super().__init__(
            "mfa_required",
            "This sign-in needs a second factor",
            status_code=401,
        )
        self.user_id = user_id
        self.login_method = login_method
        self.methods = methods
        # The user's 2FA revocation marker when the first factor passed,
        # which the challenge keeps.
        self.revoked_marker = revoked_marker
        self.enrollment_required = enrollment_required


def _invalid_code() -> CrossAuthException:
    return CrossAuthException("invalid_code", "The code is not correct")


def _reauthentication_locked() -> CrossAuthException:
    return CrossAuthException(
        "mfa_locked", "Too many failed attempts; try again later", status_code=429
    )


def resolve_config(config: MFAConfig) -> dict[str, Any]:
    """Check ``config['mfa']`` and fill in its defaults; raise ``ValueError``."""
    unknown = config.keys() - MFAConfig.__optional_keys__
    if unknown:
        raise ValueError(f"Unknown config['mfa'] keys: {', '.join(sorted(unknown))}")
    issuer = config.get("issuer")
    if not isinstance(issuer, str) or not issuer:
        raise ValueError("config['mfa']['issuer'] must be a non-empty string")
    if ":" in issuer:
        # Authenticator apps split the account's label at its first colon.
        raise ValueError("config['mfa']['issuer'] must not contain ':'")
    verify_url = config.get("verify_url")
    if verify_url is not None and (
        not isinstance(verify_url, str) or not verify_url.strip()
    ):
        raise ValueError("config['mfa']['verify_url'] must be a non-empty string")
    resolved: dict[str, Any] = {**_DEFAULTS, **config}
    for key in (
        "challenge_ttl",
        "max_attempts",
        "lockout_failures",
        "lockout_seconds",
        "reauthentication_max_age",
    ):
        value = resolved[key]
        if not isinstance(value, int) or isinstance(value, bool) or value < 1:
            raise ValueError(f"config['mfa']['{key}'] must be a positive int")
        maximum = _MAX_SECONDS.get(key)
        if maximum is not None and value > maximum:
            raise ValueError(f"config['mfa']['{key}'] must be at most {maximum}")
    tolerance = resolved["totp_tolerance"]
    if (
        not isinstance(tolerance, int)
        or isinstance(tolerance, bool)
        or not 0 <= tolerance <= 10
    ):
        raise ValueError("config['mfa']['totp_tolerance'] must be from 0 to 10")
    for key in ("require_for_providers", "allow_unverified_email"):
        if not isinstance(resolved[key], bool):
            raise ValueError(f"config['mfa']['{key}'] must be a bool")
    requires_mfa = resolved.get("requires_mfa")
    if requires_mfa is not None and not callable(requires_mfa):
        raise ValueError("config['mfa']['requires_mfa'] must be a function")
    _Cipher(config)
    return resolved


class MFA:
    """Cross Auth's 2FA rules, for one context."""

    def __init__(
        self,
        *,
        config: MFAConfig,
        storage: MFAStorage,
        secondary_storage: SecondaryStorage,
        accounts_storage: AccountsStorage,
        hooks: HookRegistry,
        provider_ids: frozenset[str] = frozenset(),
        password_hasher: PasswordHasher = DEFAULT_PASSWORD_HASHER,
        verify_password: PasswordVerifier | None = None,
        has_password: UserPredicate | None = None,
        email_verified: UserPredicate | None = None,
    ) -> None:
        self.config = resolve_config(config)
        self.issuer = self.config["issuer"]
        self.cipher = _Cipher(config)
        self.storage = storage
        self.secondary_storage = secondary_storage
        self.accounts_storage = accounts_storage
        self.hooks = hooks
        self.provider_ids = provider_ids
        self.requires_mfa: RequiresMFA | None = self.config.get("requires_mfa")
        # Reauthenticating checks a password with the hasher sign-in uses, so
        # an application that changes it needs nothing else for 2FA. A
        # framework that checks passwords itself, as Django does, passes its own.
        self.verify_password = verify_password or (
            lambda user, password: _verify_password(user, password, password_hasher)
        )
        self.has_password = has_password or (
            lambda user: user.hashed_password is not None
        )
        self.email_verified = email_verified or (lambda user: user.email_verified)

    @property
    def verify_url(self) -> str | None:
        return self.config.get("verify_url")

    @property
    def challenge_cookie(self) -> str:
        return self.config["challenge_cookie"]

    @property
    def challenge_ttl(self) -> int:
        return self.config["challenge_ttl"]

    # Status ---------------------------------------------------------------

    def status(self, user_id: Any) -> MFAStatus:
        factors = self.storage.list_factors(user_id)
        return MFAStatus(
            enabled=bool(factors),
            factors=[MFAFactorInfo.of(factor) for factor in factors],
            recovery_codes_remaining=self.storage.count_recovery_codes(user_id),
        )

    def methods(self, user_id: Any, factors: Sequence[MFAFactor]) -> list[str]:
        methods = sorted({factor.type for factor in factors})
        if self.storage.count_recovery_codes(user_id):
            methods.append("recovery_code")
        return methods

    # Sign-in --------------------------------------------------------------

    def check_device_login_kept(
        self, original: str | None, approved: str | None
    ) -> None:
        """Refuse a ``login`` before hook that renames a device login.

        ``check_sign_in`` saw it as one and may have asked for no code. Under
        another label its session would also count as a recent sign-in, which
        a device login's never does, and could change 2FA settings at once.
        """
        if original == DEVICE_LOGIN_METHOD and approved != DEVICE_LOGIN_METHOD:
            raise ValueError(
                'login before hooks cannot rename the "device" login method '
                "when two-factor authentication is on"
            )

    def check_sign_in(self, user_id: str, login_method: str | None) -> None:
        """Raise ``SecondFactorRequired`` if this sign-in needs 2FA.

        A user the accounts storage does not return is refused: neither rule
        can be asked about them, and the caller's ``user_can_authenticate``
        check loads no one when no rule is set, so the sign-in would pass
        without the code. Without ``requires_mfa``, a user with a factor is
        challenged unless this is a device login, or a provider sign-in with
        ``require_for_providers`` off.
        """
        user = self.accounts_storage.find_user_by_id(user_id)
        if user is None:
            raise sign_in_refused()
        # The account's own id from here on: storage may resolve several
        # spellings to one account, and a revocation writes its marker under
        # the account's.
        user_id = str(user.id)
        factors = self.storage.list_factors(user.id)
        if self.requires_mfa is not None:
            required = self.requires_mfa(user, login_method)
        else:
            required = (
                bool(factors)
                and login_method != DEVICE_LOGIN_METHOD
                and (
                    self.config["require_for_providers"]
                    or login_method not in self.provider_ids
                )
            )
        if not required:
            return
        raise SecondFactorRequired(
            user_id=user_id,
            login_method=login_method,
            methods=self.methods(user.id, factors),
            # Read now, as the first factor passes, not when the challenge is
            # stored: an after hook in between, or another request, may revoke
            # the user's sessions, and the challenge must count as revoked.
            revoked_marker=self._revoked_marker(user_id),
            # The rule asks for a factor the user does not have: the sign-in
            # waits while they set one up, not for a code.
            enrollment_required=not factors,
        )

    def start_challenge(
        self,
        required: SecondFactorRequired | MFARequired,
        *,
        kind: ChallengeKind,
        data: dict[str, Any],
    ) -> MFARequired:
        """Store a challenge for ``required`` and return it with its token.

        ``required`` comes from ``check_sign_in``, whose revocation marker the
        challenge keeps. An ``MFARequired`` (a ``token_issuer`` that signed in
        through ``CrossAuth``) has none, so a revocation whose marker is still
        stored ends its challenge: it fails closed.
        """
        token = secrets.token_urlsafe(32)
        ttl = self.challenge_ttl
        now = _now()
        challenge = Challenge(
            user_id=required.user_id,
            login_method=required.login_method,
            kind=kind,
            data=data,
            attempts_left=self.config["max_attempts"],
            started_at=now,
            expires_at=now + timedelta(seconds=ttl),
            revoked_marker=(
                required.revoked_marker
                if isinstance(required, SecondFactorRequired)
                else None
            ),
            enrollment=required.enrollment_required,
        )
        self.secondary_storage.set(
            _CHALLENGE_KEY.format(digest=digest(token)),
            challenge.model_dump_json(),
            ttl=ttl,
        )
        self.hooks.run_after(
            "mfa.challenge",
            AfterMFAChallengeEvent(
                user_id=required.user_id,
                login_method=required.login_method,
                methods=required.methods,
            ),
        )
        return MFARequired(
            user_id=required.user_id,
            login_method=required.login_method,
            methods=required.methods,
            challenge=token,
            enrollment_required=required.enrollment_required,
        )

    def load_challenge(self, token: str) -> Challenge | None:
        challenge = _parse_challenge(
            self.secondary_storage.get(_CHALLENGE_KEY.format(digest=digest(token)))
        )
        if challenge is None or self.revoked(challenge):
            return None
        return challenge

    def revoke_challenges(self, user_id: Any) -> str:
        """End every sign-in of the user that is waiting for its second factor.

        Called wherever the user's sessions are revoked, also when none was
        active: a waiting sign-in passed the password or provider before then
        and holds no session, so revoking sessions alone would let it finish
        after the step the user took to lock someone out. It then answers
        ``invalid_challenge``, as an expired one does.

        Challenges are not listed per user, so each records the user's marker
        when it starts, and this replaces the marker. A random one rather
        than a counter: secondary storage has no atomic increment, and a
        counter that expired would start again at values older challenges
        hold. The marker only has to outlive the challenges started before
        it. Their lifetime is each worker's ``challenge_ttl``, which may differ
        from this one's, so it lives as long as the longest any may have.
        Returns the new marker, for a sign-in that goes on past it.
        """
        marker = secrets.token_urlsafe(16)
        self.secondary_storage.set(
            _REVOKED_KEY.format(digest=digest(str(user_id))),
            marker,
            ttl=_REVOKED_MARKER_TTL,
        )
        return marker

    def _revoked_marker(self, user_id: Any) -> str | None:
        return self.secondary_storage.get(
            _REVOKED_KEY.format(digest=digest(str(user_id)))
        )

    def revoked(self, challenge: Challenge) -> bool:
        """Whether the user's sessions were revoked since ``challenge`` started.

        Checked again once a sign-in's credential is stored, so a revocation
        that ran while the code was checked still ends it. A sign-in still
        finishing after the longest a challenge may live counts as revoked.
        """
        # A marker outlives that hour by a minute. Past it, one written since
        # the challenge started may be gone, so finding none says nothing.
        if _now() > challenge.started_at + timedelta(seconds=MAX_CHALLENGE_TTL):
            return True
        # No marker means no revocation since any live challenge started: the
        # last one has expired, and with it every challenge older than it.
        marker = self._revoked_marker(challenge.user_id)
        return marker is not None and marker != challenge.revoked_marker

    def verify_challenge(
        self,
        token: str,
        *,
        kinds: Collection[ChallengeKind],
        code: str | None = None,
        recovery_code: str | None = None,
    ) -> tuple[Challenge, str]:
        """Check the sign-in's code and consume the challenge.

        Returns the challenge and the method that passed. A wrong code costs
        one of the challenge's attempts; the last one ends the challenge.
        ``kinds`` are the challenges the caller may finish: another kind is
        refused as ``invalid_challenge`` before its code is checked, and left
        as it was, so it still finishes where it belongs.

        A sign-in that set up its authenticator (``confirm_challenge_enrollment``)
        has passed already and takes no code; one that has yet to is refused
        as ``mfa_enrollment_required``.
        """
        key = _CHALLENGE_KEY.format(digest=digest(token))
        # Take the challenge before checking, so only one request at a time can
        # spend a code on it, and two wrong codes cannot both read one count.
        challenge = _parse_challenge(self.secondary_storage.pop(key))
        # A revoked challenge stays taken, and is refused before its code is
        # checked, so it spends no code and counts no failure.
        if challenge is None or self.revoked(challenge):
            raise invalid_challenge()
        if challenge.kind not in kinds:
            self._put_back(key, challenge)
            raise invalid_challenge()
        if challenge.passed is not None:
            return challenge, challenge.passed
        if challenge.enrollment:
            self._put_back(key, challenge)
            raise _enrollment_required()
        try:
            checked = self._check(
                challenge.user_id, code=code, recovery_code=recovery_code
            )
        except Exception:
            # No code was checked: the challenge is as it was.
            self._put_back(key, challenge)
            raise
        # What the check did to the challenge is settled before the hook
        # runs: an after hook that raises cannot undo it, as it cannot undo
        # any operation.
        if checked.reason is None:
            # The code is spent: the sign-in keeps its second factor and
            # finishes on its next try, without a code the user would have
            # to wait for.
            left = challenge.model_copy(update={"passed": checked.method})
        elif checked.reason == "invalid_code":
            left = challenge.model_copy(
                update={"attempts_left": challenge.attempts_left - 1}
            )
        else:
            left = challenge
        try:
            method = self._report(challenge.user_id, "sign_in", checked)
        except Exception:
            # A refused code comes here too, not only a hook that raised:
            # _report raises for it once the hook has run.
            if left.attempts_left > 0:
                self._put_back(key, left)
            raise
        return challenge, method

    def _put_back(self, key: str, challenge: Challenge) -> None:
        """Store a taken challenge again, with the expiry it had."""
        # Rounded up: a challenge with 0.8 s left still takes a retry.
        remaining = math.ceil((challenge.expires_at - _now()).total_seconds())
        if remaining > 0:
            self.secondary_storage.set(key, challenge.model_dump_json(), ttl=remaining)

    def _report(
        self, user_id: str, purpose: MFAVerifyPurpose, checked: _Checked
    ) -> str:
        """Run ``mfa.verify`` for a checked code; raise if it was refused."""
        self._verified(
            user_id,
            purpose,
            checked.method,
            checked.reason,
            checked.recovery_codes_remaining,
        )
        if checked.reason == "locked":
            raise CrossAuthException(
                "mfa_locked",
                "Too many wrong codes; try again later",
                status_code=429,
            )
        if checked.reason is not None:
            raise _invalid_code()
        return checked.method

    def _check(
        self,
        user_id: Any,
        *,
        code: str | None,
        recovery_code: str | None,
        sign_in: bool = True,
    ) -> _Checked:
        """What the stores made of the code; the caller runs the hook.

        A reauthentication (``sign_in=False``) is refused while sign-in is
        locked, but it neither adds to sign-in's count of wrong codes nor
        clears it: it counts its own attempts.
        """
        _require_one_code(code, recovery_code)
        user_key = str(user_id)
        now = _now()
        method = "totp" if code is not None else "recovery_code"
        factors = self.storage.list_factors(user_id)
        locked_until = max(
            (aware(f.locked_until) for f in factors if f.locked_until is not None),
            default=None,
        )
        if locked_until is not None and locked_until > now:
            return _Checked(method, "locked")

        passed = False
        remaining = None
        if code is not None:
            tolerance = self.config["totp_tolerance"]
            for factor in factors:
                if factor.type != "totp":
                    continue
                sealed = str(factor.data.get("secret", ""))
                secret = self.cipher.decrypt(sealed)
                if secret is None:
                    # After a key change, most likely: say so, since the user
                    # only sees their correct code refused.
                    logger.warning(
                        "Cannot decrypt the secret of two-factor factor %s of "
                        "user %s: none of the configured keys reads it",
                        factor.id,
                        user_key,
                    )
                    continue
                step = _totp.matching_step(secret, code, now=now, tolerance=tolerance)
                if step is None:
                    continue
                # The code proves the secret is in use: move it to the first
                # key in the write that claims the step, so the older key can
                # be dropped once its users have signed in.
                rotated = self.cipher.rotated(sealed)
                data: Mapping[str, Any] | None = None
                if rotated is not None:
                    data = {**factor.data, "secret": rotated}
                if self.storage.claim_totp_step(
                    factor.id, step=step, used_at=now, data=data
                ):
                    passed = True
                    break
        else:
            assert recovery_code is not None
            # Recovery codes stand in for a factor, so they need one.
            passed = bool(factors) and self.storage.use_recovery_code(
                user_id, hash_recovery_code(recovery_code), used_at=now
            )
            if passed:
                remaining = self.storage.count_recovery_codes(user_id)

        if not passed:
            if factors and sign_in:
                failures = self.storage.record_failure(user_id)
                if failures >= self.config["lockout_failures"]:
                    self.storage.lock(
                        user_id,
                        until=now + timedelta(seconds=self.config["lockout_seconds"]),
                    )
            return _Checked(method, "invalid_code")

        if sign_in and any(
            f.failed_attempts or f.locked_until is not None for f in factors
        ):
            self.storage.reset_failures(user_id)
        return _Checked(method, None, remaining)

    def _verified(
        self,
        user_id: str,
        purpose: MFAVerifyPurpose,
        method: str,
        reason: str | None,
        recovery_codes_remaining: int | None = None,
    ) -> None:
        self.hooks.run_after(
            "mfa.verify",
            AfterMFAVerifyEvent(
                user_id=user_id,
                purpose=purpose,
                method=method,
                success=reason is None,
                reason=reason,
                recovery_codes_remaining=recovery_codes_remaining,
            ),
        )

    # Recent authentication ------------------------------------------------

    def reauthentication_methods(self, user: User) -> list[str]:
        methods = []
        if self.has_password(user):
            methods.append("password")
        factors = self.storage.list_factors(user.id)
        if factors:
            methods.extend(self.methods(user.id, factors))
        methods.append("sign_in_again")
        return methods

    def recently_authenticated(self, authenticated_at: datetime | None) -> bool:
        """Whether a proof of identity at that time still allows 2FA changes."""
        max_age = timedelta(seconds=self.config["reauthentication_max_age"])
        return (
            authenticated_at is not None and _now() - aware(authenticated_at) <= max_age
        )

    def require_recent_authentication(
        self, user: User, authenticated_at: datetime | None
    ) -> None:
        if not self.recently_authenticated(authenticated_at):
            raise ReauthenticationRequired(self.reauthentication_methods(user))

    def reauthenticate(
        self,
        user: User,
        *,
        password: str | None = None,
        code: str | None = None,
        recovery_code: str | None = None,
    ) -> datetime:
        """Check one proof of identity; return until when 2FA changes are allowed.

        The caller records the time on the session. Passwords and codes each
        allow ``lockout_failures`` attempts in ``lockout_seconds``; past that
        this raises ``mfa_locked`` (429) without checking the proof. Wrong
        codes here do not count toward sign-in's lockout.
        """
        given = [
            value for value in (password, code, recovery_code) if value is not None
        ]
        if len(given) != 1:
            raise CrossAuthException(
                "invalid_request",
                "Give exactly one of password, code and recovery_code",
            )
        user_key = str(user.id)
        if password is not None:
            proof, method = "password", "password"
        else:
            proof, method = "code", "totp" if code is not None else "recovery_code"
        # The attempt is counted before it is checked, so requests sent
        # together cannot all be checked before the first one is counted.
        attempts_key = _REAUTH_ATTEMPTS_KEY.format(proof=proof, digest=digest(user_key))
        attempts = self.secondary_storage.increment(
            attempts_key, ttl=self.config["lockout_seconds"]
        )
        if attempts > self.config["lockout_failures"]:
            self._verified(user_key, "reauthenticate", method, "locked")
            raise _reauthentication_locked()

        # A correct proof clears its count before the hook runs, so a hook that
        # fails does not leave it counted.
        if password is not None:
            correct = self.has_password(user) and self.verify_password(user, password)
            if correct:
                self.secondary_storage.delete(attempts_key)
            self._verified(
                user_key,
                "reauthenticate",
                "password",
                None if correct else "invalid_password",
            )
            if not correct:
                raise CrossAuthException(
                    "invalid_password", "The password is not correct"
                )
        else:
            checked = self._check(
                user.id, code=code, recovery_code=recovery_code, sign_in=False
            )
            if checked.reason is None:
                self.secondary_storage.delete(attempts_key)
            self._report(user_key, "reauthenticate", checked)
        return _now() + timedelta(seconds=self.config["reauthentication_max_age"])

    # Turning 2FA on and off -----------------------------------------------

    def start_totp_enrollment(
        self,
        user: User,
        *,
        session_id: str,
        authenticated_at: datetime | None,
        name: str | None = None,
    ) -> TotpEnrollment:
        self.require_recent_authentication(user, authenticated_at)
        return self._start_enrollment(user, bound_to=session_id, name=name)

    def _start_enrollment(
        self, user: User, *, bound_to: str, name: str | None
    ) -> TotpEnrollment:
        """Store a new secret for ``user`` until its first code confirms it.

        ``bound_to`` names what may confirm it: the session, or the sign-in,
        that started it.
        """
        # Checked now, before the enrollment is stored: the factor's name
        # column holds 255 characters, and a failed write would spend it.
        if name is not None and len(name) > FACTOR_NAME_MAX_LENGTH:
            raise CrossAuthException(
                "invalid_request",
                f"name must be at most {FACTOR_NAME_MAX_LENGTH} characters",
            )
        if not self.config["allow_unverified_email"] and not self.email_verified(user):
            raise CrossAuthException(
                "email_not_verified",
                "Verify your email address before turning on two-factor authentication",
            )
        secret = _totp.generate_secret()
        enrollment_id = secrets.token_urlsafe(24)
        expires_at = _now() + timedelta(seconds=ENROLLMENT_TTL)
        self.secondary_storage.set(
            _ENROLLMENT_KEY.format(digest=digest(enrollment_id)),
            _Enrollment(
                user_id=str(user.id),
                session_id=bound_to,
                secret=self.cipher.encrypt(secret),
                name=name,
                expires_at=expires_at,
            ).model_dump_json(),
            ttl=ENROLLMENT_TTL,
        )
        return self._enrollment(user, enrollment_id, secret, expires_at)

    def _enrollment(
        self, user: User, enrollment_id: str, secret: str, expires_at: datetime
    ) -> TotpEnrollment:
        return TotpEnrollment(
            enrollment_id=enrollment_id,
            secret=secret,
            otpauth_uri=_totp.provisioning_uri(
                secret, issuer=self.issuer, account=user.email or str(user.id)
            ),
            expires_at=expires_at,
        )

    def _load_enrollment(self, enrollment_id: str) -> _Enrollment | None:
        raw = self.secondary_storage.get(
            _ENROLLMENT_KEY.format(digest=digest(enrollment_id))
        )
        if raw is None:
            return None
        try:
            return _Enrollment.model_validate_json(raw)
        except ValidationError:
            return None

    def confirm_totp_enrollment(
        self,
        user: User,
        *,
        session_id: str,
        enrollment_id: str,
        code: str,
    ) -> TotpConfirmation:
        confirmation, _ = self._confirm_enrollment(
            user, bound_to=session_id, enrollment_id=enrollment_id, code=code
        )
        return confirmation

    def _confirm_enrollment(
        self, user: User, *, bound_to: str, enrollment_id: str, code: str
    ) -> tuple[TotpConfirmation, str | None]:
        """Store the factor; also return the revocation marker a first one wrote."""
        key = _ENROLLMENT_KEY.format(digest=digest(enrollment_id))
        enrollment = self._load_enrollment(enrollment_id)
        if (
            enrollment is None
            or enrollment.user_id != str(user.id)
            or enrollment.session_id != bound_to
        ):
            raise _enrollment_not_found()
        secret = self.cipher.decrypt(enrollment.secret)
        if secret is None:
            raise _enrollment_not_found()
        step = _totp.matching_step(
            secret, code, now=_now(), tolerance=self.config["totp_tolerance"]
        )
        if step is None:
            self._verified(str(user.id), "enrollment", "totp", "invalid_code")
            raise _invalid_code()
        if self.secondary_storage.pop(key) is None:
            raise _enrollment_not_found()
        self._verified(str(user.id), "enrollment", "totp", None)

        self.hooks.run_before(
            "mfa.factor.create",
            BeforeMFAFactorCreateEvent(
                user=UserSnapshot.of(user), type="totp", name=enrollment.name
            ),
        )
        codes = generate_recovery_codes()
        # The storage keeps the codes only when this is the user's first
        # factor, in the same transaction, so they are issued exactly once.
        factor, first = self.storage.create_factor(
            user_id=user.id,
            type="totp",
            name=enrollment.name,
            # Sealed again: the enrollment may have started under a key that
            # is no longer the first.
            data={"secret": self.cipher.encrypt(secret)},
            created_at=_now(),
            last_used_step=step,
            recovery_code_hashes=[hash_recovery_code(c) for c in codes],
        )
        marker = None
        if first:
            # A sign-in that started before the user had a factor ends here.
            # One waiting to set up 2FA could otherwise add an authenticator
            # of its own, and finish without the one just confirmed.
            marker = self.revoke_challenges(user.id)
        created = AfterMFAFactorCreateEvent(
            user_id=str(user.id), factor=factor, enabled_mfa=first
        )
        self.storage.on_commit(
            lambda: self.hooks.run_after("mfa.factor.create", created)
        )
        confirmation = TotpConfirmation(
            factor=MFAFactorInfo.of(factor), recovery_codes=codes if first else None
        )
        return confirmation, marker

    # Setting up 2FA to finish a sign-in ------------------------------------
    #
    # When requires_mfa asks for a factor the user does not have, the sign-in's
    # challenge stands in for the session that enrolling otherwise needs: the
    # first factor has just passed, and nothing is issued until the
    # authenticator is confirmed.

    def start_challenge_enrollment(
        self, token: str, *, name: str | None = None
    ) -> TotpEnrollment:
        """Start setting up the authenticator a waiting sign-in needs."""
        challenge = self.load_challenge(token)
        if challenge is None or not challenge.enrollment or challenge.passed:
            raise invalid_challenge()
        user = self.accounts_storage.find_user_by_id(challenge.user_id)
        # Only a user's first factor: with one, the sign-in owes its code.
        if user is None or self.storage.list_factors(user.id):
            raise invalid_challenge()
        return self._start_enrollment(
            user, bound_to=_challenge_binding(token), name=name
        )

    def resume_challenge_enrollment(
        self, token: str, enrollment_id: str
    ) -> TotpEnrollment | None:
        """The enrollment a waiting sign-in started, to show its secret again.

        After a wrong first code, so the user need not add the authenticator
        a second time. ``None`` once it has expired or been confirmed.
        """
        challenge = self.load_challenge(token)
        enrollment = self._load_enrollment(enrollment_id)
        if (
            challenge is None
            or enrollment is None
            or enrollment.session_id != _challenge_binding(token)
        ):
            return None
        user = self.accounts_storage.find_user_by_id(challenge.user_id)
        secret = self.cipher.decrypt(enrollment.secret)
        if user is None or secret is None:
            return None
        return self._enrollment(user, enrollment_id, secret, enrollment.expires_at)

    def confirm_challenge_enrollment(
        self, token: str, *, enrollment_id: str, code: str
    ) -> TotpConfirmation:
        """Store the authenticator a waiting sign-in set up.

        Its first code is the sign-in's second factor: the challenge then
        finishes through ``verify_challenge`` without another one.
        """
        key = _CHALLENGE_KEY.format(digest=digest(token))
        # Taken while the code is checked, as verify_challenge takes it.
        challenge = _parse_challenge(self.secondary_storage.pop(key))
        if challenge is None or self.revoked(challenge):
            raise invalid_challenge()
        if not challenge.enrollment or challenge.passed:
            self._put_back(key, challenge)
            raise invalid_challenge()
        user = self.accounts_storage.find_user_by_id(challenge.user_id)
        if user is None or self.storage.list_factors(user.id):
            raise invalid_challenge()
        try:
            confirmation, marker = self._confirm_enrollment(
                user,
                bound_to=_challenge_binding(token),
                enrollment_id=enrollment_id,
                code=code,
            )
        except Exception:
            # A wrong code, or an enrollment that expired: try again.
            self._put_back(key, challenge)
            raise
        if not confirmation.enabled_mfa:
            # Another sign-in confirmed the user's first factor between the
            # check above and this one's write. This one proved no second
            # factor, so its authenticator goes and the sign-in ends. Its
            # mfa.factor.create after hook has run, or will, for a factor
            # that is gone: the mfa.factor.delete hooks are for a user's own
            # removal, and do not run here.
            self.storage.delete_factor(
                user_id=user.id, factor_id=confirmation.factor.id
            )
            raise invalid_challenge()
        # Confirming the first factor revoked the user's waiting sign-ins.
        # This one goes on under the marker that wrote, not the one stored
        # now, so a revocation since then still ends it. One that ran while
        # the factor was stored is not seen: it found no session of this
        # sign-in, and the authenticator it would have stopped is stored.
        self._put_back(
            key,
            challenge.model_copy(update={"passed": "totp", "revoked_marker": marker}),
        )
        return confirmation

    def regenerate_recovery_codes(
        self, user: User, *, authenticated_at: datetime | None
    ) -> list[str]:
        self.require_recent_authentication(user, authenticated_at)
        codes = generate_recovery_codes()
        # The storage checks for a factor in the replacement's transaction, so
        # removing the last factor at the same time cannot leave codes behind.
        if not self.storage.replace_recovery_codes(
            user.id, [hash_recovery_code(c) for c in codes], created_at=_now()
        ):
            raise CrossAuthException(
                "mfa_not_enabled", "Two-factor authentication is not turned on"
            )
        regenerated = AfterMFARecoveryCodesRegenerateEvent(
            user_id=str(user.id), count=len(codes)
        )
        self.storage.on_commit(
            lambda: self.hooks.run_after("mfa.recovery_codes.regenerate", regenerated)
        )
        return codes

    def remove_factor(
        self, user: User, factor_id: str, *, authenticated_at: datetime | None
    ) -> MFAStatus:
        self.require_recent_authentication(user, authenticated_at)
        factor = next(
            (
                f
                for f in self.storage.list_factors(user.id)
                if str(f.id) == str(factor_id)
            ),
            None,
        )
        if factor is None:
            raise _factor_not_found()
        self.hooks.run_before(
            "mfa.factor.delete",
            BeforeMFAFactorDeleteEvent(
                user=UserSnapshot.of(user), factor_id=factor.id, type=factor.type
            ),
        )
        # Counted in the deletion's transaction, which also removed the
        # recovery codes with the last factor.
        left = self.storage.delete_factor(user_id=user.id, factor_id=factor.id)
        if left is None:
            raise _factor_not_found()
        deleted = AfterMFAFactorDeleteEvent(
            user_id=str(user.id),
            factor_id=factor.id,
            type=factor.type,
            mfa_enabled=left > 0,
        )
        self.storage.on_commit(
            lambda: self.hooks.run_after("mfa.factor.delete", deleted)
        )
        return self.status(user.id)


def _parse_challenge(raw: str | None) -> Challenge | None:
    if raw is None:
        return None
    try:
        challenge = Challenge.model_validate_json(raw)
    except ValidationError:
        return None
    return None if challenge.expires_at < _now() else challenge


def _require_one_code(code: str | None, recovery_code: str | None) -> None:
    if (code is None) == (recovery_code is None):
        raise CrossAuthException(
            "invalid_request", "Give exactly one of code and recovery_code"
        )


def invalid_challenge() -> CrossAuthException:
    return CrossAuthException(
        "invalid_challenge",
        "This sign-in has expired; sign in again",
    )


def _enrollment_required() -> CrossAuthException:
    return CrossAuthException(
        "mfa_enrollment_required",
        "Set up two-factor authentication to finish signing in",
        status_code=403,
    )


def _enrollment_not_found() -> CrossAuthException:
    return CrossAuthException(
        "enrollment_not_found", "Start setting up the authenticator again"
    )


def _factor_not_found() -> CrossAuthException:
    return CrossAuthException("factor_not_found", "No such factor", status_code=404)


def _challenge_binding(token: str) -> str:
    """What an enrollment started by a waiting sign-in is bound to."""
    return f"challenge:{digest(token)}"
