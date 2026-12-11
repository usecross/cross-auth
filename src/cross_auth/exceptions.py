from typing import Literal


class CrossAuthException(Exception):
    def __init__(
        self,
        error: str,
        error_description: str | None = None,
        status_code: int = 400,
    ) -> None:
        super().__init__(error)
        self.error = error
        self.error_description = error_description
        self.status_code = status_code


DeviceCodeErrorCode = Literal[
    "authorization_pending",
    "slow_down",
    "access_denied",
    "expired_token",
    "invalid_grant",
    "invalid_client",
]


class DeviceCodeError(CrossAuthException):
    """The device grant's own answer to a poll that gets no token.

    ``CrossAuth.redeem_device_code`` raises it, and ``/token`` sends it as an
    OAuth error. ``error`` is one of RFC 8628 section 3.5's codes:
    ``authorization_pending`` until the user decides, ``slow_down`` for a poll
    sooner than the interval, ``access_denied`` once the user denied the
    request or the session that approved it ended, and ``expired_token`` once
    the request expired or a poll consumed its decision. It is
    ``invalid_grant`` for a device code issued to another client and
    ``invalid_client`` for a client that is not registered.

    The device polls again after ``authorization_pending`` and ``slow_down``,
    and stops after the others.
    """

    error: DeviceCodeErrorCode

    def __init__(
        self, error: DeviceCodeErrorCode, error_description: str | None = None
    ) -> None:
        super().__init__(error, error_description)


class InvalidCursorError(ValueError):
    """Raised when a session pagination cursor is malformed, tampered with, or
    was created under a different ordering than the current request.

    Custom ``SessionStorage`` implementations should raise this from
    ``list_for_user`` too, so applications can map bad cursors to a 400
    response without caring which storage backend is configured."""


class MFARequired(CrossAuthException):
    """A sign-in passed its first factor and now needs a second one.

    Nothing was issued. ``challenge`` is the single-use token to finish the
    sign-in with, through ``CrossAuth.complete_mfa_login`` or
    ``complete_mfa_token_login``. ``methods`` lists what the user can answer
    with: ``"totp"`` and, when they have codes left, ``"recovery_code"``.

    ``enrollment_required`` is True when ``requires_mfa`` asks for a second
    factor the user does not have yet. ``methods`` is then empty: the user
    sets up an authenticator with the challenge
    (``start_totp_enrollment(challenge=...)``), and the sign-in finishes
    without another code.
    """

    def __init__(
        self,
        *,
        user_id: str,
        login_method: str | None,
        methods: list[str],
        challenge: str,
        enrollment_required: bool = False,
    ) -> None:
        super().__init__(
            "mfa_required",
            "This sign-in needs a second factor",
            status_code=401,
        )
        self.user_id = user_id
        self.login_method = login_method
        self.methods = methods
        self.enrollment_required = enrollment_required
        self.challenge = challenge
