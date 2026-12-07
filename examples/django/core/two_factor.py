"""The rule behind ``REQUIRE_2FA=1`` (see ``config/settings.py``)."""

from django.contrib.auth.base_user import AbstractBaseUser


def require_two_factor(user: AbstractBaseUser, login_method: str | None) -> bool:
    """Ask every sign-in for a second factor.

    ``CROSS_AUTH["MFA"]["requires_mfa"]`` decides alone, so returning True
    covers Google and Django's own logins alike. A user without an
    authenticator is not refused: their sign-in waits on the verify page
    while they set one up (``core.views.two_factor_verify``).
    """
    return True
