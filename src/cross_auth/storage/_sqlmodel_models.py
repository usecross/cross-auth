"""Shared fields and application-defined attributes for SQLModel adapters."""

from datetime import datetime
from typing import TYPE_CHECKING, Any

from sqlmodel import Field, SQLModel

from cross_auth._storage import SessionStatus, session_status


class SQLModelSession(SQLModel):
    """Session fields; subclasses declare their primary key and user ID column."""

    # IDs belong to the application's schema. Declaring them only for typing
    # avoids imposing a SQL type, primary-key strategy, or foreign-key target.
    # Storage construction checks that the concrete table exposes them.
    if TYPE_CHECKING:
        id: Any
        user_id: Any

    token_hash: str = Field(unique=True, index=True)
    created_at: datetime
    updated_at: datetime
    expires_at: datetime
    last_active_at: datetime | None = None
    revoked_at: datetime | None = None
    client_id: str | None = None
    client_name: str | None = None
    user_agent: str | None = None
    ip: str | None = None
    login_method: str | None = None
    # The second factor the sign-in passed: "totp", "recovery_code" or None.
    mfa_method: str | None = None

    @property
    def status(self) -> SessionStatus:
        return session_status(self)


class SQLModelUser(SQLModel):
    """User fields; subclasses supply ID and verification.

    ``email_verified`` may be a column or a writable property. ``email`` is a
    nullable column; a table may redeclare it as a required ``str``.
    Social-account access is provided by the storage adapter and does not
    require a user relationship.
    """

    if TYPE_CHECKING:
        id: Any

        @property
        def email_verified(self) -> bool: ...

        @email_verified.setter
        def email_verified(self, value: bool) -> None: ...

        email: Any
    else:
        email: str | None = Field(index=True)

    hashed_password: str | None = None

    @property
    def has_usable_password(self) -> bool:
        return self.hashed_password is not None


class SQLModelSocialAccount(SQLModel):
    """Identity fields; subclasses supply IDs and provider credential fields.

    Credential fields can be columns or read-only properties. Mapped credential
    timestamps are labeled UTC on reads; properties must themselves return
    timezone-aware datetimes or None, including when backed by naive columns.
    When credentials are not persisted, configure
    ``excluded_social_account_fields`` on the store. Identity uniqueness and
    foreign-key constraints belong to the application.
    """

    if TYPE_CHECKING:
        id: Any
        user_id: Any

        @property
        def access_token(self) -> str | None: ...

        @property
        def refresh_token(self) -> str | None: ...

        @property
        def access_token_expires_at(self) -> datetime | None: ...

        @property
        def refresh_token_expires_at(self) -> datetime | None: ...

        @property
        def scope(self) -> str | None: ...

    provider: str
    provider_user_id: str
    provider_email: str | None = None
    provider_email_verified: bool | None = None
    is_login_method: bool = True


class SQLModelMFAFactor(SQLModel):
    """A confirmed second factor; subclasses declare ``id`` and ``user_id``.

    ``data`` holds the type's own fields as JSON (for TOTP, the encrypted
    secret), so later factor types need no new columns. Declare it with a
    JSON column, as ``sa_column=Column(JSON)``.
    """

    if TYPE_CHECKING:
        id: Any
        user_id: Any
        data: dict[str, Any]

    type: str
    name: str | None = None
    last_used_step: int | None = None
    created_at: datetime
    last_used_at: datetime | None = None
    failed_attempts: int = 0
    locked_until: datetime | None = None


class SQLModelRecoveryCode(SQLModel):
    """One hashed recovery code; subclasses declare ``id`` and ``user_id``."""

    if TYPE_CHECKING:
        id: Any
        user_id: Any

    code_hash: str = Field(index=True)
    created_at: datetime
    used_at: datetime | None = None
