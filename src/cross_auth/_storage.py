from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import datetime, timezone
from typing import Any, Literal, TypedDict

from pydantic import AwareDatetime
from typing_extensions import Protocol, runtime_checkable

from ._password import PasswordHasher

DisconnectResult = Literal["disconnected", "not_found", "last_login_method"]

SessionStatus = Literal["active", "expired", "revoked"]

CommitCallback = Callable[[], None]
"""Work to run once a storage write is durable, such as after hooks."""
SessionListOrder = Literal[
    "updated_at_desc",
    "updated_at_asc",
    "created_at_desc",
    "created_at_asc",
    "expires_at_desc",
    "expires_at_asc",
]


class SocialAccount(Protocol):
    # Data members on this and the other record protocols are read-only
    # properties: core only reads them, and a plain protocol attribute would
    # demand an exact invariant match where a property lets concrete models
    # narrow the type (e.g. `provider_email_verified: bool`).
    @property
    def id(self) -> Any: ...

    @property
    def user_id(self) -> Any: ...

    @property
    def provider_user_id(self) -> str: ...

    @property
    def provider(self) -> str: ...

    @property
    def provider_email(self) -> str | None: ...

    @property
    def provider_email_verified(self) -> bool | None: ...

    @property
    def is_login_method(self) -> bool: ...

    # Provider credentials. Core already writes these through
    # update_social_account/create_social_account kwargs; declaring them
    # readable lets token-less sign-ins preserve stored values.
    @property
    def access_token(self) -> str | None: ...

    @property
    def refresh_token(self) -> str | None: ...

    @property
    def access_token_expires_at(self) -> AwareDatetime | None: ...

    @property
    def refresh_token_expires_at(self) -> AwareDatetime | None: ...

    @property
    def scope(self) -> str | None: ...


class User(Protocol):
    @property
    def id(self) -> Any: ...

    # Apps may hold users without an email, including when providers withhold it.
    @property
    def email(self) -> str | None: ...

    @property
    def email_verified(self) -> bool: ...

    @property
    def hashed_password(self) -> str | None: ...

    @property
    def has_usable_password(self) -> bool: ...


@runtime_checkable
class PasswordStorage(Protocol):
    """An accounts storage that can store new passwords.

    ``CrossAuth.change_password`` needs one; other accounts storages need not
    implement it.
    """

    def set_password(
        self, user_id: Any, password: str, *, password_hasher: PasswordHasher
    ) -> User | None:
        """Store ``password`` as the user's password and return the updated user.

        Store ``password_hasher.hash(password)`` in ``hashed_password``:
        Cross-Auth passes the hasher it verifies passwords with, so the stored
        hash is one its checks read. Let what ``hash`` raises propagate before
        writing anything. Return ``None`` without writing if the user is not
        found. Commit before returning, or join the application transaction
        ``on_commit`` follows.
        """
        ...


@runtime_checkable
class PasswordHashStorage(Protocol):
    """An accounts storage that can replace a password hash it still stores.

    With a ``RehashingPasswordHasher``, ``authenticate`` and the password grant
    store the upgraded hash of a password that matched an outdated one. Other
    accounts storages need not implement it; their hashes are left as they are.
    """

    def replace_password_hash(
        self, user_id: Any, *, old_hash: str, new_hash: str
    ) -> bool:
        """Store ``new_hash`` as the user's ``hashed_password`` if it is still
        ``old_hash``, and return whether it did.

        Compare and write in one statement, such as ``UPDATE ... WHERE
        hashed_password = :old_hash``: a password changed since the sign-in
        read ``old_hash`` must keep its new hash. Return ``False`` without
        writing when the user is not found or the hash differs. Commit before
        returning, or join the application transaction ``on_commit`` follows.
        """
        ...


class SecondaryStorage(Protocol):
    def set(self, key: str, value: str, ttl: int | None = None) -> None:
        """Store a value.

        ``ttl`` is in seconds and must be enforced when provided; for some keys
        it is the only thing that expires the stored value.
        """
        ...

    def get(self, key: str) -> str | None: ...

    def delete(self, key: str) -> None: ...

    def pop(self, key: str) -> str | None:
        """Atomically get and delete a key. Returns None if key doesn't exist."""
        ...


class SessionRecord(Protocol):
    @property
    def id(self) -> Any: ...

    @property
    def user_id(self) -> Any: ...

    @property
    def created_at(self) -> AwareDatetime: ...

    @property
    def updated_at(self) -> AwareDatetime: ...

    @property
    def expires_at(self) -> AwareDatetime: ...

    @property
    def last_active_at(self) -> AwareDatetime | None: ...

    @property
    def revoked_at(self) -> AwareDatetime | None: ...

    @property
    def client_id(self) -> str | None: ...

    @property
    def client_name(self) -> str | None: ...

    @property
    def user_agent(self) -> str | None: ...

    @property
    def ip(self) -> str | None: ...

    @property
    def login_method(self) -> str | None:
        """How the user signed in: ``"password"`` or a social provider's id."""
        ...

    @property
    def mfa_method(self) -> str | None:
        """The second factor the sign-in passed: ``"totp"``, ``"recovery_code"``
        or ``None`` when it needed none."""
        ...

    @property
    def status(self) -> SessionStatus: ...


class SessionListResult(Protocol):
    # Read-only properties so implementations can return concrete model types
    # (e.g. list[MySessionRecord]) covariantly; a plain attribute would demand
    # an invariant match that no concrete implementation can satisfy.
    @property
    def records(self) -> Sequence[SessionRecord]: ...

    @property
    def next_cursor(self) -> str | None: ...


def session_status(
    record: SessionRecord,
    *,
    now: datetime | None = None,
) -> SessionStatus:
    """Derive a session's status from its revocation and expiry timestamps.

    This is the single source of truth for the active/expired/revoked state
    machine: storage implementations and ``SessionRecord.status`` properties
    should delegate here rather than re-deriving it. A session is ``active``
    up to and including the exact expiry instant. Naive datetimes are assumed
    to be UTC; ``now`` defaults to the current UTC time.
    """
    if record.revoked_at is not None:
        return "revoked"
    if now is None:
        now = datetime.now(tz=timezone.utc)
    elif now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    expires_at = record.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    return "expired" if now > expires_at else "active"


class SessionStorage(Protocol):
    def create(
        self,
        *,
        token_hash: str,
        user_id: Any,
        created_at: AwareDatetime,
        updated_at: AwareDatetime,
        expires_at: AwareDatetime,
        client_id: str | None = None,
        client_name: str | None = None,
        user_agent: str | None = None,
        ip: str | None = None,
        last_active_at: AwareDatetime | None = None,
        login_method: str | None = None,
        mfa_method: str | None = None,
    ) -> SessionRecord: ...

    def get(
        self,
        *,
        token_hash: str,
        now: AwareDatetime,
    ) -> SessionRecord | None: ...

    def get_any(self, session_id: Any) -> SessionRecord | None: ...

    def list_for_user(
        self,
        user_id: Any,
        *,
        now: AwareDatetime,
        status: SessionStatus | None = None,
        order_by: SessionListOrder = "updated_at_desc",
        limit: int = 50,
        cursor: str | None = None,
    ) -> SessionListResult: ...

    def refresh(
        self,
        session_id: Any,
        *,
        updated_at: AwareDatetime,
        expires_at: AwareDatetime,
        last_active_at: AwareDatetime | None = None,
    ) -> SessionRecord | None:
        """Atomically roll forward a session that is still active at updated_at.

        Return None without changing the row if missing, revoked, or its current
        expires_at is earlier than updated_at. If its current updated_at is
        already at or after updated_at, a concurrent refresh got there first:
        return the row without changing it, so a stale refresh never moves
        expires_at backwards. When last_active_at is None, preserve the stored
        value rather than clearing it, and keep a stored last_active_at later
        than the one supplied, which a concurrent use may have recorded.
        """
        ...

    def revoke(
        self,
        session_id: Any,
        *,
        revoked_at: AwareDatetime,
    ) -> bool:
        """Revoke the session if it is still active at revoked_at.

        A missing, revoked or expired session is left unchanged, so an
        expired session keeps its ``expired`` status. Return whether the
        session was revoked.
        """
        ...

    def revoke_all_for_user(
        self,
        user_id: Any,
        *,
        revoked_at: AwareDatetime,
        except_session_id: Any | None = None,
    ) -> int:
        """Revoke the user's sessions that are still active at revoked_at.

        Leave except_session_id, revoked sessions and expired sessions
        unchanged. Return how many sessions were revoked.
        """
        ...

    def on_commit(self, callback: CommitCallback) -> None:
        """Run callback once the writes this storage just returned are committed.

        Core calls this after a successful write to deliver its after hooks.
        An adapter whose operations commit before returning calls callback
        immediately. An adapter whose writes join an application transaction
        calls it after the outermost transaction commits (not after an inner
        savepoint) and drops it if that transaction rolls back. Let callback
        exceptions propagate; they cannot undo the committed write.
        """
        ...


@runtime_checkable
class SessionActivityStorage(Protocol):
    """A session storage that can record a session's use between refreshes.

    With one, a session's ``last_active_at`` follows its use, as
    ``activity_interval`` sets. Other session storages need not implement it:
    their sessions' ``last_active_at`` moves only at sign-in and on a sliding
    refresh.
    """

    def record_activity(
        self,
        session_id: Any,
        *,
        last_active_at: AwareDatetime,
        since: AwareDatetime,
    ) -> SessionRecord | None:
        """Atomically set last_active_at on a session last active at or before since.

        Update only a session that is not revoked, whose expires_at is not
        earlier than last_active_at, and whose stored last_active_at is null or
        at or before since; leave every other field unchanged. Concurrent
        requests then record a use once, and never move last_active_at
        backwards. Return the updated session, or None if it was not updated.

        Keep it best-effort: on a database error, log it and return None, so
        a failed write does not fail the request using the session. Cross-Auth
        does not catch what this raises.
        """
        ...


class UserCreate(TypedDict):
    user_info: dict[str, Any]
    email: str
    email_verified: bool
    extra_fields: Mapping[str, Any] | None


class SocialAccountCreate(TypedDict):
    user_id: Any
    provider: str
    provider_user_id: str
    access_token: str | None
    refresh_token: str | None
    access_token_expires_at: datetime | None
    refresh_token_expires_at: datetime | None
    scope: str | None
    user_info: dict[str, Any]
    provider_email: str | None
    provider_email_verified: bool | None
    is_login_method: bool
    extra_fields: Mapping[str, Any] | None


class AccountsStorage(Protocol):
    def find_user_by_email(self, email: str) -> User | None: ...

    def find_user_by_id(self, id: Any) -> User | None: ...

    def find_social_account(
        self,
        *,
        provider: str,
        provider_user_id: str,
        user_id: Any | None = None,
        is_login_method: bool | None = None,
    ) -> SocialAccount | None:
        """Find a connection using all supplied filters.

        Callers resolving a user must select by user_id or is_login_method=True;
        an unscoped identity can have multiple connections when sharing is enabled.
        Raise on ambiguous results instead of selecting an arbitrary row.
        """
        ...

    def has_social_account(self, *, provider: str, provider_user_id: str) -> bool:
        """Check global existence, including connections hidden by query filters."""
        ...

    def find_social_account_by_id(
        self,
        social_account_id: Any,
    ) -> SocialAccount | None: ...

    def list_social_accounts(self, *, user_id: Any) -> Iterable[SocialAccount]: ...

    def create_user_with_identity(
        self,
        *,
        user: UserCreate,
        identity: Callable[[User], SocialAccountCreate],
    ) -> tuple[User, SocialAccount]:
        """Create a user and its first identity in one transaction.

        Call identity once with the new user and its generated ID, before commit.
        The returned identity must belong to that user. Roll back both records
        if construction, validation, or persistence fails. Both records and
        application rows created by the builder must participate in the same
        database transaction; a shared storage session alone is not enough when
        models route to different databases. Return after committing both
        records, or after writing both in the application transaction that
        on_commit follows; callers then schedule after-create
        hooks with on_commit. The callback must not open independent storage
        sessions while this transaction is active.
        """
        ...

    def create_social_account(
        self,
        *,
        user_id: Any,
        provider: str,
        provider_user_id: str,
        access_token: str | None,
        refresh_token: str | None,
        access_token_expires_at: datetime | None,
        refresh_token_expires_at: datetime | None,
        scope: str | None,
        user_info: dict[str, Any],
        provider_email: str | None,
        provider_email_verified: bool | None,
        is_login_method: bool,
        extra_fields: Mapping[str, Any] | None = None,
    ) -> SocialAccount:
        """Atomically attach an identity, rejecting conflicting ownership.

        A user has at most one connection per identity, and an identity has at
        most one login owner. The database schema determines whether multiple
        users may connect the same identity. Never reassign an existing row.
        Failed inserts may propagate the storage backend's integrity error.
        A same-owner retry returns the existing row without updating credentials.
        Reject attempts to implicitly promote an existing connection to login.
        """
        ...

    def update_social_account(
        self,
        social_account_id: Any,
        *,
        access_token: str | None,
        refresh_token: str | None,
        access_token_expires_at: datetime | None,
        refresh_token_expires_at: datetime | None,
        scope: str | None,
        user_info: dict[str, Any],
        provider_email: str | None,
        provider_email_verified: bool | None,
        enable_login: bool = False,
        extra_fields: Mapping[str, Any] | None = None,
    ) -> SocialAccount:
        """Update credentials and optionally enable login in one atomic write.

        enable_login=True promotes an existing verified connection to a login
        method. False preserves its current eligibility; it never disables login.
        Enforce one login owner per identity, including concurrent promotions,
        and roll back credentials if promotion fails. Database integrity errors
        may propagate when concurrent writes conflict.
        """
        ...

    def disconnect_social_account(
        self,
        *,
        user_id: Any,
        provider: str,
        social_account_id: Any,
    ) -> DisconnectResult:
        """Atomically check current login alternatives and disconnect an account.

        Re-read the user and account, enforcing ownership, provider, and storage
        visibility. Return not_found if either is missing or inaccessible.
        Serialize same-user disconnects so they cannot remove the last login
        method together. A connected-only account may always be disconnected.
        """
        ...

    def on_commit(self, callback: CommitCallback) -> None:
        """Run callback once the writes this storage just returned are committed.

        Core calls this after a successful write to deliver its after hooks.
        An adapter whose operations commit before returning calls callback
        immediately. An adapter whose writes join an application transaction
        calls it after the outermost transaction commits (not after an inner
        savepoint) and drops it if that transaction rolls back. Let callback
        exceptions propagate; they cannot undo the committed write.
        """
        ...


class MFAFactor(Protocol):
    """A second factor a user has confirmed, such as an authenticator app."""

    @property
    def id(self) -> Any: ...

    @property
    def user_id(self) -> Any: ...

    @property
    def type(self) -> str:
        """``"totp"``; later also ``"webauthn"``."""
        ...

    @property
    def name(self) -> str | None: ...

    @property
    def data(self) -> Mapping[str, Any]:
        """The type's own fields. TOTP keeps its encrypted ``secret`` here."""
        ...

    @property
    def last_used_step(self) -> int | None:
        """The last TOTP time step accepted, so a code is never used twice."""
        ...

    @property
    def created_at(self) -> AwareDatetime: ...

    @property
    def last_used_at(self) -> AwareDatetime | None: ...

    @property
    def failed_attempts(self) -> int: ...

    @property
    def locked_until(self) -> AwareDatetime | None: ...


class MFAStorage(Protocol):
    """Stores second factors and recovery codes. It holds no 2FA rules.

    Cross Auth's ``_mfa`` module decides everything; a storage only reads and
    writes rows. Each method commits before it returns, or joins the
    application's transaction, as Django's storage does inside ``atomic()``:
    then a successful return is not durable until that transaction commits,
    and a rollback undoes it, a new factor and its recovery codes included.

    ``create_factor``, ``delete_factor``, ``replace_recovery_codes``,
    ``record_failure``, ``lock`` and ``reset_failures`` each run in one
    transaction that first locks something per user, such as the user row,
    so that two of them for the same user run one after the other. A new
    factor copies the lockout state, so changing that state under the same
    lock keeps every factor's copy alike.

    Take that user lock before any factor or recovery-code row, in every
    method that writes them, ``claim_totp_step`` and ``use_recovery_code``
    included, whenever the write may hold its row locks past the call, as in
    an application's transaction. A passing code resets the failures next,
    under the user lock, so a write that held a factor or code row first
    could deadlock with one that holds the user lock and waits for that row.
    """

    def list_factors(self, user_id: Any) -> Sequence[MFAFactor]: ...

    def create_factor(
        self,
        *,
        user_id: Any,
        type: str,
        name: str | None,
        data: Mapping[str, Any],
        created_at: AwareDatetime,
        last_used_step: int | None = None,
        recovery_code_hashes: Sequence[str] = (),
    ) -> tuple[MFAFactor, bool]:
        """Add a factor; return it and whether it is the user's first.

        For the first factor, also replace the user's recovery codes with
        ``recovery_code_hashes``, in the same transaction.
        """
        ...

    def delete_factor(self, *, user_id: Any, factor_id: Any) -> int | None:
        """Delete the user's factor; return how many factors they have left.

        ``None`` if no such factor is theirs. Deleting the last factor deletes
        the user's recovery codes with it.
        """
        ...

    def claim_totp_step(
        self,
        factor_id: Any,
        *,
        step: int,
        used_at: AwareDatetime,
        data: Mapping[str, Any] | None = None,
    ) -> bool:
        """Atomically record ``step`` as used, if it is later than the stored one.

        Set ``last_used_step`` and ``last_used_at`` only when ``last_used_step``
        is null or less than ``step``. Return whether the row changed, so two
        requests with the same code cannot both succeed. ``data``, when given,
        replaces the factor's ``data`` in the same write: its secret,
        encrypted again with the current key.
        """
        ...

    def rewrite_factor_data(
        self, rewrite: Callable[[MFAFactor], Mapping[str, Any] | None]
    ) -> int:
        """Store new ``data`` for the factors that ``rewrite`` returns it for.

        Call ``rewrite`` with every stored factor, of every user, and replace
        the ``data`` of each one it does not return ``None`` for. Return how
        many were replaced. For encrypting every secret again after a key
        change: read the factors a batch at a time rather than all at once.
        """
        ...

    def record_failure(self, user_id: Any) -> int:
        """Atomically add one to the user's failed attempts and return the count.

        The count is kept on every factor row of the user.
        """
        ...

    def lock(self, user_id: Any, *, until: AwareDatetime) -> None:
        """Set ``locked_until`` on the user's factors and reset the count."""
        ...

    def reset_failures(self, user_id: Any) -> None:
        """Reset the failed attempts and clear ``locked_until``."""
        ...

    def count_recovery_codes(self, user_id: Any) -> int:
        """How many of the user's recovery codes are unused."""
        ...

    def replace_recovery_codes(
        self, user_id: Any, code_hashes: Sequence[str], *, created_at: AwareDatetime
    ) -> bool:
        """Delete the user's recovery codes and store these hashes instead.

        Change nothing and return ``False`` when the user has no factor.
        """
        ...

    def use_recovery_code(
        self, user_id: Any, code_hash: str, *, used_at: AwareDatetime
    ) -> bool:
        """Atomically mark an unused code as used; return whether one was."""
        ...

    def on_commit(self, callback: CommitCallback) -> None:
        """Run callback once the writes this storage just returned are committed.

        Core delivers the after hooks of factor and recovery-code changes this
        way. A storage whose operations commit before returning calls it now.
        One that joins an application transaction calls it after the outermost
        transaction commits (not after an inner savepoint) and drops it if
        that transaction rolls back, so no after hook reports a change that
        did not last.
        """
        ...
