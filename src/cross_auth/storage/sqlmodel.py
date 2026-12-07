from __future__ import annotations

import copy
import logging
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, ClassVar, Generic, Self, TypeVar, overload

try:
    from sqlalchemy import (
        BigInteger,
        SmallInteger,
        and_,
        case,
        delete,
        inspect,
        or_,
        update,
    )
    from sqlalchemy.engine import Connection
    from sqlalchemy.exc import IntegrityError, SQLAlchemyError
    from sqlalchemy.orm.attributes import set_committed_value
    from sqlmodel import Session, SQLModel, col, select
    from sqlmodel.sql.expression import SelectOfScalar
except ImportError as exc:  # pragma: no cover - exercised only without the extra
    raise ImportError(
        "cross_auth.storage.sqlmodel requires SQLModel. "
        "Install it with: pip install 'cross-auth[sqlmodel]'"
    ) from exc

from cross_auth._password import PasswordHasher
from cross_auth._storage import (
    CommitCallback,
    DisconnectResult,
    SessionListOrder,
    SessionStatus,
    SocialAccountCreate,
    User,
    UserCreate,
)
from cross_auth.exceptions import CrossAuthException, InvalidCursorError
from cross_auth.storage._cursor import decode_cursor, encode_cursor
from cross_auth.storage._sqlmodel_models import (
    SQLModelMFAFactor,
    SQLModelRecoveryCode,
    SQLModelSession,
    SQLModelSocialAccount,
    SQLModelUser,
)

logger = logging.getLogger(__name__)

SessionModelT = TypeVar("SessionModelT", bound=SQLModelSession)
UserModelT = TypeVar("UserModelT", bound=SQLModelUser)
SocialAccountModelT = TypeVar("SocialAccountModelT", bound=SQLModelSocialAccount)
RecordT = TypeVar("RecordT", bound=SQLModel)
MFAFactorModelT = TypeVar("MFAFactorModelT", bound=SQLModelMFAFactor)
RecoveryCodeModelT = TypeVar("RecoveryCodeModelT", bound=SQLModelRecoveryCode)

_ORDER_FIELDS: dict[SessionListOrder, tuple[str, bool]] = {
    # order_by -> (attribute name, descending?)
    "updated_at_desc": ("updated_at", True),
    "updated_at_asc": ("updated_at", False),
    "created_at_desc": ("created_at", True),
    "created_at_asc": ("created_at", False),
    "expires_at_desc": ("expires_at", True),
    "expires_at_asc": ("expires_at", False),
}

# SQLModel silently ignores unknown constructor kwargs. Credential fields must
# be mapped unless the application explicitly opts out of persisting them.
_SOCIAL_ACCOUNT_WRITE_FIELDS = (
    "access_token",
    "refresh_token",
    "access_token_expires_at",
    "refresh_token_expires_at",
    "scope",
)

_SOCIAL_ACCOUNT_STANDARD_FIELDS = frozenset(
    {
        "user_id",
        "provider",
        "provider_user_id",
        "access_token",
        "refresh_token",
        "access_token_expires_at",
        "refresh_token_expires_at",
        "scope",
        "provider_email",
        "provider_email_verified",
        "is_login_method",
    }
)

_USER_STANDARD_FIELDS = frozenset({"email", "email_verified"})

# Sentinel for ids that cannot possibly match the column type (e.g. "abc"
# against an integer primary key).
_NO_MATCH = object()


def _construct_record(model: type[RecordT], **values: object) -> RecordT:
    """Construct a concrete model with application-defined fields from hooks."""
    return model(**values)


def _column(model: type[SQLModel], field: str) -> Any:
    # Resolve by the mapped attribute name, not ``__table__.columns`` — that
    # collection is keyed by the database column name, which diverges from the
    # attribute when a column is renamed via ``sa_column``. The mapper's column
    # collection is keyed by the attribute, so it resolves either way (and still
    # returns None for non-column attributes such as a ``status`` property).
    return inspect(model).columns.get(field)


@overload
def _bind_datetime(model: type[SQLModel], field: str, value: datetime) -> datetime: ...


@overload
def _bind_datetime(model: type[SQLModel], field: str, value: None) -> None: ...


def _bind_datetime(
    model: type[SQLModel], field: str, value: datetime | None
) -> datetime | None:
    """Normalize an inbound datetime for one of ``model``'s columns.

    Values are converted to UTC. For timezone-naive columns the tzinfo is then
    stripped so the UTC wall time is stored and compared as-is — otherwise
    PostgreSQL converts aware parameters through the connection's TimeZone
    before dropping the offset, silently shifting every stored timestamp.
    """
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    value = value.astimezone(timezone.utc)
    column = _column(model, field)
    if column is not None and not getattr(column.type, "timezone", False):
        return value.replace(tzinfo=None)
    return value


def _int_column_range(column_type: Any) -> tuple[int, int]:
    """Signed integer range representable by an int-typed column.

    BigInteger and SmallInteger both subclass Integer, so they must be
    checked before falling back to the plain-Integer (32-bit) range.
    """
    if isinstance(column_type, BigInteger):
        bits = 64
    elif isinstance(column_type, SmallInteger):
        bits = 16
    else:
        bits = 32
    return -(2 ** (bits - 1)), 2 ** (bits - 1) - 1


def _coerce_id(model: type[SQLModel], field: str, value: object) -> object:
    """Coerce an externally-supplied id to the column's Python type.

    HTTP path params arrive as strings; comparing a text parameter against an
    int or UUID column raises a database error on PostgreSQL (SQLite silently
    matches nothing). Returns ``_NO_MATCH`` when the value cannot possibly
    match any row, so callers can answer ``None`` instead of crashing.
    """
    column = _column(model, field)
    if column is None or value is None:
        return value
    try:
        python_type = column.type.python_type
    except NotImplementedError:
        return value
    if python_type is int:
        if isinstance(value, str):
            try:
                value = int(value)
            except ValueError:
                return _NO_MATCH
        if not isinstance(value, int):
            # e.g. a uuid.UUID id decoded from a crafted pagination cursor —
            # comparing it against an int column would otherwise reach the
            # database as `integer < uuid`, raising ProgrammingError on
            # PostgreSQL.
            return _NO_MATCH
        low, high = _int_column_range(column.type)
        if not (low <= value <= high):
            # Outside the column type's representable range: passed through,
            # this raises DataError (PostgreSQL) or OverflowError (SQLite) at
            # the driver instead of matching no row.
            return _NO_MATCH
        return value
    if python_type is uuid.UUID:
        if isinstance(value, str):
            try:
                return uuid.UUID(value)
            except ValueError:
                return _NO_MATCH
        if not isinstance(value, uuid.UUID):
            # e.g. an int id — comparing it against a UUID column would
            # otherwise reach the database as `uuid < integer`, raising
            # ProgrammingError on PostgreSQL.
            return _NO_MATCH
        return value
    if python_type is str and not isinstance(value, str):
        return str(value)
    return value


@overload
def _ensure_aware_datetime(value: datetime) -> datetime: ...


@overload
def _ensure_aware_datetime(value: None) -> None: ...


def _ensure_aware_datetime(value: datetime | None) -> datetime | None:
    if value is None or value.tzinfo is not None:
        return value
    return value.replace(tzinfo=timezone.utc)


def _validate_model(
    model: type[SQLModel],
    base: type[SQLModel],
    *,
    attributes: tuple[str, ...] = (),
    columns: tuple[str, ...] = ("id",),
) -> None:
    """Validate application-owned capabilities beyond the required base."""
    if not isinstance(model, type) or not issubclass(model, base):
        raise TypeError(f"{model!r} must inherit from {base.__name__}")
    if not model.model_config.get("table"):
        raise TypeError(f"{model.__name__} must be a SQLModel table model")
    for field in attributes:
        if not hasattr(model, field):
            raise TypeError(f"{model.__name__} is missing the {field!r} attribute")
    for field in columns:
        if _column(model, field) is None:
            raise TypeError(f"{model.__name__} is missing the {field!r} mapped column")


class _SQLModelStorageBase:
    """Adapter-owned sessions and commit notifications."""

    session_factory: Callable[[], Session]

    def __init__(self, *, session_factory: Callable[[], Session]):
        if not callable(session_factory):
            raise TypeError(
                f"{type(self).__name__} session_factory must be a callable "
                f"returning a new Session, got {session_factory!r}"
            )
        self.session_factory = session_factory

    def _models(self) -> tuple[type[SQLModel], ...]:
        raise NotImplementedError

    def on_commit(self, callback: CommitCallback) -> None:
        """Run callback now: every operation commits before it returns."""
        callback()

    @contextmanager
    def _open_session(self) -> Iterator[Session]:
        session = self.session_factory()
        # Each operation must own its transaction so that it has committed when
        # it returns and on_commit can run after hooks immediately. A session
        # joined to an application transaction would only release a savepoint
        # or leave the commit to the application, which could still roll back.
        # get_bind resolves per-model binds and routing overrides, so check
        # the bind each configured model actually writes through.
        binds = [session.bind, *map(session.get_bind, self._models())]
        if session.in_transaction() or any(
            isinstance(bind, Connection) and bind.in_transaction() for bind in binds
        ):
            raise RuntimeError(
                f"{type(self).__name__} session_factory returned a Session that "
                "is already in a transaction or bound to a Connection that is; "
                "return a new Session that owns its transaction, e.g. "
                "lambda: Session(engine)"
            )
        # Keep loaded values after commit so returned instances stay readable
        # once the session closes. Only columns that were set in Python (or
        # eager-loaded) are guaranteed readable: a column populated purely by a
        # database server-side default is not re-fetched on create, so pass its
        # value explicitly if you need it on the returned record.
        session.expire_on_commit = False
        with session:
            yield session


@overload
def _prepare_session_record(record: None) -> None: ...


@overload
def _prepare_session_record(record: SessionModelT) -> SessionModelT: ...


def _prepare_session_record(record: SessionModelT | None) -> SessionModelT | None:
    if record is not None:
        record.created_at = _ensure_aware_datetime(record.created_at)
        record.updated_at = _ensure_aware_datetime(record.updated_at)
        record.expires_at = _ensure_aware_datetime(record.expires_at)
        record.last_active_at = _ensure_aware_datetime(record.last_active_at)
        record.revoked_at = _ensure_aware_datetime(record.revoked_at)
    return record


@overload
def _prepare_social_account(record: None) -> None: ...


@overload
def _prepare_social_account(record: SocialAccountModelT) -> SocialAccountModelT: ...


def _prepare_social_account(
    record: SocialAccountModelT | None,
) -> SocialAccountModelT | None:
    if record is not None:
        for field, value in _social_account_datetimes(record).items():
            # Hydrate mapped columns without invoking application setters or
            # marking database-loaded values as an application edit.
            set_committed_value(record, field, value)
    return record


def _social_account_datetimes(record: SQLModelSocialAccount) -> dict[str, datetime]:
    """Validate property timestamps and collect mapped values needing UTC."""
    expiries = {
        "access_token_expires_at": record.access_token_expires_at,
        "refresh_token_expires_at": record.refresh_token_expires_at,
    }
    normalized: dict[str, datetime] = {}
    for field, value in expiries.items():
        if value is not None and value.tzinfo is None:
            if _column(type(record), field) is None:
                raise TypeError(
                    f"{type(record).__name__}.{field} is property-backed and must "
                    "return a timezone-aware datetime or None"
                )
            normalized[field] = _ensure_aware_datetime(value)
    return normalized


class SQLModelSessionStorage(_SQLModelStorageBase, Generic[SessionModelT]):
    """Implements cross_auth.SessionStorage for a SQLModel model.

    Subclass ``SQLModelSession`` for your table, then pass it to the constructor::

        store = SQLModelSessionStorage(
            UserSession, session_factory=lambda: Session(engine)
        )

    Or subclass (e.g. to override behaviour) and declare ``SessionModel``::

        class SessionStore(SQLModelSessionStorage[UserSession]):
            SessionModel = UserSession

    The model's datetime columns may be timezone-naive (values are stored as
    UTC wall time and labeled UTC when read back) or declared with
    ``DateTime(timezone=True)``. Configuration is validated at construction.
    Cursor pagination supports int, str and UUID IDs within the codec's
    4096-character encoded payload limit (including JSON escaping).
    """

    SessionModel: type[SessionModelT]

    def __init__(
        self,
        model: type[SessionModelT] | None = None,
        *,
        session_factory: Callable[[], Session],
    ):
        if model is not None:
            self.SessionModel = model
        super().__init__(session_factory=session_factory)
        if not hasattr(self, "SessionModel"):
            raise TypeError(
                f"{type(self).__name__} must be given the SessionModel model — "
                "pass it to the constructor or declare SessionModel on a subclass"
            )
        _validate_model(self.SessionModel, SQLModelSession, columns=("id", "user_id"))

    def _models(self) -> tuple[type[SQLModel], ...]:
        return (self.SessionModel,)

    def create(
        self,
        *,
        token_hash: str,
        user_id: object,
        created_at: datetime,
        updated_at: datetime,
        expires_at: datetime,
        client_id: str | None = None,
        client_name: str | None = None,
        user_agent: str | None = None,
        ip: str | None = None,
        last_active_at: datetime | None = None,
        login_method: str | None = None,
        mfa_method: str | None = None,
    ) -> SessionModelT:
        model = self.SessionModel
        coerced_user_id = _coerce_id(model, "user_id", user_id)
        record = _construct_record(
            model,
            token_hash=token_hash,
            user_id=user_id if coerced_user_id is _NO_MATCH else coerced_user_id,
            created_at=_bind_datetime(model, "created_at", created_at),
            updated_at=_bind_datetime(model, "updated_at", updated_at),
            expires_at=_bind_datetime(model, "expires_at", expires_at),
            client_id=client_id,
            client_name=client_name,
            user_agent=user_agent,
            ip=ip,
            last_active_at=_bind_datetime(model, "last_active_at", last_active_at),
            login_method=login_method,
            mfa_method=mfa_method,
        )
        with self._open_session() as session:
            session.add(record)
            session.commit()
        return _prepare_session_record(record)

    def get(self, *, token_hash: str, now: datetime) -> SessionModelT | None:
        model = self.SessionModel

        now_bound = _bind_datetime(model, "expires_at", now)
        with self._open_session() as session:
            statement = select(model).where(
                col(model.token_hash) == token_hash,
                col(model.revoked_at) == None,  # noqa: E711
                # A session is active up to and including the expiry instant,
                # matching cross_auth.session_status.
                col(model.expires_at) >= now_bound,
            )
            record = session.exec(statement).first()
        return _prepare_session_record(record)

    def get_any(self, session_id: object) -> SessionModelT | None:
        session_id = _coerce_id(self.SessionModel, "id", session_id)
        if session_id is _NO_MATCH:
            return None
        with self._open_session() as session:
            record = session.get(self.SessionModel, session_id)
        return _prepare_session_record(record)

    def list_for_user(
        self,
        user_id: object,
        *,
        now: datetime,
        status: SessionStatus | None = None,
        order_by: SessionListOrder = "updated_at_desc",
        limit: int = 50,
        cursor: str | None = None,
    ) -> _SessionListResult[SessionModelT]:
        if limit < 1:
            raise ValueError("limit must be >= 1")
        try:
            order_field, descending = _ORDER_FIELDS[order_by]
        except KeyError:
            raise ValueError(f"Unsupported order_by: {order_by!r}") from None
        model = self.SessionModel

        order_column = {
            "updated_at": col(model.updated_at),
            "created_at": col(model.created_at),
            "expires_at": col(model.expires_at),
        }[order_field]
        id_column = col(model.id)
        now_bound = _bind_datetime(model, "expires_at", now)

        user_id = _coerce_id(model, "user_id", user_id)
        if user_id is _NO_MATCH:
            return _SessionListResult(records=[], next_cursor=None)

        with self._open_session() as session:
            statement = select(model).where(col(model.user_id) == user_id)

            if status == "revoked":
                statement = statement.where(col(model.revoked_at) != None)  # noqa: E711
            elif status == "active":
                statement = statement.where(
                    col(model.revoked_at) == None,  # noqa: E711
                    col(model.expires_at) >= now_bound,
                )
            elif status == "expired":
                statement = statement.where(
                    col(model.revoked_at) == None,  # noqa: E711
                    col(model.expires_at) < now_bound,
                )

            if cursor is not None:
                decoded = decode_cursor(cursor)
                if decoded.order_by != order_by:
                    raise InvalidCursorError(
                        f"Cursor was created with order_by="
                        f"{decoded.order_by!r}, not {order_by!r}"
                    )
                cursor_id = _coerce_id(model, "id", decoded.row_id)
                if cursor_id is _NO_MATCH:
                    raise InvalidCursorError("Invalid session pagination cursor")
                cursor_value = _bind_datetime(model, order_field, decoded.value)
                if descending:
                    boundary = or_(
                        order_column < cursor_value,
                        and_(
                            order_column == cursor_value,
                            id_column < cursor_id,
                        ),
                    )
                else:
                    boundary = or_(
                        order_column > cursor_value,
                        and_(
                            order_column == cursor_value,
                            id_column > cursor_id,
                        ),
                    )
                statement = statement.where(boundary)

            if descending:
                statement = statement.order_by(order_column.desc(), id_column.desc())
            else:
                statement = statement.order_by(order_column.asc(), id_column.asc())

            rows = session.exec(statement.limit(limit + 1)).all()

        has_more = len(rows) > limit
        records = [_prepare_session_record(record) for record in rows[:limit]]
        next_cursor = None
        if has_more and records:
            last = records[-1]
            order_value = {
                "updated_at": last.updated_at,
                "created_at": last.created_at,
                "expires_at": last.expires_at,
            }[order_field]
            next_cursor = encode_cursor(order_by, order_value, last.id)

        return _SessionListResult(records=records, next_cursor=next_cursor)

    def refresh(
        self,
        session_id: object,
        *,
        updated_at: datetime,
        expires_at: datetime,
        last_active_at: datetime | None = None,
    ) -> SessionModelT | None:
        model = self.SessionModel

        session_id = _coerce_id(model, "id", session_id)
        if session_id is _NO_MATCH:
            return None
        values: dict[str, object] = {
            "updated_at": _bind_datetime(model, "updated_at", updated_at),
            "expires_at": _bind_datetime(model, "expires_at", expires_at),
        }
        if last_active_at is not None:
            stored = col(model.last_active_at)
            proposed = _bind_datetime(model, "last_active_at", last_active_at)
            # Keep a later use that another request recorded meanwhile.
            values["last_active_at"] = case(
                (or_(stored == None, stored < proposed), proposed),  # noqa: E711
                else_=stored,
            )

        active = (
            col(model.id) == session_id,
            col(model.revoked_at) == None,  # noqa: E711
            col(model.expires_at) >= _bind_datetime(model, "expires_at", updated_at),
        )
        updated_at_bound = _bind_datetime(model, "updated_at", updated_at)
        with self._open_session() as session:
            statement = (
                update(model)
                # Only move forward: a request that read the session before a
                # newer refresh committed must not roll its expiry back.
                .where(*active, col(model.updated_at) < updated_at_bound)
                .values(**values)
                .returning(model)
            )
            record = session.scalars(statement).one_or_none()
            if record is None:
                # Either the session stopped being active, or a newer refresh
                # already moved it past updated_at; return it in the latter case.
                record = session.exec(
                    select(model).where(
                        *active, col(model.updated_at) >= updated_at_bound
                    )
                ).first()
            session.commit()
        return _prepare_session_record(record)

    def record_activity(
        self,
        session_id: object,
        *,
        last_active_at: datetime,
        since: datetime,
    ) -> SessionModelT | None:
        """Record a use of the session; this makes the storage a ``SessionActivityStorage``.

        Best-effort: a database error is logged and answers ``None``, so a
        failed write does not fail the request using the session.
        """
        model = self.SessionModel

        session_id = _coerce_id(model, "id", session_id)
        if session_id is _NO_MATCH:
            return None
        statement = (
            update(model)
            .where(
                col(model.id) == session_id,
                col(model.revoked_at) == None,  # noqa: E711
                col(model.expires_at)
                >= _bind_datetime(model, "expires_at", last_active_at),
                # Once per interval: when concurrent requests use the session,
                # the first to commit records the use.
                or_(
                    col(model.last_active_at) == None,  # noqa: E711
                    col(model.last_active_at)
                    <= _bind_datetime(model, "last_active_at", since),
                ),
            )
            .values(
                last_active_at=_bind_datetime(model, "last_active_at", last_active_at)
            )
            .returning(model)
        )
        # Around the whole session too: a factory can connect as it is called,
        # and closing the session can fail with the connection.
        try:
            with self._open_session() as session:
                record = session.scalars(statement).one_or_none()
                session.commit()
        except SQLAlchemyError:
            logger.warning("Could not record a session's activity", exc_info=True)
            return None
        return _prepare_session_record(record)

    def revoke(self, session_id: object, *, revoked_at: datetime) -> bool:
        model = self.SessionModel

        session_id = _coerce_id(model, "id", session_id)
        if session_id is _NO_MATCH:
            return False
        with self._open_session() as session:
            statement = (
                update(model)
                .where(
                    col(model.id) == session_id,
                    # Don't shift the audit timestamp of an already-revoked
                    # session, and leave an expired one expired.
                    col(model.revoked_at) == None,  # noqa: E711
                    col(model.expires_at)
                    >= _bind_datetime(model, "expires_at", revoked_at),
                )
                .values(revoked_at=_bind_datetime(model, "revoked_at", revoked_at))
            )
            result = session.exec(statement)  # type: ignore[call-overload]
            session.commit()
            return result.rowcount > 0

    def revoke_all_for_user(
        self,
        user_id: object,
        *,
        revoked_at: datetime,
        except_session_id: object | None = None,
    ) -> int:
        model = self.SessionModel

        user_id = _coerce_id(model, "user_id", user_id)
        if user_id is _NO_MATCH:
            return 0
        with self._open_session() as session:
            statement = (
                update(model)
                .where(
                    col(model.user_id) == user_id,
                    col(model.revoked_at) == None,  # noqa: E711
                    col(model.expires_at)
                    >= _bind_datetime(model, "expires_at", revoked_at),
                )
                .values(revoked_at=_bind_datetime(model, "revoked_at", revoked_at))
            )
            if except_session_id is not None:
                except_session_id = _coerce_id(model, "id", except_session_id)
                # An id that can't match any row excludes nothing.
                if except_session_id is not _NO_MATCH:
                    statement = statement.where(col(model.id) != except_session_id)
            result = session.exec(statement)  # type: ignore[call-overload]
            session.commit()
            return result.rowcount


@dataclass
class _SessionListResult(Generic[SessionModelT]):
    records: list[SessionModelT]
    next_cursor: str | None


class SQLModelAccountsStorage(
    _SQLModelStorageBase,
    Generic[UserModelT, SocialAccountModelT],
):
    """Implements cross_auth.AccountsStorage for SQLModel models.

    Subclass ``SQLModelUser`` and ``SQLModelSocialAccount`` for your tables,
    then pass them to the constructor::

        store = SQLModelAccountsStorage(
            User, SocialAccount, session_factory=lambda: Session(engine)
        )

    Map app-specific user columns with the typed ``user.create`` hook's
    ``extra_fields``. For the rare case where related rows must join the same
    transaction, override ``build_user``,
    call ``super()``, add the related rows, and return the user::

        class AccountsStore(SQLModelAccountsStorage[User, SocialAccount]):
            UserModel = User
            SocialAccountModel = SocialAccount

            def build_user(self, *, session, **kwargs):
                user = super().build_user(session=session, **kwargs)
                session.add(Team(owner=user))      # joins the same commit
                return user

    Use CrossAuth's typed ``user.create``, ``social_account.create``, and
    ``social_account.update`` hooks for lifecycle policy, side effects, and
    mapping provider-specific values onto extra columns. Override the query
    extension methods for behaviour such as tenant scoping.
    ``filter_social_account_query`` is applied to reads
    and writes alike. Go through ``list_social_accounts`` for account reads;
    relationship loading remains application-configured. Model attributes and
    writable fields are validated at construction; database constraints are not
    inspected.
    Required database uniqueness constraints define whether identities
    are exclusive or allow shared connections. Creation translates ownership
    conflicts on PostgreSQL and SQLite; unrelated integrity errors propagate.
    """

    UserModel: type[UserModelT]
    SocialAccountModel: type[SocialAccountModelT]
    # The caller's session that reads run in, set by with_read_session.
    _read_session: Session | None = None
    excluded_social_account_fields: ClassVar[frozenset[str]] = frozenset()

    def __init__(
        self,
        user_model: type[UserModelT] | None = None,
        social_account_model: type[SocialAccountModelT] | None = None,
        *,
        session_factory: Callable[[], Session],
    ):
        if user_model is not None:
            self.UserModel = user_model
        if social_account_model is not None:
            self.SocialAccountModel = social_account_model
        super().__init__(session_factory=session_factory)
        if not hasattr(self, "UserModel") or not hasattr(self, "SocialAccountModel"):
            raise TypeError(
                f"{type(self).__name__} requires UserModel and SocialAccountModel — "
                "pass the models to the constructor or declare them on a subclass"
            )
        _validate_model(self.UserModel, SQLModelUser, attributes=("email_verified",))
        _validate_model(
            self.SocialAccountModel,
            SQLModelSocialAccount,
            attributes=_SOCIAL_ACCOUNT_WRITE_FIELDS,
            columns=("id", "user_id"),
        )
        self._validate_social_account_write_fields()

    def _models(self) -> tuple[type[SQLModel], ...]:
        return (self.UserModel, self.SocialAccountModel)

    def with_read_session(self, session: Session) -> Self:
        """Return a copy of this storage whose user lookups run in ``session``.

        The users ``find_user_by_id`` and ``find_user_by_email`` return belong
        to ``session``: relationships load lazily and the caller can change and
        commit them. The storage never commits or closes ``session``. Social
        account reads and all writes still open their own session from
        ``session_factory``, and writes commit before they return.
        """
        bound = copy.copy(self)
        bound._read_session = session
        return bound

    @contextmanager
    def _open_read_session(self) -> Iterator[Session]:
        if self._read_session is not None:
            yield self._read_session
            return

        with self._open_session() as session:
            yield session

    def _validate_social_account_write_fields(self) -> None:
        model = self.SocialAccountModel
        unsupported_exclusions = self.excluded_social_account_fields - set(
            _SOCIAL_ACCOUNT_WRITE_FIELDS
        )
        if unsupported_exclusions:
            raise TypeError(
                "excluded_social_account_fields only supports optional provider "
                f"credential fields; got {sorted(unsupported_exclusions)!r}"
            )
        missing = [
            field
            for field in _SOCIAL_ACCOUNT_WRITE_FIELDS
            if field not in self.excluded_social_account_fields
            and _column(model, field) is None
        ]
        if missing:
            raise TypeError(
                f"{model.__name__} is missing the {missing!r} mapped column(s) "
                f"written by {type(self).__name__}. SQLModel's constructor only "
                f"accepts pydantic fields — a property is not settable through "
                f"it, so these values would be silently lost. Add the columns."
            )

    def _check_social_account_values(self, values: dict[str, object]) -> None:
        model = self.SocialAccountModel
        unknown = [key for key in values if _column(model, key) is None]
        if unknown:
            raise TypeError(
                f"{model.__name__} has no mapped column(s) {unknown!r}, but "
                f"a social-account hook produced them. SQLModel's "
                f"constructor only accepts pydantic fields — a property is not "
                f"settable through it, so these values would be silently lost."
            )

    def _find_user(self, *where: Any) -> UserModelT | None:
        model = self.UserModel
        with self._open_read_session() as session:
            statement = self.filter_user_query(select(model).where(*where))
            return session.exec(statement).first()

    def find_user_by_email(self, email: str) -> UserModelT | None:
        """Return the user with this email, or None.

        Several users with the same email raise ``account_not_linked``, as the
        Django storage does: a sign-in must not attach a provider identity to
        an arbitrary one of them. Keep the column unique to rule this out.
        """
        model = self.UserModel
        with self._open_read_session() as session:
            statement = self.filter_user_query(
                select(model).where(col(model.email) == email)
            )
            matches = session.exec(statement.limit(2)).all()
        if len(matches) > 1:
            raise CrossAuthException(
                "account_not_linked",
                error_description=(
                    "Several accounts use this email. Sign in and connect the "
                    "provider from your account."
                ),
            )
        return matches[0] if matches else None

    def find_user_by_id(self, id: object) -> UserModelT | None:
        id = _coerce_id(self.UserModel, "id", id)
        if id is _NO_MATCH:
            return None
        return self._find_user(col(self.UserModel.id) == id)

    def replace_password_hash(
        self, user_id: object, *, old_hash: str, new_hash: str
    ) -> bool:
        """Store ``new_hash`` if the user's hash is still ``old_hash``.

        This makes the storage a ``PasswordHashStorage``, so ``authenticate``
        and the password grant store the upgraded hash of an outdated one. It is
        one conditional
        ``UPDATE``: a password changed since ``old_hash`` was read keeps its
        hash. Like ``set_password`` this applies ``filter_user_query``, so a
        user it hides is not updated. The user's ``onupdate`` columns, such as
        an ``updated_at`` timestamp, keep their values: the password is the
        same.
        """
        model = self.UserModel
        user_id = _coerce_id(model, "id", user_id)
        if user_id is _NO_MATCH:
            return False

        eligible_user_ids = self.filter_user_query(
            select(model).where(col(model.id) == user_id)
        ).with_only_columns(col(model.id))
        # The password is the same, so the user's onupdate columns keep their
        # values: each is set to itself.
        preserved = {
            attribute.key: attribute.columns[0]
            for attribute in inspect(model).column_attrs
            if attribute.columns[0].onupdate is not None
            and attribute.key != "hashed_password"
        }
        statement = (
            update(model)
            .where(
                col(model.id).in_(eligible_user_ids),
                col(model.hashed_password) == old_hash,
            )
            .values(**preserved, hashed_password=new_hash)
            # The session is new: it holds no users to keep in step.
            .execution_options(synchronize_session=False)
        )
        with self._open_session() as session:
            result = session.exec(statement)  # type: ignore[call-overload]
            session.commit()
        return result.rowcount == 1

    def set_password(
        self, user_id: object, password: str, *, password_hasher: PasswordHasher
    ) -> UserModelT | None:
        """Store ``password_hasher``'s hash of ``password`` and return the user.

        This makes the storage a ``PasswordStorage`` for
        ``CrossAuth.change_password``, which passes its own hasher, so
        ``authenticate`` verifies the hash. Pass ``auth.password_hasher`` when
        you call it yourself. What the hasher raises, such as the default
        bcrypt hasher's ``password_too_long`` for a password over 72 bytes,
        propagates before anything is written. Like ``find_user_by_id`` this
        applies ``filter_user_query``, so a user it hides is not found.
        """
        model = self.UserModel
        user_id = _coerce_id(model, "id", user_id)
        if user_id is _NO_MATCH:
            return None
        hashed_password = password_hasher.hash(password)
        statement = self.filter_user_query(
            select(model).where(col(model.id) == user_id)
        )
        with self._open_session() as session:
            user = session.exec(statement).one_or_none()
            if user is None:
                return None
            user.hashed_password = hashed_password
            session.add(user)
            session.commit()
            # Load the columns the update changed, such as onupdate
            # timestamps, so the user stays readable once the session closes.
            user = session.exec(select(model).where(col(model.id) == user_id)).one()
        return user

    def create_user(
        self,
        *,
        user_info: dict[str, object],
        email: str,
        email_verified: bool,
        extra_fields: Mapping[str, object] | None = None,
    ) -> UserModelT:
        """Create a user without an identity for administrative/legacy callers.

        Provider signup uses ``create_user_with_identity`` so that the initial
        identity and application rows commit atomically with the user.
        Builds and adds the user to the adapter-owned session, commits, and
        returns the user safe to read after the session closes with scalar
        columns loaded. Relationship loading is controlled by the application.
        Unlike ``find_user_by_id`` this does not apply ``filter_user_query``,
        so a freshly created user is always returned.
        """
        model = self.UserModel

        with self._open_session() as session:
            user = self.build_user(
                session=session,
                user_info=user_info,
                email=email,
                email_verified=email_verified,
                extra_fields=extra_fields,
            )
            session.add(user)
            session.commit()
            statement = select(model).where(col(model.id) == user.id)
            user = session.exec(statement).one()
        return user

    def create_user_with_identity(
        self,
        *,
        user: UserCreate,
        identity: Callable[[User], SocialAccountCreate],
    ) -> tuple[UserModelT, SocialAccountModelT]:
        """Commit the user, initial identity, and build_user rows together.

        The identity factory runs after flushing the user, so its generated ID
        is available. Both configured models must share one Engine or Connection;
        split bindings are rejected before construction or writes. Related rows
        added by ``build_user`` must use that same bind; queued application
        rows are checked before the first flush. A builder that executes SQL
        itself is responsible for its participation in that transaction.
        Exceptions from construction or hooks roll back the whole transaction.
        External side effects belong after this returns.
        """
        with self._open_session() as session:
            bind = session.get_bind(self.UserModel)
            if bind is not session.get_bind(self.SocialAccountModel):
                raise RuntimeError(
                    "Atomic signup requires UserModel and SocialAccountModel "
                    "to share the same transactional bind (Engine or Connection)"
                )
            new_user = self.build_user(session=session, **user)
            session.add(new_user)
            for row in session.new | session.dirty | session.deleted:
                if session.get_bind(type(row)) is not bind:
                    raise RuntimeError(
                        "Atomic signup application rows must share the same "
                        "transactional bind as UserModel and SocialAccountModel"
                    )
            session.flush()

            identity_data = identity(new_user)
            owner_id = _coerce_id(self.UserModel, "id", identity_data["user_id"])
            if owner_id != new_user.id:
                raise ValueError("Initial identity must belong to the new user")

            account = self._build_social_account(identity_data)
            session.add(account)
            session.flush()
            statement = (
                select(self.UserModel)
                .where(col(self.UserModel.id) == new_user.id)
                .execution_options(populate_existing=True)
            )
            new_user = session.exec(statement).one()
            session.commit()

        return new_user, _prepare_social_account(account)

    def _find_social_account(self, *where: Any) -> SocialAccountModelT | None:
        model = self.SocialAccountModel
        with self._open_session() as session:
            statement = self.filter_social_account_query(select(model).where(*where))
            record = session.exec(statement).one_or_none()
        return _prepare_social_account(record)

    def find_social_account(
        self,
        *,
        provider: str,
        provider_user_id: str,
        user_id: object | None = None,
        is_login_method: bool | None = None,
    ) -> SocialAccountModelT | None:
        model = self.SocialAccountModel

        conditions = [
            col(model.provider) == provider,
            col(model.provider_user_id) == provider_user_id,
        ]
        if user_id is not None:
            user_id = _coerce_id(model, "user_id", user_id)
            if user_id is _NO_MATCH:
                return None
            conditions.append(col(model.user_id) == user_id)

        if is_login_method is not None:
            conditions.append(col(model.is_login_method) == is_login_method)

        return self._find_social_account(*conditions)

    def has_social_account(self, *, provider: str, provider_user_id: str) -> bool:
        """Check whether this identity exists, even if query filters hide it."""
        model = self.SocialAccountModel

        with self._open_session() as session:
            statement = select(model).where(
                col(model.provider) == provider,
                col(model.provider_user_id) == provider_user_id,
            )
            return session.exec(statement.limit(1)).first() is not None

    def find_social_account_by_id(
        self, social_account_id: object
    ) -> SocialAccountModelT | None:
        model = self.SocialAccountModel

        social_account_id = _coerce_id(model, "id", social_account_id)
        if social_account_id is _NO_MATCH:
            return None
        return self._find_social_account(col(model.id) == social_account_id)

    def list_social_accounts(self, *, user_id: object) -> list[SocialAccountModelT]:
        model = self.SocialAccountModel

        user_id = _coerce_id(model, "user_id", user_id)
        if user_id is _NO_MATCH:
            return []
        with self._open_session() as session:
            statement = self.filter_social_account_query(
                select(model).where(col(model.user_id) == user_id)
            )
            rows = list(session.exec(statement).all())
        return [_prepare_social_account(row) for row in rows]

    def create_social_account(
        self,
        *,
        user_id: object,
        provider: str,
        provider_user_id: str,
        access_token: str | None,
        refresh_token: str | None,
        access_token_expires_at: datetime | None,
        refresh_token_expires_at: datetime | None,
        scope: str | None,
        user_info: dict[str, object],
        provider_email: str | None,
        provider_email_verified: bool | None,
        is_login_method: bool,
        extra_fields: Mapping[str, object] | None = None,
    ) -> SocialAccountModelT:
        row = self._build_social_account(
            {
                "user_id": user_id,
                "provider": provider,
                "provider_user_id": provider_user_id,
                "access_token": access_token,
                "refresh_token": refresh_token,
                "access_token_expires_at": access_token_expires_at,
                "refresh_token_expires_at": refresh_token_expires_at,
                "scope": scope,
                "user_info": user_info,
                "provider_email": provider_email,
                "provider_email_verified": provider_email_verified,
                "is_login_method": is_login_method,
                "extra_fields": extra_fields,
            }
        )
        with self._open_session() as session:
            session.add(row)
            try:
                session.commit()
            except IntegrityError as error:
                session.rollback()
                model = self.SocialAccountModel

                statement = self.filter_social_account_query(
                    select(model).where(
                        col(model.provider) == provider,
                        col(model.provider_user_id) == provider_user_id,
                        col(model.user_id) == row.user_id,
                    )
                )
                existing = session.exec(statement).one_or_none()
                if existing is None:
                    raise

                if is_login_method and not existing.is_login_method:
                    raise CrossAuthException("account_already_linked") from error

                # Retrying creation must not overwrite credentials or enable login.
                return _prepare_social_account(existing)
        return _prepare_social_account(row)

    def _build_social_account(self, data: SocialAccountCreate) -> SocialAccountModelT:
        values: dict[str, object] = {key: value for key, value in data.items()}
        values.pop("user_info")
        extra_fields = data["extra_fields"]
        values.pop("extra_fields")
        owner_id = _coerce_id(self.SocialAccountModel, "user_id", data["user_id"])
        if owner_id is not _NO_MATCH:
            values["user_id"] = owner_id
        for field in self.excluded_social_account_fields:
            values.pop(field)
        self._merge_social_account_extra_fields(values, extra_fields)
        self._check_social_account_values(values)
        record = _construct_record(
            self.SocialAccountModel, **self._bind_social_account_datetimes(values)
        )
        # Validate application properties before writes, but leave mapped UTC
        # wall times naive until persistence in timezone-naive columns.
        _social_account_datetimes(record)
        return record

    def update_social_account(
        self,
        social_account_id: object,
        *,
        access_token: str | None,
        refresh_token: str | None,
        access_token_expires_at: datetime | None,
        refresh_token_expires_at: datetime | None,
        scope: str | None,
        user_info: dict[str, object],
        provider_email: str | None,
        provider_email_verified: bool | None,
        enable_login: bool = False,
        extra_fields: Mapping[str, object] | None = None,
    ) -> SocialAccountModelT:
        with self._open_session() as session:
            row = self._get_social_account_for_write(session, social_account_id)
            if row is None:
                raise ValueError(f"Social account {social_account_id!r} does not exist")
            values: dict[str, object] = {
                "access_token": access_token,
                "refresh_token": refresh_token,
                "access_token_expires_at": access_token_expires_at,
                "refresh_token_expires_at": refresh_token_expires_at,
                "scope": scope,
                "provider_email": provider_email,
                "provider_email_verified": provider_email_verified,
            }
            # Required database ownership constraints also cover login promotion.
            if enable_login:
                values["is_login_method"] = True

            for field in self.excluded_social_account_fields:
                values.pop(field)
            self._merge_social_account_extra_fields(values, extra_fields)
            self._check_social_account_values(values)
            values = self._bind_social_account_datetimes(values)
            for key, value in values.items():
                setattr(row, key, value)
            _social_account_datetimes(row)
            session.add(row)
            session.commit()
        return _prepare_social_account(row)

    def disconnect_social_account(
        self,
        *,
        user_id: object,
        provider: str,
        social_account_id: object,
    ) -> DisconnectResult:
        """Remove an owned connection without removing the last login method.

        Updating the user row first serializes competing removals for this
        user on PostgreSQL and SQLite. Explicitly preserving onupdate columns
        avoids changing application timestamps; database UPDATE triggers still
        run and must tolerate this lock acquisition.
        """
        user_id = _coerce_id(self.UserModel, "id", user_id)
        account_id = _coerce_id(self.SocialAccountModel, "id", social_account_id)
        if user_id is _NO_MATCH or account_id is _NO_MATCH:
            return "not_found"

        user_table = inspect(self.UserModel).local_table
        user_id_column = _column(self.UserModel, "id")
        preserved = {
            column: column
            for column in user_table.columns
            if column.onupdate is not None or column is user_id_column
        }
        with self._open_session() as session:
            # This must be the first statement: SQLite cannot safely upgrade
            # a stale read transaction after another removal has committed.
            eligible_user_ids = self.filter_user_query(
                select(self.UserModel).where(user_id_column == user_id)
            ).with_only_columns(user_id_column)
            reserved = session.connection().execute(
                update(user_table)
                .where(user_id_column.in_(eligible_user_ids))
                .values(preserved)
            )
            if reserved.rowcount == 0:
                return "not_found"

            user = session.exec(
                self.filter_user_query(
                    select(self.UserModel).where(user_id_column == user_id)
                )
            ).one_or_none()
            if user is None:
                return "not_found"

            model = self.SocialAccountModel

            account_user_id = _coerce_id(model, "user_id", user_id)
            account = session.exec(
                self.filter_social_account_query(
                    select(model).where(
                        col(model.id) == account_id,
                        col(model.user_id) == account_user_id,
                        col(model.provider) == provider,
                    )
                )
            ).one_or_none()
            if account is None:
                return "not_found"

            if account.is_login_method and not user.has_usable_password:
                alternative = session.exec(
                    self.filter_social_account_query(
                        select(model).where(
                            col(model.user_id) == account_user_id,
                            col(model.id) != account_id,
                            col(model.is_login_method) == True,  # noqa: E712
                        )
                    ).limit(1)
                ).first()
                if alternative is None:
                    return "last_login_method"

            session.delete(account)
            session.commit()
            return "disconnected"

    def delete_social_account(self, social_account_id: object) -> None:
        """Unchecked deletion for administrative callers; use disconnect for users."""
        with self._open_session() as session:
            row = self._get_social_account_for_write(session, social_account_id)
            if row is None:
                return
            session.delete(row)
            session.commit()

    def _get_social_account_for_write(
        self, session: Session, social_account_id: object
    ) -> SocialAccountModelT | None:
        # Writes go through filter_social_account_query too, so a store that
        # scopes lookups (e.g. by tenant) can't be made to mutate rows its
        # finds would never return.
        model = self.SocialAccountModel

        social_account_id = _coerce_id(model, "id", social_account_id)
        if social_account_id is _NO_MATCH:
            return None
        statement = self.filter_social_account_query(
            select(model).where(col(model.id) == social_account_id)
        )
        return session.exec(statement).first()

    def _bind_social_account_datetimes(
        self, values: dict[str, object]
    ) -> dict[str, object]:
        model = self.SocialAccountModel
        return {
            key: _bind_datetime(model, key, value)
            if isinstance(value, datetime)
            else value
            for key, value in values.items()
        }

    @staticmethod
    def _merge_user_extra_fields(
        values: dict[str, object], extra_fields: Mapping[str, object] | None
    ) -> None:
        if not extra_fields:
            return
        conflicts = _USER_STANDARD_FIELDS & extra_fields.keys()
        if conflicts:
            fields = sorted(conflicts)
            raise ValueError(
                f"user.create extra_fields cannot replace standard field(s) {fields!r}"
            )
        values.update(extra_fields)

    def _check_user_values(self, values: dict[str, object]) -> None:
        model = self.UserModel
        unknown = [key for key in values if _column(model, key) is None]
        if unknown:
            raise TypeError(
                f"{model.__name__} has no mapped column(s) {unknown!r}, but "
                f"a user.create hook produced them. SQLModel's constructor "
                f"only accepts pydantic fields — a property is not settable "
                f"through it, so these values would be silently lost."
            )

    @staticmethod
    def _merge_social_account_extra_fields(
        values: dict[str, object], extra_fields: Mapping[str, object] | None
    ) -> None:
        if not extra_fields:
            return
        conflicts = _SOCIAL_ACCOUNT_STANDARD_FIELDS & extra_fields.keys()
        if conflicts:
            fields = sorted(conflicts)
            raise ValueError(
                "social-account hook extra_fields cannot replace standard "
                f"field(s) {fields!r}; use the dedicated event field when writable"
            )
        values.update(extra_fields)

    def build_user(
        self,
        *,
        session: Session,
        user_info: dict[str, object],
        email: str,
        email_verified: bool,
        extra_fields: Mapping[str, object] | None,
    ) -> UserModelT:
        """Build the user and required application rows in the same transaction.

        Override this method to add related rows to session and return the user.
        All rows must share the user's transactional bind; prefer adding rows
        for the adapter to flush. Do not commit or perform external side effects
        here. The adapter owns the transaction and adds the returned user.
        The default delegates to _build_user to preserve existing subclass
        overrides.
        """
        return self._build_user(
            session=session,
            user_info=user_info,
            email=email,
            email_verified=email_verified,
            extra_fields=extra_fields,
        )

    def _build_user(
        self,
        *,
        session: Session,
        user_info: dict[str, object],
        email: str,
        email_verified: bool,
        extra_fields: Mapping[str, object] | None,
    ) -> UserModelT:
        """Legacy extension point; new subclasses should override build_user.

        The public builder forwards here so existing overrides keep their
        application rows inside the transaction. Default construction supports
        both mapped and property-backed email verification fields.
        """
        values: dict[str, object] = {"email": email}
        self._merge_user_extra_fields(values, extra_fields)
        self._check_user_values(values)
        user = _construct_record(self.UserModel, **values)
        try:
            user.email_verified = email_verified
        except AttributeError as exc:
            raise TypeError(
                f"{self.UserModel.__name__}.email_verified must be a mapped "
                "field or writable property"
            ) from exc
        return user

    def filter_user_query(
        self, statement: SelectOfScalar[UserModelT]
    ) -> SelectOfScalar[UserModelT]:
        """Customize user lookups, e.g. scope them to a tenant.

        Not for soft-deleted or suspended users: sign-in must find them to
        refuse them. A hidden user's social account points at a user that is
        not found, and their email looks free for a second sign-up. Return a
        ``CrossAuthException`` from ``user_can_authenticate`` instead.
        """
        return statement

    def filter_social_account_query(
        self, statement: SelectOfScalar[SocialAccountModelT]
    ) -> SelectOfScalar[SocialAccountModelT]:
        """Customize social account reads and writes, e.g. tenant scoping.

        This filter does not apply to application-loaded ORM relationships;
        filtered reads must go through ``list_social_accounts``.
        """
        return statement


# How many factors rewrite_factor_data reads at a time.
_REWRITE_BATCH = 500


def _prepare_factor(record: MFAFactorModelT) -> MFAFactorModelT:
    times = {
        "created_at": record.created_at,
        "last_used_at": record.last_used_at,
        "locked_until": record.locked_until,
    }
    for field, value in times.items():
        if value is not None and value.tzinfo is None:
            set_committed_value(record, field, value.replace(tzinfo=timezone.utc))
    return record


class SQLModelMFAStorage(
    _SQLModelStorageBase, Generic[MFAFactorModelT, RecoveryCodeModelT]
):
    """Implements ``cross_auth.MFAStorage`` for two SQLModel tables.

    Subclass ``SQLModelMFAFactor`` and ``SQLModelRecoveryCode`` for your
    tables, giving each an ``id`` and a ``user_id``, and the factor a JSON
    ``data`` column. The factor's ``user_id`` must be a foreign key to your
    user table::

        class MFAFactor(SQLModelMFAFactor, table=True):
            id: int | None = Field(default=None, primary_key=True)
            user_id: int = Field(foreign_key="user.id", index=True)
            data: dict = Field(default_factory=dict, sa_column=Column(JSON))

        store = SQLModelMFAStorage(
            MFAFactor, RecoveryCode, session_factory=lambda: Session(engine)
        )

    Every operation commits before it returns. Adding and deleting factors
    and replacing recovery codes first lock the user row that the factor
    table's ``user_id`` foreign key points to, so they run one at a time per
    user. That row exists before any factor does, so the user's first factor
    is serialized too.
    """

    FactorModel: type[MFAFactorModelT]
    RecoveryCodeModel: type[RecoveryCodeModelT]

    def __init__(
        self,
        factor_model: type[MFAFactorModelT],
        recovery_code_model: type[RecoveryCodeModelT],
        *,
        session_factory: Callable[[], Session],
    ):
        self.FactorModel = factor_model
        self.RecoveryCodeModel = recovery_code_model
        super().__init__(session_factory=session_factory)
        _validate_model(
            factor_model, SQLModelMFAFactor, columns=("id", "user_id", "data")
        )
        _validate_model(
            recovery_code_model, SQLModelRecoveryCode, columns=("id", "user_id")
        )
        if not _column(factor_model, "user_id").foreign_keys:
            raise TypeError(
                f"{factor_model.__name__}.user_id must be a foreign key to the "
                "user table: SQLModelMFAStorage locks that row so a user's "
                "factor and recovery-code changes run one at a time"
            )

    def _models(self) -> tuple[type[SQLModel], ...]:
        return (self.FactorModel, self.RecoveryCodeModel)

    def _lock_user(self, session: Session, user_id: object) -> None:
        """Hold the user's lock until the session commits.

        A no-op update, as the first statement: PostgreSQL keeps the row lock
        until commit, and SQLite takes its write lock before anything is read.
        It updates the row the factor table's ``user_id`` foreign key points
        to, keeping onupdate columns as they are.
        """
        # One transaction for both tables, on the factor table's bind: a
        # session may bind each model without a default bind.
        factor_bind = session.get_bind(mapper=inspect(self.FactorModel))
        if session.get_bind(mapper=inspect(self.RecoveryCodeModel)) is not factor_bind:
            raise RuntimeError(
                f"{type(self).__name__} needs {self.FactorModel.__name__} and "
                f"{self.RecoveryCodeModel.__name__} in one database, so a "
                "factor and its recovery codes commit together"
            )
        key = next(iter(_column(self.FactorModel, "user_id").foreign_keys)).column
        session.connection(
            bind_arguments={"mapper": inspect(self.FactorModel)}
        ).execute(
            update(key.table)
            .where(key == user_id)
            .values(
                {
                    column: column
                    for column in key.table.columns
                    if column.onupdate is not None or column is key
                }
            )
        )

    def list_factors(self, user_id: object) -> list[MFAFactorModelT]:
        model = self.FactorModel
        user_id = _coerce_id(model, "user_id", user_id)
        if user_id is _NO_MATCH:
            return []
        with self._open_session() as session:
            rows = session.exec(
                select(model)
                .where(col(model.user_id) == user_id)
                .order_by(col(model.created_at), col(model.id))
            ).all()
        return [_prepare_factor(row) for row in rows]

    def create_factor(
        self,
        *,
        user_id: object,
        type: str,
        name: str | None,
        data: Mapping[str, Any],
        created_at: datetime,
        last_used_step: int | None = None,
        recovery_code_hashes: Sequence[str] = (),
    ) -> tuple[MFAFactorModelT, bool]:
        model = self.FactorModel
        coerced = _coerce_id(model, "user_id", user_id)
        record = _construct_record(
            model,
            user_id=user_id if coerced is _NO_MATCH else coerced,
            type=type,
            name=name,
            data=dict(data),
            created_at=_bind_datetime(model, "created_at", created_at),
            last_used_step=last_used_step,
        )
        with self._open_session() as session:
            self._lock_user(session, record.user_id)
            # A new factor starts with the user's current lockout state.
            existing = session.exec(
                select(model).where(col(model.user_id) == record.user_id).limit(1)
            ).first()
            if existing is not None:
                record.failed_attempts = existing.failed_attempts
                record.locked_until = existing.locked_until
            session.add(record)
            if existing is None:
                self._store_codes(
                    session, record.user_id, recovery_code_hashes, created_at
                )
            session.commit()
        return _prepare_factor(record), existing is None

    def delete_factor(self, *, user_id: object, factor_id: object) -> int | None:
        model = self.FactorModel
        user_id = _coerce_id(model, "user_id", user_id)
        factor_id = _coerce_id(model, "id", factor_id)
        if user_id is _NO_MATCH or factor_id is _NO_MATCH:
            return None
        with self._open_session() as session:
            self._lock_user(session, user_id)
            row = session.exec(
                select(model).where(
                    col(model.id) == factor_id, col(model.user_id) == user_id
                )
            ).first()
            if row is None:
                return None
            session.delete(row)
            session.flush()
            left = len(
                session.exec(
                    select(col(model.id)).where(col(model.user_id) == user_id)
                ).all()
            )
            if not left:
                self._store_codes(session, user_id, [], datetime.now(timezone.utc))
            session.commit()
        return left

    def _has_factor(self, session: Session, user_id: object) -> bool:
        model = self.FactorModel
        return (
            session.exec(
                select(col(model.id)).where(col(model.user_id) == user_id).limit(1)
            ).first()
            is not None
        )

    def claim_totp_step(
        self,
        factor_id: object,
        *,
        step: int,
        used_at: datetime,
        data: Mapping[str, Any] | None = None,
    ) -> bool:
        model = self.FactorModel
        factor_id = _coerce_id(model, "id", factor_id)
        if factor_id is _NO_MATCH:
            return False
        values: dict[str, Any] = {
            "last_used_step": step,
            "last_used_at": _bind_datetime(model, "last_used_at", used_at),
        }
        if data is not None:
            values["data"] = dict(data)
        with self._open_session() as session:
            result = session.exec(
                update(model)
                .where(
                    col(model.id) == factor_id,
                    or_(
                        col(model.last_used_step) == None,  # noqa: E711
                        col(model.last_used_step) < step,
                    ),
                )
                .values(**values)
            )
            session.commit()
        return result.rowcount > 0

    def rewrite_factor_data(
        self, rewrite: Callable[[MFAFactorModelT], Mapping[str, Any] | None]
    ) -> int:
        model = self.FactorModel
        replaced = 0
        last_id: Any = None
        while True:
            # A batch at a time, by ID: no cursor stays open across the writes.
            query = select(model).order_by(col(model.id)).limit(_REWRITE_BATCH)
            if last_id is not None:
                query = query.where(col(model.id) > last_id)
            with self._open_session() as session:
                rows = [_prepare_factor(row) for row in session.exec(query).all()]
            if not rows:
                return replaced
            last_id = rows[-1].id
            for row in rows:
                data = rewrite(row)
                if data is None:
                    continue
                with self._open_session() as session:
                    self._lock_user(session, row.user_id)
                    result = session.exec(
                        update(model)
                        .where(col(model.id) == row.id)
                        .values(data=dict(data))
                    )
                    session.commit()
                replaced += result.rowcount

    def record_failure(self, user_id: object) -> int:
        model = self.FactorModel
        user_id = _coerce_id(model, "user_id", user_id)
        if user_id is _NO_MATCH:
            return 0
        with self._open_session() as session:
            self._lock_user(session, user_id)
            session.exec(
                update(model)
                .where(col(model.user_id) == user_id)
                .values(failed_attempts=col(model.failed_attempts) + 1)
            )
            # Read in the same transaction: once it commits, a concurrent
            # reset could make this report a count it did not produce.
            count = session.exec(
                select(col(model.failed_attempts))
                .where(col(model.user_id) == user_id)
                .limit(1)
            ).first()
            session.commit()
        return count or 0

    def lock(self, user_id: object, *, until: datetime) -> None:
        model = self.FactorModel
        user_id = _coerce_id(model, "user_id", user_id)
        if user_id is _NO_MATCH:
            return
        with self._open_session() as session:
            # Under the user lock, as create_factor copies this state.
            self._lock_user(session, user_id)
            session.exec(
                update(model)
                .where(col(model.user_id) == user_id)
                .values(
                    failed_attempts=0,
                    locked_until=_bind_datetime(model, "locked_until", until),
                )
            )
            session.commit()

    def reset_failures(self, user_id: object) -> None:
        model = self.FactorModel
        user_id = _coerce_id(model, "user_id", user_id)
        if user_id is _NO_MATCH:
            return
        with self._open_session() as session:
            # Under the user lock, as create_factor copies this state.
            self._lock_user(session, user_id)
            session.exec(
                update(model)
                .where(col(model.user_id) == user_id)
                .values(failed_attempts=0, locked_until=None)
            )
            session.commit()

    def count_recovery_codes(self, user_id: object) -> int:
        model = self.RecoveryCodeModel
        user_id = _coerce_id(model, "user_id", user_id)
        if user_id is _NO_MATCH:
            return 0
        with self._open_session() as session:
            rows = session.exec(
                select(col(model.id)).where(
                    col(model.user_id) == user_id,
                    col(model.used_at) == None,  # noqa: E711
                )
            ).all()
        return len(rows)

    def replace_recovery_codes(
        self, user_id: object, code_hashes: Sequence[str], *, created_at: datetime
    ) -> bool:
        coerced = _coerce_id(self.RecoveryCodeModel, "user_id", user_id)
        if coerced is _NO_MATCH:
            return False
        with self._open_session() as session:
            self._lock_user(session, coerced)
            if not self._has_factor(session, coerced):
                return False
            self._store_codes(session, coerced, code_hashes, created_at)
            session.commit()
        return True

    def _store_codes(
        self,
        session: Session,
        user_id: object,
        code_hashes: Sequence[str],
        created_at: datetime,
    ) -> None:
        model = self.RecoveryCodeModel
        # A statement, run now: a deleted object waits for the flush, which
        # inserts the new rows first, so a table unique on (user_id,
        # code_hash) would refuse a hash the old batch has too.
        session.exec(delete(model).where(col(model.user_id) == user_id))
        for code_hash in code_hashes:
            session.add(
                _construct_record(
                    model,
                    user_id=user_id,
                    code_hash=code_hash,
                    created_at=_bind_datetime(model, "created_at", created_at),
                )
            )

    def use_recovery_code(
        self, user_id: object, code_hash: str, *, used_at: datetime
    ) -> bool:
        model = self.RecoveryCodeModel
        user_id = _coerce_id(model, "user_id", user_id)
        if user_id is _NO_MATCH:
            return False
        with self._open_session() as session:
            result = session.exec(
                update(model)
                .where(
                    col(model.user_id) == user_id,
                    col(model.code_hash) == code_hash,
                    col(model.used_at) == None,  # noqa: E711
                )
                .values(used_at=_bind_datetime(model, "used_at", used_at))
            )
            session.commit()
        return result.rowcount > 0
