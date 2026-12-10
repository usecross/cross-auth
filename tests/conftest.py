import os
import threading
import time
import uuid
from collections.abc import Callable, Generator, Mapping
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, cast

import bcrypt
import pytest
from cross_web import HTTPRequest

from cross_auth import (
    AccountsStorage,
    CommitCallback,
    Context,
    DisconnectResult,
    OAuthClient,
    OAuthServer,
    PasswordHasher,
    SecondaryStorage,
    SessionActivityStorage,
    SessionListOrder,
    SessionListResult,
    SessionStatus,
    SessionStorage,
    SocialAccountCreate,
    User as StorageUser,
    User as UserProtocol,
    UserCreate,
    session_status,
)
from cross_auth._issuer import AuthorizationCodeGrantData, Issuer
from cross_auth.exceptions import CrossAuthException
from cross_auth.social_providers.oauth import OAuth2Exception
from cross_auth.social_providers.oidc import OIDCProvider

TEST_PASSWORD = "password123"
NEW_PASSWORD = "a new password"
# The only id_token StubOIDCProvider accepts.
VALID_TOKEN = "valid-id-token"
# Not the generic refusal's 403, so a response shows whose status it has.
SUSPENDED = CrossAuthException("account_suspended", "Account suspended", 423)

TEST_CLIENTS = {
    client_id: OAuthClient(
        client_id=client_id, redirect_uris=("http://valid-frontend.com/callback",)
    )
    for client_id in ("test_client_id", "my_app_client_id", "test")
}
# The deprecated password grant is opt-in; tests that cover it use this server.
LEGACY_PASSWORD_SERVER = OAuthServer(get_client=TEST_CLIENTS.get, password_grant=True)


def _same_id(left: Any, right: Any) -> bool:
    return str(left) == str(right)


@dataclass
class SocialAccount:
    id: str
    user_id: str
    provider_user_id: str
    provider: str
    access_token: str | None = None
    refresh_token: str | None = None
    access_token_expires_at: datetime | None = None
    refresh_token_expires_at: datetime | None = None
    scope: str | None = None
    provider_email: str | None = None
    provider_email_verified: bool | None = None
    is_login_method: bool = True


@dataclass
class User:
    id: str
    email: str
    email_verified: bool
    hashed_password: str | None
    social_accounts: list[SocialAccount]

    @property
    def has_usable_password(self) -> bool:
        return self.hashed_password is not None


class MemoryStorage(SecondaryStorage):
    def __init__(self) -> None:
        self.data: dict[str, tuple[str, float | None]] = {}
        self._increment_lock = threading.Lock()

    def set(self, key: str, value: str, ttl: int | None = None) -> None:
        expires_at = time.monotonic() + ttl if ttl is not None else None
        self.data[key] = (value, expires_at)

    def get(self, key: str) -> str | None:
        if (entry := self.data.get(key)) is None:
            return None
        value, expires_at = entry
        if expires_at is not None and time.monotonic() >= expires_at:
            del self.data[key]
            return None
        return value

    def delete(self, key: str) -> None:
        self.data.pop(key, None)

    def pop(self, key: str) -> str | None:
        """Atomically get and delete a key. Returns None if key doesn't exist."""
        value = self.get(key)
        self.data.pop(key, None)
        return value

    def increment(self, key: str, ttl: int) -> int:
        # Atomic as the protocol requires, for tests that send requests at once.
        with self._increment_lock:
            current = self.get(key)
            if current is None:
                self.set(key, "1", ttl=ttl)
                return 1
            count = int(current) + 1
            self.data[key] = (str(count), self.data[key][1])
            return count


@dataclass
class MemorySessionRecord:
    id: str
    token_hash: str
    user_id: str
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
    mfa_method: str | None = None

    @property
    def status(self) -> SessionStatus:
        return session_status(self)


@dataclass
class MemorySessionListResult:
    records: list[MemorySessionRecord]
    next_cursor: str | None = None


# order_by -> (sort key, descending?), mirroring the SQLModel adapter's
# _ORDER_FIELDS.
_SESSION_ORDER: dict[
    SessionListOrder, tuple[Callable[[MemorySessionRecord], datetime], bool]
] = {
    "updated_at_desc": (lambda record: record.updated_at, True),
    "updated_at_asc": (lambda record: record.updated_at, False),
    "created_at_desc": (lambda record: record.created_at, True),
    "created_at_asc": (lambda record: record.created_at, False),
    "expires_at_desc": (lambda record: record.expires_at, True),
    "expires_at_asc": (lambda record: record.expires_at, False),
}


class BasicMemorySessionStorage(SessionStorage):
    """A session storage that cannot record activity between refreshes."""

    def __init__(self):
        self.records: dict[str, MemorySessionRecord] = {}

    def on_commit(self, callback: CommitCallback) -> None:
        callback()

    def create(
        self,
        *,
        token_hash: str,
        user_id: Any,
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
    ) -> MemorySessionRecord:
        record = MemorySessionRecord(
            id=str(uuid.uuid4()),
            token_hash=token_hash,
            user_id=str(user_id),
            created_at=created_at,
            updated_at=updated_at,
            expires_at=expires_at,
            client_id=client_id,
            client_name=client_name,
            user_agent=user_agent,
            ip=ip,
            last_active_at=last_active_at,
            login_method=login_method,
            mfa_method=mfa_method,
        )
        self.records[record.id] = record
        return record

    def get(self, *, token_hash: str, now: datetime) -> MemorySessionRecord | None:
        record = next(
            (
                record
                for record in self.records.values()
                if record.token_hash == token_hash
            ),
            None,
        )
        if record is None or session_status(record, now=now) != "active":
            return None
        return record

    def get_any(self, session_id: Any) -> MemorySessionRecord | None:
        return self.records.get(str(session_id))

    def list_for_user(
        self,
        user_id: Any,
        *,
        now: datetime,
        status: SessionStatus | None = None,
        order_by: SessionListOrder = "updated_at_desc",
        limit: int = 50,
        cursor: str | None = None,
    ) -> SessionListResult:
        records = [
            record for record in self.records.values() if record.user_id == str(user_id)
        ]
        if status is not None:
            records = [
                record
                for record in records
                if session_status(record, now=now) == status
            ]

        sort_key, descending = _SESSION_ORDER[order_by]
        records.sort(key=sort_key, reverse=descending)
        return cast(
            SessionListResult,
            MemorySessionListResult(records=records[:limit]),
        )

    def refresh(
        self,
        session_id: Any,
        *,
        updated_at: datetime,
        expires_at: datetime,
        last_active_at: datetime | None = None,
    ) -> MemorySessionRecord | None:
        record = self.get_any(session_id)
        if (
            record is None
            or record.revoked_at is not None
            or record.expires_at < updated_at
        ):
            return None
        if record.updated_at >= updated_at:
            return record
        record.updated_at = updated_at
        record.expires_at = expires_at
        if last_active_at is not None and (
            record.last_active_at is None or record.last_active_at < last_active_at
        ):
            record.last_active_at = last_active_at
        return record

    def revoke(self, session_id: Any, *, revoked_at: datetime) -> bool:
        record = self.get_any(session_id)
        if record is None or session_status(record, now=revoked_at) != "active":
            return False
        record.revoked_at = revoked_at
        return True

    def revoke_all_for_user(
        self,
        user_id: Any,
        *,
        revoked_at: datetime,
        except_session_id: Any | None = None,
    ) -> int:
        count = 0
        for record in self.records.values():
            if record.user_id != str(user_id):
                continue
            if except_session_id is not None and record.id == str(except_session_id):
                continue
            if session_status(record, now=revoked_at) == "active":
                record.revoked_at = revoked_at
                count += 1
        return count


class MemorySessionStorage(BasicMemorySessionStorage, SessionActivityStorage):
    def record_activity(
        self,
        session_id: Any,
        *,
        last_active_at: datetime,
        since: datetime,
    ) -> MemorySessionRecord | None:
        record = self.get_any(session_id)
        if (
            record is None
            or record.revoked_at is not None
            or record.expires_at < last_active_at
            or (record.last_active_at is not None and record.last_active_at > since)
        ):
            return None
        record.last_active_at = last_active_at
        return record


class DeferredSessionStorage(MemorySessionStorage):
    """Holds commit callbacks until the test commits or rolls back the store."""

    def __init__(self):
        super().__init__()
        self.pending: list[CommitCallback] = []
        self._committed = deepcopy(self.records)

    def on_commit(self, callback: CommitCallback) -> None:
        self.pending.append(callback)

    def commit(self) -> None:
        self._committed = deepcopy(self.records)
        pending, self.pending = self.pending, []
        for callback in pending:
            callback()

    def rollback(self) -> None:
        self.records = deepcopy(self._committed)
        self.pending = []


class MemoryAccountsStorage:
    def __init__(self, test_password_hash: str, *, shared_connections: bool = False):
        self.shared_connections = shared_connections
        self.last_user_extra_fields: dict[str, Any] = {}
        self.last_social_account_extra_fields: dict[str, Any] = {}
        self.social_account_extra_fields_history: list[dict[str, Any]] = []
        self.data = {
            "test": User(
                id="test",
                email="test@example.com",
                email_verified=True,
                hashed_password=test_password_hash,
                social_accounts=[],
            )
        }

    def find_user_by_email(self, email: str) -> User | None:
        return next((user for user in self.data.values() if user.email == email), None)

    def find_user_by_id(self, id: Any) -> User | None:
        return self.data.get(id)

    def create_user(
        self,
        *,
        user_info: dict[str, Any],
        email: str,
        email_verified: bool,
        extra_fields: Mapping[str, Any] | None = None,
    ) -> User:
        if self.find_user_by_email(email) is not None:
            raise ValueError("User already exists")

        self.last_user_extra_fields = dict(extra_fields or {})

        user = User(
            id=str(user_info["id"]),
            email=email,
            email_verified=email_verified,
            hashed_password=None,
            social_accounts=[],
        )

        self.data[str(user_info["id"])] = user

        return user

    def find_social_account(
        self,
        provider: str,
        provider_user_id: str,
        user_id: Any | None = None,
        is_login_method: bool | None = None,
    ) -> SocialAccount | None:
        matches = [
            account
            for user in self.data.values()
            for account in user.social_accounts
            if account.provider == provider
            and account.provider_user_id == provider_user_id
            and (user_id is None or _same_id(account.user_id, user_id))
            and (is_login_method is None or account.is_login_method == is_login_method)
        ]
        if len(matches) > 1:
            raise ValueError("Multiple social accounts match; scope the lookup")
        return matches[0] if matches else None

    def has_social_account(self, *, provider: str, provider_user_id: str) -> bool:
        return any(
            account.provider == provider
            and account.provider_user_id == provider_user_id
            for user in self.data.values()
            for account in user.social_accounts
        )

    def find_social_account_by_id(
        self,
        social_account_id: Any,
    ) -> SocialAccount | None:
        return next(
            (
                social_account
                for user in self.data.values()
                for social_account in user.social_accounts
                if _same_id(social_account.id, social_account_id)
            ),
            None,
        )

    def list_social_accounts(self, *, user_id: Any) -> list[SocialAccount]:
        user = self.find_user_by_id(user_id)
        if user is None:
            return []
        return list(user.social_accounts)

    def create_user_with_identity(
        self,
        *,
        user: UserCreate,
        identity: Callable[[StorageUser], SocialAccountCreate],
    ) -> tuple[User, SocialAccount]:
        previous_data = deepcopy(self.data)
        try:
            created_user = self.create_user(**user)
            identity_data = identity(created_user)
            if not _same_id(identity_data["user_id"], created_user.id):
                raise ValueError("The signup identity must belong to the new user")
            account = self.create_social_account(**identity_data)
        except Exception:
            self.data = previous_data
            raise
        return created_user, account

    def create_social_account(
        self,
        *,
        user_id: str,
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
        if user_id not in self.data:
            raise ValueError("User does not exist")

        own_account = None
        for user in self.data.values():
            for account in user.social_accounts:
                if (
                    account.provider != provider
                    or account.provider_user_id != provider_user_id
                ):
                    continue

                if _same_id(account.user_id, user_id):
                    own_account = account
                elif not self.shared_connections or (
                    is_login_method and account.is_login_method
                ):
                    raise CrossAuthException("account_already_linked")

        if own_account is not None:
            if is_login_method and not own_account.is_login_method:
                raise CrossAuthException("account_already_linked")
            return own_account

        user = self.data[user_id]

        social_account = SocialAccount(
            id=str(uuid.uuid4()),
            user_id=user_id,
            provider=provider,
            provider_user_id=provider_user_id,
            access_token=access_token,
            refresh_token=refresh_token,
            access_token_expires_at=access_token_expires_at,
            refresh_token_expires_at=refresh_token_expires_at,
            scope=scope,
            provider_email=provider_email,
            provider_email_verified=provider_email_verified,
            is_login_method=is_login_method,
        )

        user.social_accounts.append(social_account)
        self.last_social_account_extra_fields = dict(extra_fields or {})
        self.social_account_extra_fields_history.append(
            self.last_social_account_extra_fields
        )

        return social_account

    def update_social_account(
        self,
        social_account_id: str,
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
        social_account = next(
            (
                social_account
                for user in self.data.values()
                for social_account in user.social_accounts
                if _same_id(social_account.id, social_account_id)
            ),
            None,
        )

        if social_account is None:
            raise ValueError("Social account does not exist")

        if enable_login:
            login_owner = self.find_social_account(
                provider=social_account.provider,
                provider_user_id=social_account.provider_user_id,
                is_login_method=True,
            )
            if login_owner is not None and not _same_id(
                login_owner.user_id, social_account.user_id
            ):
                raise CrossAuthException("account_already_linked")

            social_account.is_login_method = True

        social_account.access_token = access_token
        social_account.refresh_token = refresh_token
        social_account.access_token_expires_at = access_token_expires_at
        social_account.refresh_token_expires_at = refresh_token_expires_at
        social_account.scope = scope
        social_account.provider_email = provider_email
        social_account.provider_email_verified = provider_email_verified
        self.last_social_account_extra_fields = dict(extra_fields or {})
        self.social_account_extra_fields_history.append(
            self.last_social_account_extra_fields
        )

        return social_account

    def disconnect_social_account(
        self, *, user_id: Any, provider: str, social_account_id: Any
    ) -> DisconnectResult:
        user = self.find_user_by_id(user_id)
        account = self.find_social_account_by_id(social_account_id)
        if (
            user is None
            or account is None
            or not _same_id(account.user_id, user_id)
            or account.provider != provider
        ):
            return "not_found"

        if account.is_login_method and not user.has_usable_password:
            has_alternative = any(
                other.is_login_method and not _same_id(other.id, account.id)
                for other in self.list_social_accounts(user_id=user_id)
            )
            if not has_alternative:
                return "last_login_method"

        self.delete_social_account(account.id)
        return "disconnected"

    def delete_social_account(self, social_account_id: Any) -> None:
        for user in self.data.values():
            user.social_accounts = [
                account
                for account in user.social_accounts
                if not _same_id(account.id, social_account_id)
            ]

    def on_commit(self, callback: CommitCallback) -> None:
        callback()


class PasswordAccountsStorage(MemoryAccountsStorage):
    """The memory accounts storage, able to store new passwords.

    It records the hasher it hashes each one with.
    """

    def __init__(self, test_password_hash: str, *, shared_connections: bool = False):
        super().__init__(test_password_hash, shared_connections=shared_connections)
        self.hashers: list[PasswordHasher] = []

    def set_password(
        self, user_id: Any, password: str, *, password_hasher: PasswordHasher
    ) -> User | None:
        self.hashers.append(password_hasher)
        user = self.find_user_by_id(user_id)
        if user is None:
            return None
        user.hashed_password = password_hasher.hash(password)
        return user


class TransactionalAccountsStorage(MemoryAccountsStorage):
    """Writes inside ``atomic()`` commit, or roll back, with the outermost block."""

    def __init__(self, test_password_hash: str):
        super().__init__(test_password_hash)
        self._scopes: list[list[CommitCallback]] = []

    @contextmanager
    def atomic(self) -> Generator[None, None, None]:
        snapshot = deepcopy(self.data)
        self._scopes.append([])
        try:
            yield
        except BaseException:
            self._scopes.pop()
            self.data = snapshot
            raise
        callbacks = self._scopes.pop()
        if self._scopes:
            # Releasing a savepoint hands its callbacks to the enclosing block.
            self._scopes[-1].extend(callbacks)
            return
        for callback in callbacks:
            callback()

    def on_commit(self, callback: CommitCallback) -> None:
        if self._scopes:
            self._scopes[-1].append(callback)
        else:
            callback()


class StubOIDCProvider(OIDCProvider):
    """An OIDC provider with canned claims, for the sign-in flow around a token.

    The provider test suites cover the JWT crypto.
    """

    id = "stub"

    def __init__(self, claims: dict[str, Any]):
        super().__init__(client_id="stub-client")
        self.claims = claims
        self.validated_tokens: list[str] = []

    def validate_id_token(
        self, id_token: str, secondary_storage: SecondaryStorage
    ) -> dict[str, Any]:
        self.validated_tokens.append(id_token)
        if id_token != VALID_TOKEN:
            raise OAuth2Exception(error="invalid_token", error_description="bad token")
        return dict(self.claims)


class Rule:
    """A ``user_can_authenticate`` rule that refuses the user ids in ``refused``.

    It records each user it checks. It refuses with False or, when set, with
    ``error``: raised, or returned with ``returns``.
    """

    def __init__(self) -> None:
        self.refused: set[str] = set()
        self.error: CrossAuthException | None = None
        self.returns = False
        self.checked: list[str] = []

    def __call__(self, user: UserProtocol) -> bool | CrossAuthException:
        self.checked.append(str(user.id))
        if str(user.id) not in self.refused:
            return True
        if self.error is None:
            return False
        if self.returns:
            return self.error
        raise self.error


@pytest.fixture(scope="session")
def test_password_hash() -> str:
    # Low cost: tests verify this hash often and only need a valid bcrypt hash.
    return bcrypt.hashpw(TEST_PASSWORD.encode(), bcrypt.gensalt(rounds=4)).decode()


@pytest.fixture
def secondary_storage() -> SecondaryStorage:
    return MemoryStorage()


@pytest.fixture
def session_storage() -> MemorySessionStorage:
    return MemorySessionStorage()


@pytest.fixture
def accounts_storage(test_password_hash: str) -> MemoryAccountsStorage:
    return MemoryAccountsStorage(test_password_hash)


@pytest.fixture
def logged_in_user(accounts_storage: MemoryAccountsStorage) -> User:
    user = accounts_storage.find_user_by_email("test@example.com")
    assert user is not None
    return user


@pytest.fixture
def context(
    secondary_storage: SecondaryStorage,
    accounts_storage: AccountsStorage,
    session_storage: SessionStorage,
    logged_in_user: User,
) -> Context:
    def _get_user_from_request(request: HTTPRequest) -> UserProtocol | None:
        if request.headers.get("Authorization") == "Bearer test":
            return cast(UserProtocol, logged_in_user)

        return None

    return Context(
        secondary_storage=secondary_storage,
        accounts_storage=accounts_storage,
        session_storage=session_storage,
        get_user_from_request=_get_user_from_request,
        # The provider and token flow tests exercise the OAuth server.
        oauth_server=OAuthServer(get_client=TEST_CLIENTS.get),
    )


@pytest.fixture
def rule() -> Rule:
    return Rule()


@pytest.fixture(params=["raised", "returned"])
def own_error_rule(request: pytest.FixtureRequest, rule: Rule) -> Rule:
    """A rule that refuses with SUSPENDED: raised in one run, returned in the other."""
    rule.error = SUSPENDED
    rule.returns = request.param == "returned"
    return rule


@pytest.fixture
def issuer() -> Issuer:
    return Issuer()


@pytest.fixture
def expired_code(secondary_storage: SecondaryStorage) -> str:
    code = "test"
    secondary_storage.set(
        f"oauth:code:{code}",
        AuthorizationCodeGrantData(
            user_id="test",
            expires_at=datetime.now(tz=timezone.utc) - timedelta(seconds=1),
            client_id="test",
            redirect_uri="http://valid-frontend.com/callback",
            code_challenge="test",
            code_challenge_method="S256",
        ).model_dump_json(),
    )
    return code


@pytest.fixture
def valid_code(secondary_storage: SecondaryStorage) -> str:
    code = "test"
    # For code verifier "test", the S256 code challenge is "n4bQgYhMfWWaL-qgxVrQFaO_TxsrC4Is0V1sFbDwCgg"
    secondary_storage.set(
        f"oauth:code:{code}",
        AuthorizationCodeGrantData(
            user_id="test",
            expires_at=datetime.now(tz=timezone.utc) + timedelta(seconds=10),
            client_id="test",
            redirect_uri="http://valid-frontend.com/callback",
            code_challenge="n4bQgYhMfWWaL-qgxVrQFaO_TxsrC4Is0V1sFbDwCgg",
            code_challenge_method="S256",
        ).model_dump_json(),
    )
    return code


def legacy_password_grant() -> pytest.WarningsRecorder:
    """Expect the deprecation warning a password-grant request emits."""
    return pytest.warns(
        DeprecationWarning, match="The OAuth password grant is deprecated"
    )


@pytest.fixture(scope="module")
def redis_client() -> Generator[Any, None, None]:
    """A client for a real Redis server in a container; skipped without Docker."""
    from testcontainers.redis import RedisContainer

    try:
        # Without Docker, building the container can fail as well as starting it.
        container = RedisContainer("redis:7-alpine")
        container.start()
    except Exception as exc:
        if os.environ.get("CI"):
            raise
        pytest.skip(f"Docker unavailable for testcontainers: {exc}")
    try:
        yield container.get_client()
    finally:
        container.stop()
