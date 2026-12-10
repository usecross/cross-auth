---
title: Storage
description:
  Connect Cross-Auth to your database with a built-in adapter or by implementing
  the storage protocols.
order: 1
section: Guides
---

## Overview

Cross-Auth keeps three storage concerns separate:

- `SecondaryStorage` stores short-lived values such as authorization codes, PKCE
  challenges, and link codes.
- `AccountsStorage` looks up and creates users and their social accounts.
- `SessionStorage` stores durable, revocable session records for browser cookies
  and bearer tokens issued by `/token`.

There are two ways to provide them:

1. **Use a built-in adapter.** Cross-Auth ships a Redis adapter and subclassable
   SQLModel adapters that implement the repetitive protocol code for you. You
   keep ownership of your models and migrations. This is the recommended path
   for most apps.
2. **Implement the protocols directly.** The protocols are plain
   [structural](https://docs.python.org/3/library/typing.html#typing.Protocol)
   interfaces — implement the methods on any object and Cross-Auth will accept
   it. Use this for ORMs without a built-in adapter, or for custom storage.

## Built-in adapters

The adapters are optional and live behind extras, so the core library never
pulls in Redis or SQLModel:

```bash
uv add 'cross-auth[redis]'      # RedisStorage
uv add 'cross-auth[sqlmodel]'   # SQLModel adapters
uv add 'cross-auth[redis,sqlmodel]'
```

### RedisStorage

`RedisStorage` implements `SecondaryStorage`. For the common case, create it
from a Redis URL and close it during application shutdown:

```python
from cross_auth.storage.redis import RedisStorage

secondary_storage = RedisStorage.from_url("redis://localhost:6379")

# On application shutdown:
secondary_storage.close()
```

`from_url()` owns the synchronous redis-py client and its connection pool;
keyword arguments are passed through to `redis.Redis.from_url()`. If you inject
an existing client with `RedisStorage(client)`, it remains caller-owned and
`RedisStorage.close()` leaves it open. Client injection is useful for custom
pools, Redis Cluster or Sentinel setup, instrumentation, and tests. The
read-only `client` property exposes the underlying redis-py client when an
application needs commands outside the secondary-storage protocol.

It requires a **synchronous** redis-py client (the `redis` extra installs
redis-py >= 5.0) against a **Redis server 6.2 or newer**. `RedisStorage` raises
`TypeError` at construction for an async client (e.g. `redis.asyncio.Redis`) —
an async client's methods would silently return an unawaited coroutine instead
of doing anything, so it's rejected up front rather than failing on the first
call.

It stores values with optional TTL, normalizes byte and string responses to
`str | None`, and uses Redis `GETDEL` for atomic `pop`. A `ttl` of zero or less
means "already expired": the key is deleted instead of stored.

### SQLModelAccountsStorage

Pass your models to `SQLModelAccountsStorage` — it implements all of
`AccountsStorage`, including atomic user and identity creation. Map app-specific
user columns with the public typed hooks described below. Use the public
`build_user` extension when required application rows must share the signup
transaction.

Define your tables by inheriting `SQLModelUser` and `SQLModelSocialAccount`. The
bases supply common auth fields; you still control table names, primary keys,
foreign keys, identity constraints, and migrations. User verification may be a
column or writable property. Social accounts may be a relationship or property,
or may be omitted entirely when account access goes through the adapter's
storage queries. Credential fields may be columns or properties when excluded
from writes.

```python
from datetime import datetime

from sqlalchemy import UniqueConstraint
from sqlmodel import Field, Relationship

from cross_auth.storage.sqlmodel import SQLModelSocialAccount, SQLModelUser


class SocialAccount(SQLModelSocialAccount, table=True):
    __table_args__ = (UniqueConstraint("provider", "provider_user_id"),)

    id: int | None = Field(default=None, primary_key=True)
    user_id: int = Field(foreign_key="user.id")
    access_token: str | None = None
    refresh_token: str | None = None
    access_token_expires_at: datetime | None = None
    refresh_token_expires_at: datetime | None = None
    scope: str | None = None

    user: "User" = Relationship(back_populates="social_accounts")


class User(SQLModelUser, table=True):
    id: int | None = Field(default=None, primary_key=True)
    email: str = Field(index=True, unique=True)
    email_verified: bool = False

    social_accounts: list[SocialAccount] = Relationship(
        back_populates="user", sa_relationship_kwargs={"lazy": "selectin"}
    )
```

Then the adapter:

```python
from sqlmodel import Session, create_engine

from cross_auth.storage.sqlmodel import SQLModelAccountsStorage

# The "+psycopg" driver needs a database driver installed (e.g. `pip install psycopg`).
engine = create_engine("postgresql+psycopg://localhost/myapp")

accounts_storage = SQLModelAccountsStorage(
    User, SocialAccount, session_factory=lambda: Session(engine)
)
```

`create_user_with_identity` saves the new user, provider identity, and required
application rows in one adapter-owned transaction, subject to the bind and
builder requirements below. If any part fails, writes in that transaction roll
back. It returns both records fully loaded, so they stay readable after the
session closes. Like standalone `create_user`, it bypasses `filter_user_query`
when returning the newly created user.

`UserModel` and `SocialAccountModel` must resolve through `Session.get_bind` to
the **same `Engine` or `Connection` object**. Two engines pointing at the same
database URL are not sufficient. A split binding raises `RuntimeError` before
user construction or writes; signup is not a distributed transaction across
binds. Application rows queued by `build_user` must share that bind too.

The default user creation validates and applies mapped `extra_fields` from the
`user.create` hook, then assigns `email_verified` through the model attribute.
That supports either a mapped field or a writable property backed by a
differently named column.

Use `@auth.before("user.create")` for signup policy and mapped app fields,
`@auth.after("user.create")` for post-commit work such as telemetry or welcome
emails. Those are public lifecycle hooks and apply regardless of the storage
implementation.

If related rows must commit atomically with the user, subclass the adapter and
override its public `build_user` method. Existing `_build_user` overrides remain
supported, but new code should use `build_user`. Call `super()`, add your rows
to the supplied session, and return the user; the adapter adds the returned
user. Prefer queuing related rows with `session.add()` and letting the adapter
flush them. Before its first flush during signup, it checks that all pending,
dirty and deleted rows resolve to the same transactional bind as the user and
identity, raising `RuntimeError` for a mismatch.

Do not commit or perform external I/O here; the adapter owns the transaction
boundary. A custom builder that executes SQL itself, including SQL emitted by an
explicit flush or autoflush, is responsible for keeping those writes in the
supplied session's same-bind transaction. The queued-row check does not validate
SQL already executed by the builder or make cross-bind writes atomic. With that
contract, related rows commit or roll back together with the provider identity.

```python
class AccountsStore(SQLModelAccountsStorage[User, SocialAccount]):
    UserModel = User
    SocialAccountModel = SocialAccount

    def build_user(self, *, session, **kwargs):
        user = super().build_user(session=session, **kwargs)
        session.add(Team(owner=user))  # joins the same commit
        return user


accounts_storage = AccountsStore(session_factory=lambda: Session(engine))
```

When upgrading a SQLModel subclass, move customization from `create_user` to
`build_user`, and from `create_social_account` to the typed social-account
hooks. Atomic signup does not call those standalone creation methods, because
each commits its own transaction. Existing `_build_user` overrides still run.

Register policy, mapped fields, and post-commit behavior on the `CrossAuth`
instance:

```python
from dataclasses import replace

from cross_auth.hooks import AfterUserCreateEvent, BeforeUserCreateEvent


@auth.before("user.create")
def require_invite(event: BeforeUserCreateEvent) -> None:
    if not is_invited(event.email):
        raise CrossAuthException("signup_not_allowed", "Invite only")


@auth.before("user.create")
def store_full_name(event: BeforeUserCreateEvent) -> BeforeUserCreateEvent:
    return replace(
        event,
        extra_fields={**event.extra_fields, "full_name": event.user_info["name"]},
    )


@auth.after("user.create")
def track_signup(event: AfterUserCreateEvent) -> None:
    telemetry.capture("account_created", user_id=event.user.id)
```

Everything else (`find_user_by_email`, `find_social_account`,
`create_social_account`, `update_social_account`, `delete_social_account`, and
the rest) is handled by the base.

Configuration is validated at construction: a missing model declaration, a model
missing an attribute the `User`/`SocialAccount` protocols require, or a
non-callable `session_factory` raises a `TypeError` at startup rather than on
the first login. The token columns the adapter writes by default
(`access_token`, `refresh_token`, their expiries, and `scope`) are checked too,
because SQLModel silently ignores unknown constructor kwargs — without the
check, a missing column would silently drop OAuth tokens. An app that
deliberately does not persist provider credentials can declare those optional
fields explicitly:

```python
class AccountsStore(SQLModelAccountsStorage[User, SocialAccount]):
    excluded_social_account_fields = frozenset(
        {
            "access_token",
            "refresh_token",
            "access_token_expires_at",
            "refresh_token_expires_at",
            "scope",
        }
    )
```

Only those five optional credential fields can be excluded; identity and login
fields remain required. The social-account model must still expose the five
credential attributes as readable properties because Cross-Auth reads them when
preserving credentials during a tokenless sign-in. A storage that never persists
credentials can return `None` from those properties.

Mapped credential expiry columns are normalized to timezone-aware values on
reads: naive datetimes returned by the database are labeled UTC. Property-backed
`access_token_expires_at` and `refresh_token_expires_at` must themselves return
a timezone-aware `datetime` or `None`, even if their backing columns are naive.
The adapter does not assign to read-only properties or normalize their backing
fields; a property returning a naive datetime raises `TypeError` when read by
the adapter.

#### Adapter customization

Override these methods instead of reimplementing whole protocol methods:

- `filter_user_query(statement)` - refine user lookups, e.g. scope users to a
  tenant. (`create_user` deliberately skips this filter.) Do not use it to hide
  soft-deleted or suspended users: sign-in needs to find them, to refuse them
  with
  [`user_can_authenticate`](/docs/session-authentication#soft-deleted-users)
  rather than sign up a second user with their email.
- `filter_social_account_query(statement)` - scope social accounts, e.g. by
  tenant. Applied to reads **and** writes, so a scoped store can't be made to
  update or delete rows its lookups would never return. This filter does not
  apply to ORM relationships loaded by the application; use
  `list_social_accounts` for a filtered read.

For related rows that must share signup's transaction, the public `build_user`
extension point is described above. Prefer typed hooks for everything that does
not need the SQLModel session.

`excluded_social_account_fields` is the corresponding declarative setting for
omitting optional provider credentials from writes.

```python
class AccountsStore(SQLModelAccountsStorage[User, SocialAccount]):
    UserModel = User
    SocialAccountModel = SocialAccount

    def filter_user_query(self, statement):
        # Assumes your User model adds a tenant_id column.
        return statement.where(User.tenant_id == current_tenant_id())
```

Custom social-account columns do not require subclass methods. The
`social_account.create` and `social_account.update` hooks can add
`extra_fields`, which the SQLModel adapter validates and writes:

```python
from dataclasses import replace

from cross_auth.hooks import (
    BeforeSocialAccountCreateEvent,
    BeforeSocialAccountUpdateEvent,
)


@auth.before("social_account.create")
@auth.before("social_account.update")
def store_provider_username(
    event: BeforeSocialAccountCreateEvent | BeforeSocialAccountUpdateEvent,
) -> BeforeSocialAccountCreateEvent | BeforeSocialAccountUpdateEvent:
    username = (
        event.user_info.get("login") or event.provider_email or event.provider_user_id
    )
    return replace(
        event,
        extra_fields={**event.extra_fields, "provider_username": username},
    )
```

`extra_fields` cannot replace standard social-account fields; use the dedicated
event field when it is writable. Unknown SQLModel column names fail at write
time instead of being silently ignored.

### SQLModelSessionStorage

Pass your session model to `SQLModelSessionStorage` — it implements every
`SessionStorage` method, including keyset cursor pagination and status
filtering. No storage subclass is needed unless you want to override behaviour.

Inherit `SQLModelSession` to get the timestamps, client metadata, the
`login_method` column (see
[Login method](/docs/session-authentication#login-method)), internal
`token_hash` column, and computed `status` property. Only the hash is stored,
never the raw token. `token_hash` has a unique index: every authenticated
request looks its session up by the hash, so the database makes sure each hash
belongs to exactly one session. Define only your own primary key and user ID
column:

```python
from sqlmodel import Field

from cross_auth.storage.sqlmodel import SQLModelSession


class UserSession(SQLModelSession, table=True):
    id: int | None = Field(default=None, primary_key=True)
    user_id: int = Field(foreign_key="user.id", index=True)
```

Cross-Auth passes user IDs to the session layer as strings
(`login(user_id: str)`), but the adapter coerces them to your column's type.
Declare `user_id` as `str`, `int`, or `UUID` to match your user table's primary
key. Override inherited fields when you need other indexes, database column
names, or timezone-aware types. If you redeclare `token_hash`, keep it unique
(`Field(unique=True, index=True)`). The inherited `status` property delegates to
`session_status`, so it agrees with the adapter's active/expired/revoked
filters.

**Migration (0.47):** the `token_hash` index of `SQLModelSession` is now unique.
Tables created by earlier versions keep their non-unique index until you migrate
them, and Alembic's autogenerate reports the change as a dropped and re-added
`ix_<table>_token_hash`. Session tokens are random, so no two sessions should
share a hash, but check before migrating, and delete any rows this query finds;
the devices using them have to sign in again:

```sql
SELECT token_hash, COUNT(*) FROM usersession GROUP BY token_hash HAVING COUNT(*) > 1;
```

Then recreate the index as unique:

```python
op.drop_index("ix_usersession_token_hash", table_name="usersession")
op.create_index("ix_usersession_token_hash", "usersession", ["token_hash"], unique=True)
```

If your model already redeclared
`token_hash: str = Field(unique=True, index=True)`, the table already has this
index: drop the override, nothing changes in the database.

**Migration (0.42):** `SQLModelSession` gained a nullable `login_method` column.
Add it to every session table before deploying, or every session read fails.
Alembic's autogenerate picks it up; by hand:

```python
op.add_column("usersession", sa.Column("login_method", sa.String(), nullable=True))
```

Existing rows keep `login_method = NULL`.

**Migration:** existing tables must inherit the corresponding base instead of
`SQLModel`. Existing field declarations can remain as overrides; this
inheritance change does not require a database migration when the resulting
columns and indexes are unchanged. The adapter checks inheritance and required
attributes at construction. IDs, relationships, verification, and credential
properties remain application-defined and are checked at startup. A user
relationship for social accounts is optional; use `list_social_accounts` when
the user model does not declare one.

```python
from cross_auth.storage.sqlmodel import SQLModelSessionStorage

session_storage = SQLModelSessionStorage(
    UserSession, session_factory=lambda: Session(engine)
)
```

To override behaviour, subclass and declare the model as a class attribute
instead:

```python
class SessionStore(SQLModelSessionStorage[UserSession]):
    SessionModel = UserSession
```

Datetime columns may be plain (timezone-naive) as above — values are stored as
UTC wall time and come back timezone-aware UTC, regardless of the database
connection's time zone — or declared with `DateTime(timezone=True)` if you
prefer `timestamptz` columns.

#### Pagination cursors

`list_for_user` pages with opaque keyset cursors. A cursor is bound to the
`order_by` it was minted under; replaying it with a different ordering, or
sending a malformed cursor, raises `InvalidCursorError` (a `ValueError` subclass
from `cross_auth.exceptions`) — map it to a 400 in your session-listing
endpoint:

```python
from cross_auth.exceptions import InvalidCursorError

try:
    result = auth.list_sessions(user_id, cursor=cursor)
except InvalidCursorError:
    raise HTTPException(status_code=400, detail="Invalid cursor")
```

The built-in cursor encoder and decoder both limit cursors to **4096 encoded
characters**, including the encoded ordering, timestamp, and JSON-escaped row
ID. This is not a 4096-character allowance for the ID alone. Pagination supports
integer, string and UUID session IDs; an ID that makes the encoded cursor too
large causes encoding to raise `ValueError` (use shorter IDs). An incoming
cursor over the same limit raises `InvalidCursorError`.

### The session factory

Both SQLModel adapters take a `session_factory` rather than a live `Session`. A
SQLModel `Session` is a short-lived unit of work, while a `CrossAuth` instance
usually lives for the whole application - accepting one shared session would
make it easy to leak a session across requests. The factory must return a fresh
`Session` each call:

```python
SQLModelSessionStorage(UserSession, session_factory=lambda: Session(engine))
```

The adapter opens a session per operation (with `expire_on_commit=False`, so
committed rows keep their loaded values), commits, and closes it before
returning, so its `on_commit` runs after hooks immediately. Each session must
own its transaction: the adapter raises `RuntimeError` before writing when the
factory returns a session that is already in a transaction, or whose models are
bound to a `Connection` with an open transaction, because committing it would
not commit the application's transaction. The adapter checks the session's
`bind` and, through `Session.get_bind`, the bind of each of its models, so
per-model `binds` and `get_bind` overrides are covered; a `get_bind` that
answers differently from one call to the next is not supported. A `Connection`
with no open transaction is fine: the adapter's session begins and commits its
own. Joining an application-owned SQLAlchemy session or transaction is not
supported; an unrelated transaction on another connection does not affect the
adapter. Use `build_user` for rows that must commit with signup. The adapter
does not change relationship loading: configure a relationship such as
`social_accounts` with SQLAlchemy's `lazy="selectin"` when returned users must
read it after the session closes. A model may omit the relationship entirely;
use `list_social_accounts` for account access in that case. If your models carry
other lazy relationships, configure or load them yourself.

## Implementing the protocols directly

For ORMs without a built-in adapter, implement the protocols on your own
objects. You don't inherit from anything — Cross-Auth accepts any object with
the right methods.

### SecondaryStorage

```python
class SecondaryStorage(Protocol):
    def set(self, key: str, value: str, ttl: int | None = None): ...
    def get(self, key: str) -> str | None: ...
    def delete(self, key: str): ...
    def pop(self, key: str) -> str | None: ...
    def increment(self, key: str, ttl: int) -> int: ...
```

**Implementations must honor `ttl`** (seconds until expiry). The callback checks
its stored authorization-request expiry too, but storage TTL is still needed to
remove abandoned state and expire other temporary records. **`pop` must be
atomic**: authorization codes, link codes, and the device grant's approvals and
tokens are single use because only one `pop` of a key returns its value.
`RedisStorage` enforces it natively via Redis `EX`; a hand-rolled in-memory
store must track and check expiry itself. The example app's
`MemorySecondaryStorage` (`examples/fastapi/main.py`) shows the pattern.

**`pop` and `increment` must be atomic.** `pop` returns a value to one caller
only. `increment` adds one to a counter and returns the new count; a missing or
expired counter starts at 1 and expires `ttl` seconds later, and counting does
not extend it. Two requests that count at the same moment must get different
counts: two-factor authentication uses it to limit
[reauthentication attempts](/docs/two-factor#turning-2fa-on-and-off), and the
expiry is what ends the lockout. `RedisStorage` runs `INCR` and the first
`EXPIRE` in one script, which also works on Redis Cluster.

### Connection ownership and migration

Match database constraints to `account_linking.allow_shared_connections`, which
defaults to `False`. Cross-Auth checks the policy before creation; the database
constraints enforce it when requests run concurrently. No explicit table lock is
required. The same schema rules can be implemented by SQLModel, Django, or
another storage adapter.

There is currently no automatic check that the flag and schema agree. Setting
`False` with a shared schema rejects observed conflicts but cannot prevent two
concurrent first connections. Setting `True` with an exclusive schema still
causes the database to reject sharing.

#### Exclusive ownership (default example)

Require unique `(provider, provider_user_id)`. Each provider identity belongs to
one application user, whether it is connected for API access or enabled for
login. The SQLModel example above uses this constraint:

```python
__table_args__ = (UniqueConstraint("provider", "provider_user_id"),)
```

#### Shared integration connections

Replace global identity uniqueness with both of these rules:

- Unique `(user_id, provider, provider_user_id)` for every connection.
- Unique `(provider, provider_user_id)` where `is_login_method` is true.

For PostgreSQL and SQLite, use the following table arguments instead:

```python
from sqlalchemy import Index, UniqueConstraint, text

__table_args__ = (
    UniqueConstraint("user_id", "provider", "provider_user_id"),
    Index(
        "uq_social_account_login_identity",
        "provider",
        "provider_user_id",
        unique=True,
        postgresql_where=text("is_login_method"),
        sqlite_where=text("is_login_method = 1"),
    ),
)
```

The partial index applies only to login-enabled rows. Integration-only rows may
share an identity across users, but sign-in still has exactly one owner at most.
Both constraints must be installed in the database before enabling sharing,
including promotion through `update_social_account(enable_login=True)`.
Declaring indexes on a model does not migrate an existing table. Shared schemas
without these constraints are unsupported: they cannot guarantee a single login
owner during attachment or promotion. For other databases, use an equivalent
schema that enforces both rules before supporting sharing.

Provider IDs must consistently identify a provider configuration and its subject
namespace. Do not reuse an ID for different issuers whose subjects can overlap.
Ownership is global within the social-account table, even when an adapter
applies query filters, such as for tenants. Tenant filters do not create
separate login ownership.

#### Migrating existing tables

Application-owned tables need an explicit migration. `create_all()` does not add
constraints to existing tables. Adapt these checks to your table/column names:

```sql
-- Must be empty for exclusive ownership.
SELECT provider, provider_user_id, COUNT(*)
FROM socialaccount
GROUP BY provider, provider_user_id
HAVING COUNT(*) > 1;

-- Must be empty for shared connections: duplicates for the same user.
SELECT user_id, provider, provider_user_id, COUNT(*)
FROM socialaccount
GROUP BY user_id, provider, provider_user_id
HAVING COUNT(*) > 1;

-- Must be empty for shared connections: multiple login owners.
SELECT provider, provider_user_id, COUNT(*)
FROM socialaccount
WHERE is_login_method = TRUE
GROUP BY provider, provider_user_id
HAVING COUNT(*) > 1;
```

Stop if a query required for your chosen schema returns rows. Resolve those
records deliberately before adding constraints; do not merge users or reassign
credentials automatically. Keep identity columns and `is_login_method` non-null.

For a table named `socialaccount`, exclusive ownership uses:

```sql
CREATE UNIQUE INDEX uq_socialaccount_identity
ON socialaccount (provider, provider_user_id);
```

Shared connections use these two indexes instead:

```sql
CREATE UNIQUE INDEX uq_socialaccount_user_identity
ON socialaccount (user_id, provider, provider_user_id);

CREATE UNIQUE INDEX uq_socialaccount_login_identity
ON socialaccount (provider, provider_user_id)
WHERE is_login_method = TRUE;
```

When moving from exclusive to shared ownership, add the two new constraints and
upgrade all writers before removing global identity uniqueness and enabling
`allow_shared_connections`. When moving back, resolve all duplicate identities
first, then restore global uniqueness. Coordinate migrations with writers so
duplicates cannot appear between checks and constraint creation. Older code
assumes a single connection globally and must not run against shared identities.

#### Concurrent attachment

The adapter attempts an insert and lets the database enforce ownership. On an
`IntegrityError`, it rolls back and looks for the same user's connection. If
found, it returns that row unchanged, ignoring the supplied creation values. An
attempt to promote that row to a login method still raises
`CrossAuthException("account_already_linked")`.

If no matching connection exists, the original `IntegrityError` propagates. The
adapter does not inspect driver error codes or constraint names to distinguish
ownership conflicts from other integrity failures. Applications that want a
specific HTTP response for these failures must handle them at their boundary.

Use the ordinary authenticated update flow to refresh credentials. Storage
idempotency does not guarantee exactly-once hook delivery; creation hooks can
run for concurrent attempts that resolve to the same connection.

Supply a fresh session from `session_factory`. Concurrent SQLite requests need
separate database connections, such as a file-backed database with a pool, or
external serialization when sharing a single connection. Constraint enforcement
applies to direct SQL writes as well as adapter calls.

Sign-in rejects an identity when it observes connections but no login owner.
This lookup does not lock the identity: with the shared schema, a first login
and another user's integration connection can be created concurrently. The
database still guarantees one login owner and one connection per user.
Cross-Auth never promotes an existing integration-only row through creation.

New-user signup saves the user and identity in one transaction. A losing
concurrent signup rolls back its user and related rows, and may propagate the
backend integrity error. No automatic retry or account linking follows that
failure.

### Safe account disconnection

User-facing disconnects call `disconnect_social_account`, which checks the
current stored credentials and deletes the selected connection in one
transaction. The operation returns one of three `DisconnectResult` values:

- `disconnected`: the deletion committed.
- `not_found`: the user or account is unavailable, or the account does not match
  the supplied user and provider.
- `last_login_method`: removing this login-enabled identity would leave no
  usable password or other login-enabled identity.

Integration-only connections can always be removed without affecting this
policy, but they do not count as alternative login methods. Password eligibility
comes from the user model's `has_usable_password` property; custom models must
return false for absent or unusable credentials.

Custom adapters must serialize disconnects for the same user, reread the current
records, check the alternatives, and delete inside the same transaction. A
separate lookup followed by deletion is unsafe: two requests can each remove the
last remaining alternative. ORM transaction details stay inside the adapter.

SQLModel requires a session with transactions enabled; engine or DBAPI
`AUTOCOMMIT` mode is unsupported. It reserves the user row with an update before
reading the credentials. PostgreSQL serializes concurrent updates to that row;
SQLite serializes writers. The update preserves column values, including
SQLAlchemy `onupdate` columns, but database UPDATE triggers still run and must
tolerate it.

SQLite can raise a lock-timeout error under contention. PostgreSQL transactions
at repeatable-read or serializable isolation can raise serialization failures.
Such failures roll back; the library does not retry them automatically. Retry
the whole operation after contention clears, rather than continuing a failed
transaction.

This guarantee applies to calls through `disconnect_social_account`. The
SQLModel adapter's low-level `delete_social_account` method remains available
for application-owned cleanup and deliberately skips the last-login check. There
is no administrative bypass on the HTTP disconnect routes. Custom password
removal, login-method changes, or direct database deletes must coordinate with
the same user record if they need to preserve this guarantee across those
operations too.

### AccountsStorage

```python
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
    ) -> SocialAccount | None: ...
    def has_social_account(self, *, provider: str, provider_user_id: str) -> bool: ...
    def find_social_account_by_id(
        self, social_account_id: Any
    ) -> SocialAccount | None: ...
    def list_social_accounts(self, *, user_id: Any) -> Iterable[SocialAccount]: ...
    def create_user_with_identity(
        self,
        *,
        user: UserCreate,
        identity: Callable[[User], SocialAccountCreate],
    ) -> tuple[User, SocialAccount]: ...
    def create_social_account(self, **kwargs) -> SocialAccount: ...
    def update_social_account(self, social_account_id, **kwargs) -> SocialAccount: ...
    def disconnect_social_account(
        self, *, user_id: Any, provider: str, social_account_id: Any
    ) -> DisconnectResult: ...
    def on_commit(self, callback: CommitCallback) -> None: ...
```

#### Commit callbacks

Cross-Auth calls `on_commit(callback)` after a write succeeds, with a
`CommitCallback` (`Callable[[], None]`) that runs the write's after hooks. When
your operations commit before returning, call `callback()` immediately. When
they join an application transaction, run it once the outermost transaction
commits (not when a savepoint is released) and discard it if that transaction or
the savepoint holding the write rolls back. Run callbacks in the order they were
registered, and let their exceptions propagate: a failure means the write is
committed but its hooks did not finish. A Django adapter, for example, would use
`transaction.on_commit(callback, using=alias, robust=False)` for the database
alias it writes to. Keep callbacks out of your error handling for the write
itself, so that a hook raising `IntegrityError` is not mistaken for a conflict
or retried.

The browser sign-in flow refuses to issue a credential while accounts storage
defers callbacks, so an adapter that joins application transactions supports
account changes made inside them, not a full sign-in. So does
`sign_in_with_id_token`, which issues a session. `resolve_id_token_user` only
verifies and resolves the user, so with such an adapter it may return records
that are not committed yet: commit before you call `auth.login()`,
`auth.issue_session_token()`, or your own token issuance for that user.

With a session storage that defers callbacks, cookie logins and a `logout` that
revokes a session raise `RuntimeError` before writing, because their after hooks
may change a response that is built before the commit. Bearer sessions are still
issued before the commit: commit before delivering the token. A rollback leaves
the token unusable and runs no success hooks.

Secondary storage has no commit callbacks: each `set`, `get`, `pop`, and
`delete` completes on its own, and rolling back accounts or sessions does not
restore a consumed authorization or link code.

`auth.change_password()` (see
[Change a Password](/docs/session-authentication#change-a-password)) also needs
the accounts storage to have a `set_password` method; other accounts storages
need not implement it, and `change_password` raises `TypeError` for one without
it:

```python
def set_password(
    self, user_id: Any, password: str, *, password_hasher: PasswordHasher
) -> User | None: ...
```

It stores a new password and returns the updated user, or `None` without writing
anything when the user is not found. Store `password_hasher.hash(password)` in
`hashed_password`: `change_password` passes the
[password hasher](/docs/session-authentication#password-hashing) Cross-Auth
verifies passwords with, so the checks read the hash. Let what `hash` raises
propagate before writing, such as the default bcrypt hasher's
`CrossAuthException("password_too_long")` for a password over 72 bytes. The
SQLModel adapter has one: it stores that hash and applies `filter_user_query`,
so a user it hides is not found. Pass `password_hasher=auth.password_hasher`
when you call it yourself, for example from a password reset. The Django adapter
has none: Django projects change passwords with Django's own views and
`update_session_auth_hash`.

To store the upgraded hash of an outdated one (see
[Password Hashing](/docs/session-authentication#password-hashing)),
`authenticate()` and the password grant need the accounts storage to have a
`replace_password_hash` method; without one, hashes stay as they are:

```python
def replace_password_hash(
    self, user_id: Any, *, old_hash: str, new_hash: str
) -> bool: ...
```

It stores `new_hash` if the user's `hashed_password` is still `old_hash`, and
returns whether it did. Compare and write in one statement, such as
`UPDATE ... WHERE hashed_password = :old_hash`: a password changed since the
sign-in read `old_hash` must keep its new hash. The SQLModel adapter has one: it
applies `filter_user_query` and leaves the user's `onupdate` columns, such as an
`updated_at` timestamp, as they were. The Django adapter has none.

Identity lookups should specify `user_id` for a user's connection or
`is_login_method=True` for the login owner. An unfiltered identity lookup that
matches multiple rows raises rather than selecting an arbitrary user.
`has_social_account` checks global existence, including rows hidden by query
filters, so a connected-only or hidden identity cannot accidentally create a new
login owner. Custom adapters must implement the new filters and existence
method. Their schemas and creation methods must enforce the ownership contract
under concurrent writes.

`update_social_account` also receives `enable_login: bool = False`. When true,
enable login and update credentials in one atomic write, enforcing the same
single-login-owner constraint as creation. When false, leave the stored login
flag untouched so a credential refresh cannot undo a concurrent promotion.
Failed promotions must roll back credential changes as well. Database integrity
errors from racing promotions may propagate, as with racing attachments.

The SQLModel adapter relies on the required ownership constraints above; it does
not inspect the database schema. An existing login owner or a concurrent
promotion causes the database to reject the update and roll back its credential
changes. The Cross-Auth flow checks ownership before calling storage to report
an observed conflict as `account_already_linked`, but that lookup is not a
substitute for database uniqueness.

Custom adapters must implement `create_user_with_identity` atomically; creating
the user and its social account in separate commits does not satisfy this
contract. `UserCreate` and `SocialAccountCreate` describe the write fields. The
`identity` callback receives the new user with its assigned ID and prepares the
identity fields, including the `before social_account.create` hook. Call it once
inside the transaction, then save the identity for that user. If the callback or
either write raises, roll back the whole signup.

This contract does not expose a transaction object to core. SQLModel uses its
session; a Django adapter can use `transaction.atomic()` and the same callback.
Provider HTTP requests happen before this operation. During new-user signup,
`before social_account.create` runs inside the transaction: the new user has an
ID but is not yet committed. Use this hook to validate or transform the supplied
fields; do not open another storage session to look up that user. Keep
before-create hooks free of external side effects, since the database
transaction can still fail.

The user and social-account write methods receive `extra_fields`, mappings
populated by the corresponding `user.create`, `social_account.create`, or
`social_account.update` hook. Built-in SQLModel storage writes those keys as
additional mapped columns; custom storage implementations should persist the
keys they support and reject unknown ones.

Emails are normalized before they reach your storage: Cross-Auth trims and
lowercases them ahead of every `find_user_by_email` and
`create_user_with_identity` call, so implementations can compare exactly against
the stored (lowercase) value. Pass `normalize_email=` to `CrossAuth` to
customize this — e.g. to also collapse Gmail dot-aliases.

Your user model must expose these attributes. Cross-Auth only ever reads them
(the protocols declare read-only properties), so your model may narrow an
optional type — a non-nullable `provider_email_verified: bool` on a social
account, for example — and plain columns, properties, or ORM attributes all
qualify:

```python
class User(Protocol):
    id: Any
    email: str | None
    email_verified: bool
    hashed_password: str | None

    @property
    def has_usable_password(self) -> bool: ...
```

### SessionStorage

Browser session cookies and OAuth bearer tokens both contain opaque session
tokens; only the token hash is stored.

```python
class SessionRecord(Protocol):
    id: Any
    user_id: Any
    created_at: AwareDatetime
    updated_at: AwareDatetime
    expires_at: AwareDatetime
    last_active_at: AwareDatetime | None
    revoked_at: AwareDatetime | None
    client_id: str | None
    client_name: str | None
    user_agent: str | None
    ip: str | None
    login_method: str | None
    mfa_method: str | None

    @property
    def status(self) -> Literal["active", "expired", "revoked"]: ...


class SessionListResult(Protocol):
    records: Sequence[SessionRecord]
    next_cursor: str | None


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

    def get(self, *, token_hash: str, now: AwareDatetime) -> SessionRecord | None: ...
    def get_any(self, session_id: Any) -> SessionRecord | None: ...
    def refresh(self, session_id: Any, **kwargs) -> SessionRecord | None: ...
    def revoke(self, session_id: Any, *, revoked_at: AwareDatetime) -> bool: ...
    def list_for_user(self, user_id: Any, **kwargs) -> SessionListResult: ...
    def revoke_all_for_user(self, user_id: Any, **kwargs) -> int: ...
    def on_commit(self, callback: CommitCallback) -> None: ...
```

Both storage protocols use `on_commit` as described in
[Commit callbacks](#commit-callbacks).

Cross-Auth always passes `login_method` to `create`; store it and return it on
the record (see [Login method](/docs/session-authentication#login-method)). It
passes `mfa_method` only when the sign-in passed a second factor (see
[two-factor authentication](/docs/two-factor)): store that too, and return
`None` on the record of a sign-in that needed none.

`refresh` must atomically update only a session whose `revoked_at` is null and
whose current `expires_at` is at or after the supplied `updated_at`. This
matches `session_status`: a session is still active at the exact expiry instant.
Return `None` without changing the record if it is missing, revoked, or expired.
If the record's `updated_at` is already at or after the supplied `updated_at`, a
concurrent refresh got there first: return the record unchanged, so a request
that read the session before that refresh cannot move `expires_at` backwards. An
omitted `last_active_at` preserves the stored value, and so does a stored one
later than the supplied value, which another request recorded meanwhile.

The SQLModel adapter enforces this with a conditional database update. Custom
adapters must provide the same guarantee: a separate active-session lookup
followed by an unconditional update allows revocation to race the refresh.
Callers must supply the current time as `updated_at`; core reads the clock again
after the initial lookup before attempting a sliding refresh.

To record a session's use between sliding refreshes (see
[Last Activity](/docs/session-authentication#last-activity)), the session
storage also needs a `record_activity` method. Other session storages need not
implement it: their sessions' `last_active_at` then moves only at sign-in and on
a sliding refresh.

```python
def record_activity(
    self,
    session_id: Any,
    *,
    last_active_at: AwareDatetime,
    since: AwareDatetime,
) -> SessionRecord | None: ...
```

It sets only `last_active_at`. Update the session only if its `revoked_at` is
null, its `expires_at` is at or after the supplied `last_active_at`, and its
stored `last_active_at` is null or at or before `since`, in one conditional
update like `refresh`. Return the updated record, or `None` if nothing changed.
When several requests use the session at once, the first to commit records the
use, and none moves `last_active_at` backwards. Leave `updated_at` and
`expires_at` unchanged. The SQLModel adapter has one.

Keep `record_activity` best-effort: when the database refuses the update, log
the error and return `None`, so a timestamp shown in a sessions list never fails
a request. Cross-Auth does not catch what it raises, so catch only your
database's errors and let bugs fail loudly. The SQLModel adapter catches
SQLAlchemy's errors and logs them on the `cross_auth.storage.sqlmodel` logger.

`revoke` and `revoke_all_for_user` revoke only sessions that are still active at
the supplied `revoked_at`: leave revoked and expired sessions unchanged, so an
expired session keeps its `expired` status. `revoke` returns whether it revoked
the session, and `revoke_all_for_user` how many sessions it revoked.

If `list_for_user` supports cursor pagination, raise
`cross_auth.exceptions.InvalidCursorError` for malformed or mismatched cursors,
so applications can handle bad cursors the same way for every backend.

`session_storage` is optional when constructing `CrossAuth`, but session-backed
features require it. `login()`, `logout()`, and session-management methods raise
clearly when no `session_storage` is configured. With an `OAuthServer`, the
built-in `/token` endpoint is registered, but successful token issuance requires
`session_storage` or the server's `token_issuer`.
