from datetime import datetime, timedelta, timezone
from typing import assert_type

import pytest
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher
from sqlalchemy import inspect
from sqlalchemy.orm import object_session
from sqlmodel import Field, Session

from cross_auth._password import DEFAULT_PASSWORD_HASHER, authenticate
from cross_auth._storage import PasswordStorage
from cross_auth._storage import User as UserProtocol
from cross_auth.exceptions import CrossAuthException
from cross_auth.storage.sqlmodel import (
    SQLModelAccountsStorage,
    SQLModelSocialAccount,
    SQLModelUser,
)

from .models import (
    AccountsStore,
    AliasedVerifiedUser,
    DefaultLazyAccountsStore,
    LeanAccountsStore,
    LeanSocialAccount,
    PropertyScopeSocialAccount,
    RelationshipFreeAccountsStore,
    RelationshipFreeUser,
    SocialAccount,
    SoftDeleteAccountsStore,
    StoredSocialAccountBase,
    User,
)

from .support import identity_data, user_data

NOW = datetime(2026, 6, 6, 12, 0, 0, tzinfo=timezone.utc)


@pytest.fixture
def store(engine):
    return AccountsStore(session_factory=lambda: Session(engine))


def _seed_user(
    engine,
    *,
    email: str = "a@example.com",
    email_verified: bool = True,
    hashed_password: str | None = None,
    deleted: bool = False,
) -> int:
    with Session(engine) as session:
        user = User(
            email=email,
            email_verified=email_verified,
            hashed_password=hashed_password,
            deleted=deleted,
        )
        session.add(user)
        session.commit()
        user_id = user.id
    assert user_id is not None
    return user_id


def _seed_social(
    engine, *, user_id, provider="github", provider_user_id="123", **kwargs
):
    with Session(engine) as session:
        account = SocialAccount(
            user_id=user_id,
            provider=provider,
            provider_user_id=provider_user_id,
            **kwargs,
        )
        session.add(account)
        session.commit()
        return account.id


def test_find_user_by_email(store, engine):
    _seed_user(engine, email="found@example.com")

    user = store.find_user_by_email("found@example.com")

    assert user is not None
    assert user.email == "found@example.com"


def test_find_user_by_email_missing(store):
    assert store.find_user_by_email("nope@example.com") is None


def test_find_user_by_email_refuses_several_users(store, engine):
    # A sign-in by email must not pick one of them at random.
    _seed_user(engine, email="twice@example.com")
    _seed_user(engine, email="twice@example.com")

    with pytest.raises(CrossAuthException) as excinfo:
        store.find_user_by_email("twice@example.com")

    assert excinfo.value.error == "account_not_linked"


def test_find_user_by_id(store, engine):
    user_id = _seed_user(engine)

    user = store.find_user_by_id(user_id)

    assert user is not None
    assert user.id == user_id


def test_find_user_by_id_coerces_string_ids(store, engine):
    # Session records store user ids as strings; the lookup must still match
    # an int primary key (and uncastable ids must answer None, not crash).
    user_id = _seed_user(engine)

    assert store.find_user_by_id(str(user_id)) is not None
    assert store.find_user_by_id("abc") is None


def test_returned_user_scalars_readable_after_close(store, engine):
    _seed_user(engine, email="x@example.com", hashed_password="hash")

    user = store.find_user_by_email("x@example.com")

    # No active session here; these must not trigger a DB hit.
    assert user.email == "x@example.com"
    assert user.email_verified is True
    assert user.has_usable_password is True


def test_returned_user_relationship_readable_after_close(store, engine):
    user_id = _seed_user(engine)
    _seed_social(engine, user_id=user_id, provider="github", provider_user_id="g1")

    user = store.find_user_by_id(user_id)

    # User configures ``lazy="selectin"``, so this works after the session
    # closed even though the adapter adds no query option.
    accounts = list(user.social_accounts)
    assert len(accounts) == 1
    assert accounts[0].provider == "github"


def test_default_relationship_is_not_loaded_by_adapter(engine):
    store = DefaultLazyAccountsStore(session_factory=lambda: Session(engine))
    user = store.create_user(
        user_info={}, email="default-lazy@example.com", email_verified=True
    )
    account = store.create_social_account(
        user_id=user.id,
        provider="github",
        provider_user_id="default-lazy-1",
        access_token="secret",
        refresh_token=None,
        access_token_expires_at=None,
        refresh_token_expires_at=None,
        scope=None,
        user_info={},
        provider_email=user.email,
        provider_email_verified=True,
        is_login_method=True,
    )

    found = store.find_user_by_id(user.id)

    assert found is not None
    state = inspect(found)
    assert state is not None
    assert "social_accounts" in state.unloaded
    assert store.list_social_accounts(user_id=found.id)[0].id == account.id


def test_with_read_session_returns_users_of_the_callers_session(engine):
    store = DefaultLazyAccountsStore(session_factory=lambda: Session(engine))
    user = store.create_user(
        user_info={}, email="bound@example.com", email_verified=True
    )
    store.create_social_account(
        user_id=user.id,
        provider="github",
        provider_user_id="bound-1",
        access_token=None,
        refresh_token=None,
        access_token_expires_at=None,
        refresh_token_expires_at=None,
        scope=None,
        user_info={},
        provider_email=user.email,
        provider_email_verified=True,
        is_login_method=True,
    )

    with Session(engine) as db:
        found = store.with_read_session(db).find_user_by_id(user.id)

        assert found is not None
        assert object_session(found) is db
        # A detached user could not load this relationship.
        assert [a.provider_user_id for a in found.social_accounts] == ["bound-1"]


def test_with_read_session_keeps_social_accounts_in_their_own_session(store, engine):
    user_id = _seed_user(engine)
    _seed_social(engine, user_id=user_id)

    with Session(engine) as db:
        accounts = store.with_read_session(db).list_social_accounts(user_id=user_id)

        assert len(accounts) == 1
        assert object_session(accounts[0]) is None


def test_with_read_session_keeps_the_user_query_filter(engine):
    store = SoftDeleteAccountsStore(session_factory=lambda: Session(engine))
    user_id = _seed_user(engine, deleted=True)

    with Session(engine) as db:
        assert store.with_read_session(db).find_user_by_id(user_id) is None


def test_relationship_free_user_uses_storage_for_account_access(engine):
    store = RelationshipFreeAccountsStore(session_factory=lambda: Session(engine))

    user, first = store.create_user_with_identity(
        user={
            "user_info": {},
            "email": "relationship-free@example.com",
            "email_verified": True,
            "extra_fields": None,
        },
        identity=lambda created_user: {
            "user_id": created_user.id,
            "provider": "github",
            "provider_user_id": "relationship-free-1",
            "access_token": "secret",
            "refresh_token": None,
            "access_token_expires_at": None,
            "refresh_token_expires_at": None,
            "scope": None,
            "user_info": {},
            "provider_email": created_user.email,
            "provider_email_verified": True,
            "is_login_method": True,
            "extra_fields": None,
        },
    )

    assert_type(user, RelationshipFreeUser)
    auth_user: UserProtocol = user
    assert "social_accounts" not in RelationshipFreeUser.model_fields
    assert not hasattr(RelationshipFreeUser, "social_accounts")
    assert first.user_id == user.id

    loaded = store.find_user_by_id(user.id)
    assert_type(loaded, RelationshipFreeUser | None)
    assert loaded is not None
    accounts = store.list_social_accounts(user_id=auth_user.id)
    assert [account.provider_user_id for account in accounts] == ["relationship-free-1"]

    second = store.create_social_account(
        user_id=user.id,
        provider="google",
        provider_user_id="relationship-free-2",
        access_token="second-secret",
        refresh_token=None,
        access_token_expires_at=None,
        refresh_token_expires_at=None,
        scope=None,
        user_info={},
        provider_email=user.email,
        provider_email_verified=True,
        is_login_method=True,
    )

    assert (
        store.disconnect_social_account(
            user_id=user.id,
            provider=first.provider,
            social_account_id=first.id,
        )
        == "disconnected"
    )
    assert store.find_social_account_by_id(first.id) is None
    assert store.list_social_accounts(user_id=user.id)[0].id == second.id

    assert (
        store.disconnect_social_account(
            user_id=user.id,
            provider=second.provider,
            social_account_id=second.id,
        )
        == "last_login_method"
    )
    assert store.find_social_account_by_id(second.id) is not None


def test_soft_delete_hook_excludes_user(engine):
    _seed_user(engine, email="gone@example.com", deleted=True)
    store = SoftDeleteAccountsStore(session_factory=lambda: Session(engine))

    assert store.find_user_by_email("gone@example.com") is None


def test_create_user_bypasses_filter_user_query(engine):
    # A fresh user must always be returned, even when filter_user_query would
    # exclude it — otherwise create_user could return None mid-signup.
    class DeletedOnSignupStore(SoftDeleteAccountsStore):
        def _build_user(self, *, session, **kwargs):
            user = super()._build_user(session=session, **kwargs)
            user.deleted = True
            return user

    store = DeletedOnSignupStore(session_factory=lambda: Session(engine))

    user = store.create_user(
        user_info={}, email="soft@example.com", email_verified=True
    )

    assert user.id is not None
    assert list(user.social_accounts) == []
    assert store.find_user_by_id(user.id) is None  # filtered lookup excludes it


def test_build_user_override_joins_atomic_signup(engine):
    class TeamSignupStore(AccountsStore):
        def build_user(self, *, session, **kwargs):
            user = super().build_user(session=session, **kwargs)
            # user_id is populated from the relationship at flush time.
            session.add(
                SocialAccount(  # ty: ignore[missing-argument]
                    user=user, provider="github", provider_user_id="linked-1"
                )
            )
            return user

    store = TeamSignupStore(session_factory=lambda: Session(engine))

    user, identity = store.create_user_with_identity(
        user=user_data("team@example.com"),
        identity=lambda user: identity_data(user, "first-identity"),
    )

    assert user.email == "team@example.com"
    assert identity.user_id == user.id
    assert {a.provider_user_id for a in user.social_accounts} == {
        "linked-1",
        "first-identity",
    }


def test_build_user_raise_aborts_the_signup(engine):
    class InviteOnlyStore(AccountsStore):
        def build_user(self, *, session, **kwargs):
            user = super().build_user(session=session, **kwargs)
            session.add(
                SocialAccount(  # ty: ignore[missing-argument]
                    user=user, provider="github", provider_user_id="rollback-1"
                )
            )
            raise CrossAuthException("signup_not_allowed", "Invite only")

    store = InviteOnlyStore(session_factory=lambda: Session(engine))

    with pytest.raises(CrossAuthException):
        store.create_user_with_identity(
            user=user_data("uninvited@example.com"),
            identity=lambda user: identity_data(user, "first-identity"),
        )

    assert store.find_user_by_email("uninvited@example.com") is None
    assert (
        store.find_social_account(provider="github", provider_user_id="rollback-1")
        is None
    )


def test_build_user_override_can_customize_the_user(engine):
    class CustomConstructionStore(SQLModelAccountsStorage[User, SocialAccount]):
        UserModel = User
        SocialAccountModel = SocialAccount

        def build_user(self, *, session, **kwargs):
            user = super().build_user(session=session, **kwargs)
            user.hashed_password = f"gen:{kwargs['user_info']['seed']}"
            return user

    store = CustomConstructionStore(session_factory=lambda: Session(engine))

    data = user_data("built@example.com")
    data["user_info"] = {"seed": "abc"}
    user, _ = store.create_user_with_identity(
        user=data, identity=lambda user: identity_data(user, "first-identity")
    )

    assert user.hashed_password == "gen:abc"
    assert user.email_verified is True


def test_user_extra_fields_support_required_columns_and_verification_alias(engine):
    store = SQLModelAccountsStorage(
        AliasedVerifiedUser,
        SocialAccount,
        session_factory=lambda: Session(engine),
    )

    user = store.create_user(
        user_info={},
        email="aliased@example.com",
        email_verified=True,
        extra_fields={"full_name": "Aliased User"},
    )

    assert user.full_name == "Aliased User"
    assert user.email_verified is True
    assert user.is_verified is True


def test_user_extra_fields_must_be_mapped_columns(store):
    with pytest.raises(TypeError, match="display_name"):
        store.create_user(
            user_info={},
            email="unknown-field@example.com",
            email_verified=True,
            extra_fields={"display_name": "Unknown"},
        )


def test_user_extra_fields_cannot_replace_standard_fields(store):
    with pytest.raises(ValueError, match="email"):
        store.create_user(
            user_info={},
            email="standard-field@example.com",
            email_verified=True,
            extra_fields={"email": "override@example.com"},
        )


def test_find_social_account(store, engine):
    user_id = _seed_user(engine)
    _seed_social(engine, user_id=user_id, provider="github", provider_user_id="g1")

    account = store.find_social_account(provider="github", provider_user_id="g1")

    assert account is not None
    assert account.provider_user_id == "g1"


def test_find_social_account_missing(store):
    assert store.find_social_account(provider="x", provider_user_id="y") is None


def test_find_social_account_by_id(store, engine):
    user_id = _seed_user(engine)
    account_id = _seed_social(engine, user_id=user_id)

    account = store.find_social_account_by_id(account_id)

    assert account is not None
    assert account.id == account_id


def test_find_social_account_by_id_coerces_string_ids(store, engine):
    user_id = _seed_user(engine)
    account_id = _seed_social(engine, user_id=user_id)

    assert store.find_social_account_by_id(str(account_id)) is not None
    assert store.find_social_account_by_id("abc") is None


def test_list_social_accounts(store, engine):
    user_id = _seed_user(engine)
    _seed_social(engine, user_id=user_id, provider_user_id="a")
    _seed_social(engine, user_id=user_id, provider_user_id="b")

    accounts = store.list_social_accounts(user_id=user_id)

    assert len(accounts) == 2


def test_create_social_account(store, engine):
    user_id = _seed_user(engine)

    account = store.create_social_account(
        user_id=user_id,
        provider="google",
        provider_user_id="g-1",
        access_token="at",
        refresh_token="rt",
        access_token_expires_at=None,
        refresh_token_expires_at=None,
        scope="email",
        user_info={"foo": "bar"},
        provider_email="g@example.com",
        provider_email_verified=True,
        is_login_method=True,
    )

    assert account.id is not None
    assert account.provider == "google"
    assert account.access_token == "at"
    assert store.find_social_account_by_id(account.id) is not None


def test_social_account_token_expiry_roundtrips_aware(store, engine):
    user_id = _seed_user(engine)
    expires = NOW + timedelta(hours=1)

    account = store.create_social_account(
        user_id=user_id,
        provider="google",
        provider_user_id="g-1",
        access_token="at",
        refresh_token=None,
        access_token_expires_at=expires,
        refresh_token_expires_at=None,
        scope=None,
        user_info={},
        provider_email=None,
        provider_email_verified=None,
        is_login_method=True,
    )

    fetched = store.find_social_account_by_id(account.id)
    # Stored as UTC and read back timezone-aware, so the core can compare it
    # against aware "now" values without a TypeError.
    assert fetched.access_token_expires_at == expires
    assert fetched.access_token_expires_at.tzinfo is not None


def test_update_social_account(store, engine):
    user_id = _seed_user(engine)
    account_id = _seed_social(engine, user_id=user_id, access_token="old")

    updated = store.update_social_account(
        account_id,
        access_token="new",
        refresh_token="rt2",
        access_token_expires_at=None,
        refresh_token_expires_at=None,
        scope="profile",
        user_info={},
        provider_email="new@example.com",
        provider_email_verified=False,
    )

    assert updated.access_token == "new"
    assert updated.scope == "profile"

    # Re-read through a fresh session: the rotated token must have been
    # committed, not just applied to the in-memory row update_social_account
    # returned.
    persisted = store.find_social_account_by_id(account_id)
    assert persisted is not None
    assert persisted.access_token == "new"
    assert persisted.scope == "profile"


def test_update_missing_social_account_raises(store):
    with pytest.raises(ValueError):
        store.update_social_account(
            99999,
            access_token=None,
            refresh_token=None,
            access_token_expires_at=None,
            refresh_token_expires_at=None,
            scope=None,
            user_info={},
            provider_email=None,
            provider_email_verified=None,
        )


def test_delete_social_account(store, engine):
    user_id = _seed_user(engine)
    account_id = _seed_social(engine, user_id=user_id)

    store.delete_social_account(account_id)

    assert store.find_social_account_by_id(account_id) is None


def test_delete_missing_social_account_is_noop(store):
    store.delete_social_account(99999)  # should not raise
    store.delete_social_account("abc")  # uncastable id: also a no-op


def test_filter_hook_applies_to_writes(store, engine):
    # A scoped store must not update or delete rows its finds would never
    # return.
    class GithubOnlyStore(AccountsStore):
        def filter_social_account_query(self, statement):
            return statement.where(SocialAccount.provider == "github")

    scoped = GithubOnlyStore(session_factory=lambda: Session(engine))
    user_id = _seed_user(engine)
    account_id = _seed_social(engine, user_id=user_id, provider="google")

    scoped.delete_social_account(account_id)  # out of scope: no-op
    assert store.find_social_account_by_id(account_id) is not None

    with pytest.raises(ValueError):
        scoped.update_social_account(
            account_id,
            access_token=None,
            refresh_token=None,
            access_token_expires_at=None,
            refresh_token_expires_at=None,
            scope=None,
            user_info={},
            provider_email=None,
            provider_email_verified=None,
        )


def test_create_user_override(store):
    user = store.create_user(
        user_info={},
        email="new@example.com",
        email_verified=False,
        extra_fields={"hashed_password": "hashed"},
    )

    assert user.id is not None
    assert user.email == "new@example.com"
    assert user.has_usable_password is True
    assert list(user.social_accounts) == []


def test_direct_instantiation_with_default_create_user(engine):
    # No subclass needed: models go to the constructor and the default
    # create_user works out of the box.
    store = SQLModelAccountsStorage(
        User, SocialAccount, session_factory=lambda: Session(engine)
    )

    user = store.create_user(
        user_info={}, email="direct@example.com", email_verified=True
    )

    assert user.id is not None
    assert user.email == "direct@example.com"
    assert list(user.social_accounts) == []
    assert store.find_user_by_email("direct@example.com") is not None


def test_missing_model_declaration_raises_at_construction(engine):
    with pytest.raises(TypeError, match="UserModel"):
        SQLModelAccountsStorage(session_factory=lambda: Session(engine))


def test_user_model_requires_supported_base(engine):
    class NotAUser:
        pass

    class BadStore(AccountsStore):
        UserModel = NotAUser  # ty: ignore[invalid-assignment]

    with pytest.raises(TypeError, match="must inherit from SQLModelUser"):
        BadStore(session_factory=lambda: Session(engine))


def test_user_model_requires_application_verification(engine):
    class MissingVerificationUser(SQLModelUser, table=True):
        id: int | None = Field(default=None, primary_key=True)

    with pytest.raises(TypeError, match="email_verified"):
        SQLModelAccountsStorage(
            MissingVerificationUser,
            SocialAccount,
            session_factory=lambda: Session(engine),
        )


def test_social_account_requires_application_owner_column(engine):
    class MissingOwnerSocialAccount(StoredSocialAccountBase, table=True):
        id: int | None = Field(default=None, primary_key=True)

    with pytest.raises(TypeError, match="user_id.*mapped column"):
        SQLModelAccountsStorage(
            User, MissingOwnerSocialAccount, session_factory=lambda: Session(engine)
        )


def test_social_account_requires_application_credential_capabilities(engine):
    class MissingCredentialsSocialAccount(SQLModelSocialAccount, table=True):
        id: int | None = Field(default=None, primary_key=True)
        user_id: int

    with pytest.raises(TypeError, match="access_token"):
        SQLModelAccountsStorage(
            User,
            MissingCredentialsSocialAccount,
            session_factory=lambda: Session(engine),
        )


def test_missing_token_columns_raises_at_construction(engine):
    # SQLModel silently ignores unknown constructor kwargs, so a model missing
    # the token columns would silently drop OAuth tokens. This must fail at
    # startup.
    class BadStore(SQLModelAccountsStorage[User, LeanSocialAccount]):
        UserModel = User
        SocialAccountModel = LeanSocialAccount

    with pytest.raises(TypeError, match="access_token"):
        BadStore(session_factory=lambda: Session(engine))


def test_only_optional_credential_fields_can_be_excluded(engine):
    class BadStore(AccountsStore):
        excluded_social_account_fields = frozenset({"provider"})

    with pytest.raises(TypeError, match="only supports optional provider credential"):
        BadStore(session_factory=lambda: Session(engine))


def test_write_field_as_property_raises_at_construction(engine):
    # `scope` is a read-only property on this model, not a mapped column.
    # hasattr(model, "scope") is True, but SQLModel's constructor silently
    # drops it (it only accepts pydantic fields) — construction must fail
    # instead of quietly losing the OAuth scope on every write.
    class BadStore(SQLModelAccountsStorage[User, PropertyScopeSocialAccount]):
        UserModel = User
        SocialAccountModel = PropertyScopeSocialAccount

    with pytest.raises(TypeError, match="scope"):
        BadStore(session_factory=lambda: Session(engine))


def test_tokenless_model_works_with_excluded_fields(engine):
    store = LeanAccountsStore(session_factory=lambda: Session(engine))
    user_id = _seed_user(engine)

    account = store.create_social_account(
        user_id=user_id,
        provider="google",
        provider_user_id="g-1",
        access_token="secret",
        refresh_token=None,
        access_token_expires_at=None,
        refresh_token_expires_at=None,
        scope="email",
        user_info={},
        provider_email="a@example.com",
        provider_email_verified=True,
        is_login_method=True,
    )

    assert account.provider == "google"
    assert account.provider_email == "a@example.com"
    assert account.access_token is None
    assert account.refresh_token is None
    assert account.access_token_expires_at is None
    assert account.refresh_token_expires_at is None
    assert account.scope is None

    updated = store.update_social_account(
        account.id,
        access_token="rotated",
        refresh_token=None,
        access_token_expires_at=None,
        refresh_token_expires_at=None,
        scope="email",
        user_info={},
        provider_email="b@example.com",
        provider_email_verified=True,
    )

    assert updated.provider_email == "b@example.com"


def test_extra_field_typo_raises_at_write(engine):
    store = AccountsStore(session_factory=lambda: Session(engine))
    user_id = _seed_user(engine)

    with pytest.raises(TypeError, match="provider_usernam"):
        store.create_social_account(
            user_id=user_id,
            provider="google",
            provider_user_id="g-1",
            access_token="secret",
            refresh_token=None,
            access_token_expires_at=None,
            refresh_token_expires_at=None,
            scope=None,
            user_info={},
            provider_email=None,
            provider_email_verified=None,
            is_login_method=True,
            extra_fields={"provider_usernam": "octocat"},
        )


def test_extra_fields_are_written_on_create_and_update(engine):
    store = AccountsStore(session_factory=lambda: Session(engine))
    user_id = _seed_user(engine)

    account = store.create_social_account(
        user_id=user_id,
        provider="google",
        provider_user_id="g-1",
        access_token=None,
        refresh_token=None,
        access_token_expires_at=None,
        refresh_token_expires_at=None,
        scope=None,
        user_info={},
        provider_email=None,
        provider_email_verified=None,
        is_login_method=True,
        extra_fields={"provider_username": "octocat"},
    )

    assert account.provider_username == "octocat"

    updated = store.update_social_account(
        account.id,
        access_token="new",
        refresh_token=None,
        access_token_expires_at=None,
        refresh_token_expires_at=None,
        scope=None,
        user_info={},
        provider_email=None,
        provider_email_verified=None,
        extra_fields={"provider_username": "hubot"},
    )

    assert updated.provider_username == "hubot"
    assert updated.access_token == "new"


def test_extra_fields_cannot_replace_standard_fields(engine):
    store = AccountsStore(session_factory=lambda: Session(engine))
    user_id = _seed_user(engine)

    with pytest.raises(ValueError, match="cannot replace standard"):
        store.create_social_account(
            user_id=user_id,
            provider="github",
            provider_user_id="g-1",
            access_token=None,
            refresh_token=None,
            access_token_expires_at=None,
            refresh_token_expires_at=None,
            scope=None,
            user_info={},
            provider_email=None,
            provider_email_verified=None,
            is_login_method=True,
            extra_fields={"provider": "google"},
        )


def test_set_password_stores_a_hash_authenticate_verifies(store):
    user = store.create_user(
        user_info={}, email="person@example.com", email_verified=True
    )

    updated = store.set_password(
        user.id, "a new password", password_hasher=DEFAULT_PASSWORD_HASHER
    )

    assert isinstance(store, PasswordStorage)
    assert updated is not None
    # Readable once the adapter's session has closed, onupdate columns too.
    assert updated.hashed_password is not None
    assert updated.updated_at is not None
    assert authenticate("person@example.com", "a new password", store) is not None
    assert authenticate("person@example.com", "wrong password", store) is None


def test_set_password_hashes_with_the_hasher_it_is_given(store):
    hasher = PasswordHash((Argon2Hasher(time_cost=1, memory_cost=1024),))
    user = store.create_user(
        user_info={}, email="person@example.com", email_verified=True
    )

    updated = store.set_password(user.id, "a new password", password_hasher=hasher)

    assert updated is not None
    assert updated.hashed_password is not None
    assert updated.hashed_password.startswith("$argon2id$")
    signed_in = authenticate(
        "person@example.com", "a new password", store, password_hasher=hasher
    )
    assert signed_in is not None
    # The default bcrypt hasher cannot read the hash, so it does not match.
    assert authenticate("person@example.com", "a new password", store) is None


def test_set_password_does_not_find_unknown_or_hidden_users(engine, store):
    hidden = SoftDeleteAccountsStore(session_factory=lambda: Session(engine))
    deleted = store.create_user(
        user_info={}, email="gone@example.com", email_verified=True
    )
    with Session(engine) as session:
        row = session.get(User, deleted.id)
        assert row is not None
        row.deleted = True
        session.commit()

    hasher = DEFAULT_PASSWORD_HASHER
    assert store.set_password(123456, "new", password_hasher=hasher) is None
    assert store.set_password("not-an-id", "new", password_hasher=hasher) is None
    assert hidden.set_password(deleted.id, "new", password_hasher=hasher) is None
    assert store.find_user_by_id(deleted.id).hashed_password is None


def test_set_password_refuses_a_password_bcrypt_would_cut(store):
    user = store.create_user(
        user_info={}, email="person@example.com", email_verified=True
    )

    with pytest.raises(CrossAuthException) as exc:
        store.set_password(user.id, "é" * 37, password_hasher=DEFAULT_PASSWORD_HASHER)

    assert exc.value.error == "password_too_long"
    assert store.find_user_by_id(user.id).hashed_password is None
