import uuid
from collections.abc import Mapping
from typing import Any, ClassVar, TypeVar

from django.contrib.auth.base_user import AbstractBaseUser, BaseUserManager
from django.contrib.auth.models import PermissionsMixin
from django.db import models


_UserT = TypeVar("_UserT", bound="User")


# Generic over the user model, like Django's own UserManager in django-stubs, so
# it fits Model.objects, which the stubs declare as Manager[Self].
class UserManager(BaseUserManager[_UserT]):
    def create_user(
        self, email: str, display_name: str, password: str | None = None
    ) -> _UserT:
        user = self.model(email=self.normalize_email(email), display_name=display_name)
        user.set_password(password)
        user.save(using=self._db)
        return user


class User(AbstractBaseUser, PermissionsMixin):
    """A UUID user that signs in by email and requires a display name."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    email = models.EmailField(unique=True)
    display_name = models.CharField(max_length=100)
    is_active = models.BooleanField(default=True)

    USERNAME_FIELD = "email"
    EMAIL_FIELD = "email"
    REQUIRED_FIELDS: ClassVar[list[str]] = ["display_name"]

    objects = UserManager()


def user_manager(using: str | None = None) -> UserManager[User]:
    """User.objects as its UserManager; type checkers see only Manager[User]."""
    manager = User.objects.db_manager(using)
    assert isinstance(manager, UserManager)
    return manager


def create_user(
    *,
    email: str,
    user_info: Mapping[str, Any],
    extra_fields: Mapping[str, Any],
    using: str,
) -> User:
    return user_manager(using).create_user(
        email, display_name=user_info.get("name") or email.split("@")[0]
    )
