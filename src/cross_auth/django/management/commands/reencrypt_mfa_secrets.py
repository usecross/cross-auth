from typing import Any

from django.core.exceptions import ImproperlyConfigured
from django.core.management.base import BaseCommand, CommandError

from cross_auth.django.mfa import reencrypt_mfa_secrets


class Command(BaseCommand):
    help = (
        "Encrypt every stored two-factor secret with the current key, so that "
        "an old SECRET_KEY can leave SECRET_KEY_FALLBACKS."
    )

    def handle(self, *args: Any, **options: Any) -> None:
        try:
            result = reencrypt_mfa_secrets()
        except ImproperlyConfigured as error:
            raise CommandError(str(error)) from error
        self.stdout.write(f"Re-encrypted {result.reencrypted} secret(s).")
        if result.unreadable:
            self.stderr.write(
                self.style.WARNING(
                    f"{result.unreadable} secret(s) could not be read with any "
                    "configured key and were left as they are."
                )
            )
