import base64
import hashlib
import secrets


def generate_code_verifier() -> str:
    """Generate a PKCE code verifier (43-128 characters)."""
    return (
        base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")
    )


def calculate_s256_challenge(verifier: str) -> str:
    sha256_digest = hashlib.sha256(verifier.encode("ascii")).digest()

    challenge = base64.urlsafe_b64encode(sha256_digest).rstrip(b"=").decode("ascii")

    return challenge


def validate_pkce(
    stored_challenge: str, stored_method: str, received_verifier: str
) -> bool:
    """Return whether ``received_verifier`` matches the stored S256 challenge.

    Raises ``ValueError`` for a ``stored_method`` other than ``"S256"``.
    """
    if stored_method != "S256":
        raise ValueError("Unsupported code challenge method")

    if not stored_challenge.isascii() or not received_verifier.isascii():
        return False

    calculated_challenge = calculate_s256_challenge(received_verifier)

    return secrets.compare_digest(calculated_challenge, stored_challenge)
