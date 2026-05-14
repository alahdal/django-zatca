"""
Fernet seal/unseal helpers for ZATCA secrets.

Every sensitive byte payload (private key PEM, CSID secrets, compliance
passwords) is wrapped through here before hitting the DB and unwrapped here
before use. Key source is ``settings.ZATCA_FERNET_KEY``.
"""
from __future__ import annotations

from cryptography.fernet import Fernet, InvalidToken

from ..conf import app_settings


class KeystoreError(RuntimeError):
    """Raised when seal / unseal cannot complete (missing key, bad token)."""


def _cipher() -> Fernet:
    key = app_settings.FERNET_KEY
    if not key:
        raise KeystoreError(
            "ZATCA_FERNET_KEY is not configured. Set it in the environment "
            "before running onboarding or reporting flows."
        )
    try:
        return Fernet(key.encode() if isinstance(key, str) else key)
    except ValueError as exc:
        raise KeystoreError(f"Invalid ZATCA_FERNET_KEY: {exc}") from exc


def seal(plaintext: bytes | str) -> bytes:
    """Encrypt ``plaintext`` with the configured Fernet key."""
    if isinstance(plaintext, str):
        plaintext = plaintext.encode("utf-8")
    return _cipher().encrypt(plaintext)


def unseal(token: bytes | memoryview | None) -> bytes:
    """Decrypt a value previously sealed with :func:`seal`.

    Raises ``KeystoreError`` when the token is missing or tampered.
    """
    if token is None:
        raise KeystoreError("No sealed value available.")
    if isinstance(token, memoryview):
        token = bytes(token)
    try:
        return _cipher().decrypt(bytes(token))
    except InvalidToken as exc:
        raise KeystoreError("Sealed value could not be decrypted.") from exc
