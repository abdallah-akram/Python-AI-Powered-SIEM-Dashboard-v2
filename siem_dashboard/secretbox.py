"""Shared Fernet secret storage (v3 Phase 8 extraction).

One implementation for every secret encrypted at rest under
``SIEM_ENCRYPTION_KEY``: notification-channel configs (Phase 3,
``notify.py``) and TOTP secrets (Phase 8, ``mfa.py``). Keeping a
single code path means key handling, error wording and the
"refuse to store without a key" rule can never drift between
features. Plaintext secrets are never logged or returned in error
messages here.
"""
from typing import Optional


class SecretBoxError(ValueError):
    """Operator-facing encryption error (contains no secrets)."""


def fernet(key: str, what: str = 'secrets',
           env_name: str = 'SIEM_ENCRYPTION_KEY'):
    """Fernet instance for ``key`` or a clear refusal.

    ``what`` names the thing that cannot be stored, so the error
    tells the operator exactly which feature needs the key.
    ``env_name`` is the variable the operator must set (the backup
    encryption key is deliberately a separate variable)."""
    if not key:
        raise SecretBoxError(
            f'{env_name} is not set, so {what} cannot be '
            'stored safely. Generate one with: python -m '
            'siem_dashboard.cli notify-keygen — then set it in the '
            'environment and restart. Nothing was saved.')
    try:
        from cryptography.fernet import Fernet
        return Fernet(str(key).encode())
    except Exception as exc:
        raise SecretBoxError(
            f'{env_name} is not a valid Fernet key. '
            'Generate one with: python -m siem_dashboard.cli '
            'notify-keygen. Nothing was saved.') from exc


def generate_key() -> str:
    from cryptography.fernet import Fernet
    return Fernet.generate_key().decode()


def encryption_configured(key: Optional[str]) -> bool:
    try:
        fernet(key or '')
        return True
    except SecretBoxError:
        return False


def encrypt_text(plaintext: str, key: str,
                 what: str = 'secrets') -> str:
    return fernet(key, what).encrypt(
        str(plaintext).encode()).decode()


def decrypt_text(ciphertext: str, key: str,
                 what: str = 'secret') -> str:
    try:
        raw = fernet(key, what).decrypt(str(ciphertext).encode())
    except SecretBoxError:
        raise
    except Exception as exc:
        raise SecretBoxError(
            f'{what} cannot be decrypted (wrong or rotated '
            'SIEM_ENCRYPTION_KEY?)') from exc
    return raw.decode()


def encrypt_bytes(data: bytes, key: str, what: str = 'secrets',
                  env_name: str = 'SIEM_ENCRYPTION_KEY') -> bytes:
    """Fernet-encrypt raw bytes (Phase 9 backup files). The whole
    payload is held in memory: Fernet has no streaming mode, which
    is documented as a size limitation for backup encryption."""
    return fernet(key, what, env_name).encrypt(bytes(data))


def decrypt_bytes(data: bytes, key: str, what: str = 'secret',
                  env_name: str = 'SIEM_ENCRYPTION_KEY') -> bytes:
    try:
        return fernet(key, what, env_name).decrypt(bytes(data))
    except SecretBoxError:
        raise
    except Exception as exc:
        raise SecretBoxError(
            f'{what} cannot be decrypted (wrong or rotated '
            f'{env_name}, or a corrupted file?)') from exc
