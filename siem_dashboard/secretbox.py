"""Shared Fernet secret storage (v3 Phase 8 extraction).

Key rotation (v4 Phase 5): ``SIEM_ENCRYPTION_KEY`` is the current
key and the only key that encrypts new secrets.
``SIEM_ENCRYPTION_KEY_PREVIOUS`` may hold comma-separated retired
keys that still decrypt old ciphertext (MultiFernet: first key
encrypts, every key is tried on decrypt). Rotate by generating a
new key, moving the old one to _PREVIOUS, and restarting; remove
the old key once every secret has been re-saved/re-enrolled. The
separate backup key never uses _PREVIOUS.

One implementation for every secret encrypted at rest under
``SIEM_ENCRYPTION_KEY``: notification-channel configs (Phase 3,
``notify.py``) and TOTP secrets (Phase 8, ``mfa.py``). Keeping a
single code path means key handling, error wording and the
"refuse to store without a key" rule can never drift between
features. Plaintext secrets are never logged or returned in error
messages here.
"""
import os
from typing import Optional


class SecretBoxError(ValueError):
    """Operator-facing encryption error (contains no secrets)."""


def _previous_keys(previous, env_name):
    """Retired keys from the explicit argument, else (only for the
    main encryption key) SIEM_ENCRYPTION_KEY_PREVIOUS."""
    if previous is None and env_name == 'SIEM_ENCRYPTION_KEY':
        previous = os.environ.get(
            'SIEM_ENCRYPTION_KEY_PREVIOUS', '')
    if not previous:
        return []
    if isinstance(previous, str):
        return [k.strip() for k in previous.split(',')
                if k.strip()]
    return [str(k).strip() for k in previous if str(k).strip()]


def fernet(key: str, what: str = 'secrets',
           env_name: str = 'SIEM_ENCRYPTION_KEY', previous=None):
    """Fernet/MultiFernet for ``key`` or a clear refusal.

    ``what`` names the thing that cannot be stored, so the error
    tells the operator exactly which feature needs the key.
    ``env_name`` is the variable the operator must set (the backup
    encryption key is deliberately a separate variable).
    ``previous`` retired keys decrypt only; new ciphertext is
    always under the current key."""
    if not key:
        raise SecretBoxError(
            f'{env_name} is not set, so {what} cannot be '
            'stored safely. Generate one with: python -m '
            'siem_dashboard.cli notify-keygen — then set it in the '
            'environment and restart. Nothing was saved.')
    try:
        from cryptography.fernet import Fernet, MultiFernet
        keys = [str(key).strip()] + _previous_keys(
            previous, env_name)
        instances = [Fernet(k.encode()) for k in keys]
        return (instances[0] if len(instances) == 1
                else MultiFernet(instances))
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
                 what: str = 'secrets', previous=None) -> str:
    return fernet(key, what, previous=previous).encrypt(
        str(plaintext).encode()).decode()


def decrypt_text(ciphertext: str, key: str,
                 what: str = 'secret', previous=None) -> str:
    try:
        raw = fernet(key, what, previous=previous).decrypt(
            str(ciphertext).encode())
    except SecretBoxError:
        raise
    except Exception as exc:
        raise SecretBoxError(
            f'{what} cannot be decrypted (wrong key, or rotated '
            'without SIEM_ENCRYPTION_KEY_PREVIOUS?)') from exc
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
