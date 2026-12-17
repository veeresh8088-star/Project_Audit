"""Asset tokens and passwords, encrypted at rest (Fernet: AES-128-CBC + HMAC-SHA256).

The key is INVENTORY_SECRET_KEY when set, otherwise a random key generated once
and kept in data/.inventory_key -- the same place and reasoning as the JWT
secret (api/login.py): data/ is the app's volume, so the key survives restarts
and updates. Losing it only means re-entering the credentials; nothing else
depends on it. A secret is decrypted only inside a discovery or a connection
test, never returned by the API and never written to a log or a report.
"""
import os
import threading

from cryptography.fernet import Fernet, InvalidToken

_KEY_PATH = os.path.join("data", ".inventory_key")
_lock = threading.Lock()
_fernet = None


class SecretUnreadable(Exception):
    """The stored secret cannot be decrypted with this appliance's key."""


def _load_key() -> bytes:
    env_key = os.environ.get("INVENTORY_SECRET_KEY", "").strip()
    if env_key:
        return env_key.encode("ascii")
    if os.path.exists(_KEY_PATH):
        with open(_KEY_PATH, "rb") as f:
            existing = f.read().strip()
        if existing:
            return existing
    key = Fernet.generate_key()
    os.makedirs(os.path.dirname(_KEY_PATH), exist_ok=True)
    with open(_KEY_PATH, "wb") as f:
        f.write(key)
    try:
        os.chmod(_KEY_PATH, 0o600)
    except OSError:
        pass
    return key


def _cipher() -> Fernet:
    global _fernet
    with _lock:
        if _fernet is None:
            _fernet = Fernet(_load_key())
        return _fernet


def encrypt(plain: str) -> str:
    return _cipher().encrypt((plain or "").encode("utf-8")).decode("ascii")


def decrypt(token: str) -> str:
    if not token:
        return ""
    try:
        return _cipher().decrypt(token.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError) as exc:
        raise SecretUnreadable(
            "The stored credential cannot be read on this appliance (its key changed). "
            "Enter the token or password again.") from exc
