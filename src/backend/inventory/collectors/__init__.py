"""One reader per asset source. Each module offers:

    test_connection(asset, secret) -> str          a one-line success message, or raises CollectorError
    collect(asset, secret, profile, progress) -> Collected

`asset` is a plain dict (name, url, branch, host, port, database, username);
`secret` the decrypted token or password; `profile` what the framework needs
("PQC"); `progress(percent, step)` reports where it is. Every reader only reads.
"""
from .base import CollectorError, Collected  # noqa: F401


def for_source(code: str):
    """The collector module for a source code, or None when the source has none yet."""
    code = (code or "").lower()
    if code == "github":
        from . import github
        return github
    if code == "postgresql":
        from . import postgres
        return postgres
    if code == "mssql":
        from . import mssql
        return mssql
    return None
