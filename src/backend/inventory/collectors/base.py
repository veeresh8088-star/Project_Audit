from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, List

from src.backend.inventory.records import Doc

Progress = Callable[[int, str], None]


class CollectorError(Exception):
    """A failure to show the auditor as it is: says what went wrong, never a secret."""


@dataclass
class Collected:
    docs: List[Doc] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)   # what could not be read, and why
    meta: dict = field(default_factory=dict)          # version, branch, commit ...


def now_text() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def header(asset: dict, source_label: str, location: str, account: str, profile: str) -> List[str]:
    """The comment lines at the top of every evidence file a discovery writes."""
    lines = [
        f"Real-time discovery by AISecurityAuditOps ({profile} profile). Read-only.",
        f"Asset: {asset.get('name', '')} ({source_label}) at {location}",
        f"Read on {now_text()}" + (f" as {account}" if account else ""),
    ]
    return lines
