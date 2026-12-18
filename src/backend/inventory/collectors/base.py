from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, List

from src.backend.inventory.records import Doc

Progress = Callable[[int, str], None]


# The steps of a connection, in order. A test that fails names the step it failed at
# and what to correct; the steps before it passed, the ones after it were not reached.
STEPS = [("address", "Server name"), ("network", "Network and port"), ("tls", "Secure connection (TLS)"),
         ("login", "Sign-in"), ("target", "Repository / database"), ("access", "Read permission")]
STEP_KEYS = [k for k, _ in STEPS]


class CollectorError(Exception):
    """A failure to show the auditor as it is: says what went wrong, never a secret.

    step: where it failed (a key of STEPS), fix: what to correct -- both optional."""

    def __init__(self, message: str, step: str = None, fix: str = None):
        super().__init__(message)
        self.step = step if step in STEP_KEYS else None
        self.fix = fix


def failure(exc: Exception) -> dict:
    """A failed test as the page shows it: the message, the step it failed at, what to correct,
    and every step marked passed / failed / not reached."""
    step = getattr(exc, "step", None)
    out = {"ok": False, "message": str(exc), "step": step, "fix": getattr(exc, "fix", None)}
    if step:
        at = STEP_KEYS.index(step)
        out["steps"] = [{"key": k, "label": label, "state": "ok" if i < at else ("fail" if i == at else "skip")}
                        for i, (k, label) in enumerate(STEPS)]
    return out


def passed() -> list:
    return [{"key": k, "label": label, "state": "ok"} for k, label in STEPS]


def reach(host: str, port: int, service: str, default_port: int, timeout: float = 8.0) -> None:
    """The server's name and port, checked before signing in, so a failure says which it was.

    Raises CollectorError at the "address" step (the name is unknown) or the "network" step
    (refused, no answer, no route)."""
    import socket
    where = f"{host}:{port}"
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise CollectorError(
            f"The server name '{host}' was not found (DNS).", "address",
            f"Check the spelling of the host, or enter its IP address. If the name is right, this appliance's "
            f"DNS server does not know it: add it to the appliance's DNS or hosts file.") from exc
    last = None
    for family, kind, proto, _canon, addr in infos:
        s = socket.socket(family, kind, proto)
        s.settimeout(timeout)
        try:
            s.connect(addr)
            return
        except OSError as exc:
            last = exc
        finally:
            s.close()
    if isinstance(last, ConnectionRefusedError):
        raise CollectorError(
            f"Nothing is listening on {where}: the connection was refused.", "network",
            f"Check the port ({service} usually uses {default_port}; a named or second instance uses its own). "
            f"Make sure the {service} service is running and accepts network connections on this address.")
    if isinstance(last, (socket.timeout, TimeoutError)):
        raise CollectorError(
            f"No answer from {where} within {int(timeout)} seconds.", "network",
            f"A firewall is probably dropping the traffic: ask the network team to allow this appliance's IP "
            f"address to reach {host} on port {port}. Also check that the host and port are right.")
    raise CollectorError(
        f"The network cannot reach {where}: {last}.", "network",
        "Check the IP address, and that this appliance's network (VLAN, VPN, routing) can reach that server.")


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
