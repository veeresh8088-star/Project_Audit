"""A type's reader: what its address offers on the network, and what a login reads.

Every asset with an address is read from the network without a login
(collectors/network.py): the TLS, SSH and IPSec it offers say which key
exchange, signatures, ciphers and certificates it uses. A type that has a
login reader (a database's settings, a server's files) adds what the login
reads when the auditor gave one; without one, the network part alone is read
and a note says what a login would add.

  test_connection  the network test first (MySQL blocks an address after many
                   connections that never sign in, and a sign-in resets that
                   count), then the sign-in. A login that fails fails the test:
                   the auditor typed it and must correct it.
  collect          the same order. A login that fails during a discovery keeps
                   what the network gave, with a note saying what to correct;
                   only when neither gave anything does the discovery fail.

What the login reader and the network read of the same port goes into ONE
evidence file, so the scanner reports each algorithm of that service once.
"""
from typing import List, Optional

from . import network
from .base import STEPS, Collected, CollectorError

# Third step's words when the network test, not a sign-in, opened the connection.
_CRYPTO_STEP = "Secure service (TLS, SSH, IPSec)"


def _steps(states: dict, labels: Optional[dict] = None) -> List[dict]:
    labels = labels or {}
    return [{"key": k, "label": labels.get(k, label), "state": states.get(k, "ok")} for k, label in STEPS]


def login_given(asset: dict, secret: str) -> bool:
    return bool(secret) or bool(asset.get("username"))


class Reader:
    """test_connection / collect for one asset type (the interface every collector module offers)."""

    def __init__(self, code: str, login=None, label: str = ""):
        self.code = code
        self.login = login                  # a collector module that signs in, or None
        self.label = label

    def __repr__(self):
        return f"<Reader {self.code} login={getattr(self.login, '__name__', None)}>"

    # ── what a login adds, in the module's words ───────────────────────────────
    def _adds(self) -> str:
        return getattr(self.login, "LOGIN_ADDS", "") or "its settings"

    def _label(self, asset: dict) -> str:
        return asset.get("source_label") or self.label or "This asset"

    # ── Test connection ───────────────────────────────────────────────────────
    def _signs_in(self, asset: dict, secret: str) -> bool:
        # A public registry is read without a login (its module says ANONYMOUS_OK).
        return self.login is not None and (login_given(asset, secret) or getattr(self.login, "ANONYMOUS_OK", False))

    def test_connection(self, asset: dict, secret: str) -> dict:
        signs_in = self._signs_in(asset, secret)
        try:
            said, _looked = network.test(asset)
        except CollectorError as exc:
            if not signs_in:
                raise
            # The login may still work (a port only the database's own driver opens).
            return self._login_only_test(asset, secret, exc)
        if not signs_in:
            extra = ""
            if self.login is not None:
                extra = f" No login given: only what the network offers is read. A login adds {self._adds()}."
            elif asset.get("username") or secret:
                extra = " The login is stored; this type is read from the network only."
            return {"message": said + extra, "warn": False,
                    "steps": _steps({"login": "none", "target": "none", "access": "none"}, {"tls": _CRYPTO_STEP})}
        try:
            msg = self.login.test_connection(asset, secret)
        except CollectorError as exc:
            raise CollectorError(f"{exc} (Without the login, the network test reads: {said})", exc.step, exc.fix) from exc
        warn = "LIMITED" in msg
        return {"message": f"{msg} · Network: {said}", "warn": warn,
                "steps": _steps({"access": "warn" if warn else "ok"})}

    def _login_only_test(self, asset: dict, secret: str, net_exc: CollectorError) -> dict:
        msg = self.login.test_connection(asset, secret)          # its CollectorError says where it failed
        warn = "LIMITED" in msg
        return {"message": f"{msg} · The network test found nothing to read: {net_exc}", "warn": True,
                "steps": _steps({"access": "warn" if warn else "ok"})}

    # ── Discovery ─────────────────────────────────────────────────────────────
    def collect(self, asset: dict, secret: str, profile: str, progress) -> Collected:
        signs_in = self._signs_in(asset, secret)
        span = 45 if signs_in else 95
        net: Optional[Collected] = None
        net_err: Optional[CollectorError] = None
        try:
            net = network.collect(asset, self._label(asset), lambda p, s: progress(int(p * span / 100), s))
        except CollectorError as exc:
            net_err = exc
        if not signs_in:
            if net is None:
                raise net_err
            if self.login is not None:
                net.notes.append(f"No login given: only what the network offers was read. A login adds {self._adds()}.")
            elif asset.get("username") or secret:
                net.notes.append("The login is stored; this type is read from the network only.")
            return net
        try:
            got = self.login.collect(asset, secret, profile, lambda p, s: progress(50 + int(p * 45 / 100), s))
        except CollectorError as exc:
            if net is None:
                raise CollectorError(f"{exc} The network test found nothing either: {net_err}", exc.step, exc.fix) from exc
            fix = f" Fix: {exc.fix}" if exc.fix else ""
            net.notes.insert(0, f"Sign-in failed, so only what the network offers was read: {exc}{fix}")
            net.meta["login_failed"] = True
            return net
        if net is None:
            got.notes.append(f"The network test found nothing to read: {net_err}")
            return got
        return merge(got, net, asset)


def merge(got: Collected, net: Collected, asset: dict) -> Collected:
    """The login reader's documents with the network's: a service both read goes into one file."""
    port = int(asset.get("port") or 0)
    out = Collected(docs=list(got.docs), notes=list(got.notes), meta=dict(net.meta, **got.meta))
    own = next((d for d in got.docs if d.items and str(d.asset.get("port") or "") == str(port)), None)
    for d in net.docs:
        if own is not None and str(d.asset.get("port")) == str(port):
            if any(i.cbom_type == "certificate" for i in d.items):
                own.items = [i for i in own.items
                             if not (i.cbom_type == "certificate" and i.where.startswith("TLS handshake"))]
            own.items.extend(d.items)
            if d.asset.get("exposure") and "exposure" not in own.asset:
                own.asset["exposure"] = d.asset["exposure"]
        else:
            out.docs.append(d)
    out.notes.extend(n for n in net.notes if n not in out.notes)
    return out
