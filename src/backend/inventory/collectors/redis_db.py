"""Redis (and Valkey / KeyDB), PQC profile: its TLS settings. Read-only.

Read with an account that may run CONFIG GET and INFO (an ACL user with
"+config|get +info" is enough). Only named settings are asked for: never
"CONFIG GET *", which would return requirepass and masterauth.

Redis sends a password as it is (AUTH has no challenge), so the appliance signs
in only over TLS. A server without TLS is read from the network alone, where
"TLS is off" is the finding.
"""
import socket
import ssl
from typing import List, Optional

from src.backend.inventory import records as rec
from src.backend.inventory.records import Doc, Item
from .base import Collected, CollectorError, header, reach

LOGIN_ADDS = "the server's TLS settings (protocols, ciphers, client certificates) and its version"

SETTINGS = ("tls-port", "port", "tls-protocols", "tls-ciphers", "tls-ciphersuites", "tls-prefer-server-ciphers",
            "tls-auth-clients", "tls-replication", "tls-cluster", "tls-session-caching")
_WHAT = {"tls-port": "TLS port", "port": "Port without TLS (0 = closed)", "tls-protocols": "TLS versions accepted",
         "tls-ciphers": "TLS 1.2 cipher list", "tls-ciphersuites": "TLS 1.3 suites",
         "tls-prefer-server-ciphers": "Server cipher order preferred", "tls-auth-clients": "Client certificates required",
         "tls-replication": "Replication over TLS", "tls-cluster": "Cluster bus over TLS",
         "tls-session-caching": "TLS session caching"}
_PROTOCOL = {"tls-port", "port", "tls-protocols", "tls-auth-clients", "tls-replication", "tls-cluster"}


def _resp(args: List[str]) -> bytes:
    out = [f"*{len(args)}\r\n".encode()]
    for a in args:
        b = a.encode()
        out.append(b"$%d\r\n%s\r\n" % (len(b), b))
    return b"".join(out)


class _Conn:
    def __init__(self, sock):
        self.sock = sock
        self.buf = b""

    def _line(self) -> bytes:
        while b"\r\n" not in self.buf:
            data = self.sock.recv(65536)
            if not data:
                raise CollectorError("The server closed the connection.", "network",
                                     "Check that this port is a Redis server.")
            self.buf += data
        line, self.buf = self.buf.split(b"\r\n", 1)
        return line

    def _bulk(self, n: int) -> bytes:
        while len(self.buf) < n + 2:
            data = self.sock.recv(65536)
            if not data:
                raise CollectorError("The server closed the connection.", "network")
            self.buf += data
        out, self.buf = self.buf[:n], self.buf[n + 2:]
        return out

    def read(self):
        line = self._line()
        kind, rest = line[:1], line[1:].decode("utf-8", "replace")
        if kind == b"+":
            return rest
        if kind == b"-":
            raise _RedisError(rest)
        if kind == b":":
            return int(rest)
        if kind == b"$":
            n = int(rest)
            return None if n < 0 else self._bulk(n).decode("utf-8", "replace")
        if kind in (b"*", b"%"):
            n = int(rest)
            items = [self.read() for _ in range(n * (2 if kind == b"%" else 1))]
            return items
        raise CollectorError("Something answered on this port, but it is not Redis.", "network",
                             "Check the port: Redis usually listens on 6379, and with TLS on 6380.")

    def call(self, *args: str):
        self.sock.sendall(_resp(list(args)))
        return self.read()

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


class _RedisError(Exception):
    pass


def _connect(asset: dict, secret: str, timeout: float = 10.0) -> _Conn:
    host, port = asset.get("host") or "", int(asset.get("port") or 6379)
    reach(host, port, "Redis", 6379)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE                         # the certificate is read, not trusted for anything
    ctx.minimum_version = ssl.TLSVersion.TLSv1
    raw = socket.create_connection((host, port), timeout=timeout)
    try:
        sock = ctx.wrap_socket(raw, server_hostname=host)
    except (ssl.SSLError, OSError) as exc:
        raw.close()
        raise CollectorError(
            f"{host}:{port} offers no TLS. Redis sends the password as it is, so the appliance did not sign in: "
            f"only what the network shows is read (TLS off is the finding).", "tls",
            "Turn on TLS in redis.conf (tls-port, tls-cert-file, tls-key-file) and enter the TLS port here, "
            "or leave the password empty.") from exc
    except socket.timeout as exc:
        raw.close()
        raise CollectorError(f"{host}:{port} did not answer in time.", "network") from exc
    conn = _Conn(sock)
    user = (asset.get("username") or "").strip()
    try:
        if secret:
            conn.call(*(["AUTH", user, secret] if user and user != "default" else ["AUTH", secret]))
        conn.call("PING")
    except _RedisError as exc:
        conn.close()
        low = str(exc).lower()
        if "wrongpass" in low or "invalid password" in low or "invalid username" in low:
            raise CollectorError("The server rejected the user ID or password.", "login",
                                 "Check both. A user ID other than 'default' is an ACL user (Redis 6 or later).") from exc
        if "noauth" in low:
            raise CollectorError("The server needs a password, and none was given.", "login",
                                 "Enter the password (requirepass) or an ACL user and its password.") from exc
        raise CollectorError(f"Signing in failed: {exc}", "login") from exc
    return conn


def _settings(conn: _Conn) -> tuple:
    got, denied = {}, []
    for name in SETTINGS:
        try:
            r = conn.call("CONFIG", "GET", name)
        except _RedisError as exc:
            if "noperm" in str(exc).lower() or "permission" in str(exc).lower():
                denied.append(name)
                continue
            raise
        if isinstance(r, list) and len(r) >= 2:
            got[r[0]] = r[1]
    return got, denied


def _version(conn: _Conn) -> str:
    try:
        info = conn.call("INFO", "server") or ""
    except _RedisError:
        return ""
    fields = dict(ln.split(":", 1) for ln in info.splitlines() if ":" in ln)
    name = "Valkey" if "valkey_version" in fields else "Redis"
    return f"{name} {fields.get('valkey_version') or fields.get('redis_version') or ''}".strip()


def test_connection(asset: dict, secret: str) -> str:
    conn = _connect(asset, secret)
    try:
        version = _version(conn) or "Redis"
        sock = conn.sock
        tls = f"connection over {sock.version()}" if isinstance(sock, ssl.SSLSocket) else ""
        _got, denied = _settings(conn)
    finally:
        conn.close()
    access = ("read access confirmed" if not denied else
              "read access LIMITED: the account may not run CONFIG GET. Fix: ACL SETUSER <user> +config|get +info")
    return f"Connected · {version} · {tls} · {access}"


def collect(asset: dict, secret: str, profile: str, progress) -> Collected:
    host, port = asset.get("host"), int(asset.get("port") or 6379)
    out = Collected()
    progress(10, "Signing in over TLS")
    conn = _connect(asset, secret)
    try:
        progress(40, "Reading TLS settings")
        version = _version(conn) or "Redis"
        got, denied = _settings(conn)
        negotiated = (conn.sock.version(), (conn.sock.cipher() or ("",))[0])
    finally:
        conn.close()
    out.meta["version"] = version
    if denied:
        if len(denied) == len(SETTINGS):
            raise CollectorError("Signed in, but the account may not read the settings (CONFIG GET).", "access",
                                 "Run on the server: ACL SETUSER <user> +config|get +info")
        out.notes.append(f"Not readable by this account: {', '.join(denied)}.")
    doc = Doc(filename=f"realtime_a{asset['id']}_{rec.slug(asset.get('name'))}_redis.conf",
              header=header(asset, version, f"{host}:{port}", asset.get("username") or "default", profile),
              asset={"category": "Database", "platform": "redis", "port": port, "name": f"{asset.get('name')} (Redis)"})
    for name in SETTINGS:
        if name not in got:
            continue
        value = got[name]
        line = f'{name} "{value}"' if value else f"# {name} is empty (the TLS library's defaults)"
        doc.items.append(Item("protocol" if name in _PROTOCOL else "algorithm",
                              f"{_WHAT[name]}: {value or '(not set: the TLS library defaults)'}",
                              f"CONFIG GET {name}", line, comment=f"CONFIG GET {name}"))
    if str(got.get("port") or "0") not in ("0", ""):
        out.notes.append(f"Port {got['port']} also accepts connections without TLS: clients may connect unencrypted.")
    doc.items.append(Item("protocol", f"This appliance's connection negotiated {negotiated[0]}, {negotiated[1]}",
                          "this connection", f"negotiated_tls = {negotiated[0]} {negotiated[1]}",
                          comment="what this appliance's own connection negotiated"))
    out.docs.append(doc)
    progress(100, "Done")
    return out
