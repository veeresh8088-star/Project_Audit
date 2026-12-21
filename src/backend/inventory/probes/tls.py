"""What a TLS service offers, seen from outside: no login, only handshakes.

Our own TLS client, because Python's ssl module cannot answer the question a PQC
audit asks. It does not say which key-exchange group was used, cannot offer a
post-quantum group with the OpenSSL many systems have, and cannot offer SSL 2/3.
This client offers one thing at a time and reads the server's answer:

  - protocol versions: SSL 2.0, SSL 3.0, TLS 1.0, 1.1, 1.2, 1.3
  - cipher suites of each version
  - key-exchange groups: X25519MLKEM768 and the other ML-KEM groups, X25519,
    P-256 ..., finite-field Diffie-Hellman with its size
  - certificates, one per key type the server has (RSA, ECDSA, EdDSA, ML-DSA)

A handshake is never completed beyond the server's certificate, no request is
sent and nothing is changed on the server. Services that start in plain text are
switched to TLS the way each protocol does it (STARTTLS: SMTP, IMAP, POP3, FTP,
LDAP, PostgreSQL, MySQL, SQL Server, RDP).
"""
import hashlib
import hmac
import json
import os
import re
import socket
import struct
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from src.backend.shared import paths as _paths

TIMEOUT = float(os.environ.get("INVENTORY_PROBE_TIMEOUT", "6"))
MAX_CONNECTIONS = int(os.environ.get("INVENTORY_PROBE_MAX_CONNECTIONS", "260"))
MAX_SECONDS = float(os.environ.get("INVENTORY_PROBE_MAX_SECONDS", "150"))

SSL2, SSL3, TLS10, TLS11, TLS12, TLS13 = 0x0002, 0x0300, 0x0301, 0x0302, 0x0303, 0x0304
VERSION_NAMES = {SSL2: "SSLv2", SSL3: "SSLv3", TLS10: "TLSv1.0", TLS11: "TLSv1.1", TLS12: "TLSv1.2", TLS13: "TLSv1.3"}

# Supported groups (IANA "TLS Supported Groups", read 2026-12-20), by the name the PQC scanner reads.
PQ_GROUPS = {
    4588: "X25519MLKEM768", 4587: "SecP256r1MLKEM768", 4589: "SecP384r1MLKEM1024",
    4585: "SecP256r1MLKEM512", 4586: "MLKEM512X25519", 4591: "MLKEM1024X448", 4590: "curveSM2MLKEM768",
    512: "ML-KEM-512", 513: "ML-KEM-768", 514: "ML-KEM-1024",
    25497: "X25519Kyber768Draft00", 25498: "SecP256r1Kyber768Draft00",
}
CLASSICAL_GROUPS = {
    29: "X25519", 23: "P-256", 24: "P-384", 25: "P-521", 30: "X448",
    256: "ffdhe2048", 257: "ffdhe3072", 258: "ffdhe4096", 259: "ffdhe6144", 260: "ffdhe8192",
    31: "brainpoolP256r1", 32: "brainpoolP384r1", 33: "brainpoolP512r1", 41: "curveSM2",
}
# Only TLS 1.2 and older.
OLD_GROUPS = {
    26: "brainpoolP256r1", 27: "brainpoolP384r1", 28: "brainpoolP512r1", 22: "secp256k1", 21: "secp224r1",
    20: "secp224k1", 19: "secp192r1", 18: "secp192k1", 17: "secp160r2", 16: "secp160r1", 15: "secp160k1",
    14: "sect571r1", 13: "sect571k1", 12: "sect409r1", 11: "sect409k1", 10: "sect283r1", 9: "sect283k1",
    8: "sect239k1", 7: "sect233r1", 6: "sect233k1", 5: "sect193r2", 4: "sect193r1", 3: "sect163r2",
    2: "sect163r1", 1: "sect163k1",
}
GROUP_NAMES = {**OLD_GROUPS, **CLASSICAL_GROUPS, **PQ_GROUPS}

_RSA_SIGS = [0x0804, 0x0805, 0x0806, 0x0809, 0x080A, 0x080B, 0x0401, 0x0501, 0x0601, 0x0201, 0x0301, 0x0101]
_EC_SIGS = [0x0403, 0x0503, 0x0603, 0x0203, 0x0303, 0x081A, 0x081B, 0x081C]
_ED_SIGS = [0x0807, 0x0808]
_ML_DSA_SIGS = [0x0904, 0x0905, 0x0906]
_SLH_DSA_SIGS = list(range(0x0911, 0x091D))
_DSA_SIGS = [0x0202, 0x0302, 0x0402, 0x0502, 0x0602]
ALL_SIGS = _EC_SIGS + _ED_SIGS + _RSA_SIGS + _ML_DSA_SIGS + _SLH_DSA_SIGS + _DSA_SIGS
SIG_NAMES = {
    0x0804: "rsa_pss_rsae_sha256", 0x0805: "rsa_pss_rsae_sha384", 0x0806: "rsa_pss_rsae_sha512",
    0x0809: "rsa_pss_pss_sha256", 0x080A: "rsa_pss_pss_sha384", 0x080B: "rsa_pss_pss_sha512",
    0x0401: "rsa_pkcs1_sha256", 0x0501: "rsa_pkcs1_sha384", 0x0601: "rsa_pkcs1_sha512", 0x0201: "rsa_pkcs1_sha1",
    0x0403: "ecdsa_secp256r1_sha256", 0x0503: "ecdsa_secp384r1_sha384", 0x0603: "ecdsa_secp521r1_sha512",
    0x0203: "ecdsa_sha1", 0x0807: "ed25519", 0x0808: "ed448",
    0x0904: "ML-DSA-44", 0x0905: "ML-DSA-65", 0x0906: "ML-DSA-87",
}

_TLS13_SUITES = [0x1301, 0x1302, 0x1303, 0x1304, 0x1305]
_SSL2_SUITES = {0x010080: "SSL_CK_RC4_128_WITH_MD5", 0x020080: "SSL_CK_RC4_128_EXPORT40_WITH_MD5",
                0x030080: "SSL_CK_RC2_128_CBC_WITH_MD5", 0x040080: "SSL_CK_RC2_128_CBC_EXPORT40_WITH_MD5",
                0x050080: "SSL_CK_IDEA_128_CBC_WITH_MD5", 0x060040: "SSL_CK_DES_64_CBC_WITH_MD5",
                0x0700C0: "SSL_CK_DES_192_EDE3_CBC_WITH_MD5"}

# HelloRetryRequest is a ServerHello with this random (RFC 8446, 4.1.3).
_HRR = hashlib.sha256(b"HelloRetryRequest").digest()


class ProbeError(Exception):
    """The service could not be probed. `kind`: "network" (no connection), "not-tls" (it answered, but not in
    TLS), "starttls" (it would not switch to TLS)."""

    def __init__(self, message: str, kind: str = "network", banner: bytes = b""):
        super().__init__(message)
        self.kind = kind
        self.banner = banner


class _Refused(Exception):
    """The server answered a handshake with an alert, or closed: it does not take what was offered."""


class _Stop(Exception):
    """The budget of connections or time is used up: what was found so far stands, and the notes say so."""


@dataclass
class TlsResult:
    host: str
    port: int
    ip: str = ""
    starttls: str = ""
    versions: List[str] = field(default_factory=list)            # accepted, newest first
    refused: List[str] = field(default_factory=list)             # tried and not accepted
    suites: Dict[str, List[str]] = field(default_factory=dict)   # version -> IANA names
    groups13: List[str] = field(default_factory=list)            # TLS 1.3 groups, in the order chosen
    groups12: List[str] = field(default_factory=list)            # ECDHE curves in TLS 1.2 and older
    dh_bits: List[int] = field(default_factory=list)             # finite-field DH sizes in TLS 1.2 and older
    chains: List[List[bytes]] = field(default_factory=list)      # DER certificates, leaf first, one chain per key type
    signatures: List[str] = field(default_factory=list)          # TLS 1.3 CertificateVerify schemes
    server: str = ""                                             # what the service called itself before TLS
    connections: int = 0
    notes: List[str] = field(default_factory=list)

    @property
    def post_quantum(self) -> List[str]:
        names = set(PQ_GROUPS.values())
        return [g for g in self.groups13 if g in names]


def _suites_by_version() -> Dict[int, List[int]]:
    with open(os.path.join(_paths.KNOWLEDGE_DIR, "iana_tls_ciphersuites.json"), encoding="utf-8") as f:
        db = json.load(f)
    rank = {"ECDHE": 0, "DHE": 1, "RSA": 2, "ECDH": 3, "DH": 4, "DH_ANON": 5}
    rows = []
    for code, meta in db.items():
        n = int(code, 16)
        if meta.get("tls_version") == "TLS1.3" or n in (0x00FF, 0x5600) or meta["name"].endswith("_SCSV"):
            continue
        if meta["name"] in ("TLS_AEGIS_256_SHA512", "TLS_AEGIS_128L_SHA256", "TLS_SHA256_SHA256", "TLS_SHA384_SHA384"):
            continue
        rows.append((rank.get(meta.get("kex", ""), 6), n, meta["name"]))
    rows.sort(key=lambda r: (r[0], -r[1]))
    tls12 = [n for _r, n, _name in rows]
    # Before TLS 1.2 there was no AEAD suite and no SHA-256 / SHA-384 one.
    old = [n for _r, n, name in rows if not any(w in name for w in ("GCM", "CCM", "POLY1305", "SHA256", "SHA384", "OCB"))]
    return {TLS12: tls12, TLS11: old, TLS10: old, SSL3: old}


def _suite_names() -> Dict[int, str]:
    with open(os.path.join(_paths.KNOWLEDGE_DIR, "iana_tls_ciphersuites.json"), encoding="utf-8") as f:
        return {int(k, 16): v["name"] for k, v in json.load(f).items()}


_SUITES: Dict[int, List[int]] = {}
_NAMES: Dict[int, str] = {}


def _tables():
    if not _SUITES:
        _NAMES.update(_suite_names())
        _SUITES.update(_suites_by_version())
    return _SUITES, _NAMES


# ── Bytes on the wire ─────────────────────────────────────────────────────────

def _v8(b: bytes) -> bytes:
    return bytes([len(b)]) + b


def _v16(b: bytes) -> bytes:
    return struct.pack("!H", len(b)) + b


def _ext(kind: int, body: bytes) -> bytes:
    return struct.pack("!H", kind) + _v16(body)


def _u16s(values: Sequence[int]) -> bytes:
    return b"".join(struct.pack("!H", v) for v in values)


def client_hello(version: int, suites: Sequence[int], groups: Sequence[int] = (), sigs: Sequence[int] = (),
                 sni: str = "", shares: Optional[Dict[int, bytes]] = None) -> bytes:
    """One ClientHello, as a whole record. shares={} asks a TLS 1.3 server to name the group it wants."""
    exts = b""
    if version != SSL3:
        if sni:
            name = sni.encode("idna") if any(ord(c) > 127 for c in sni) else sni.encode("ascii", "ignore")
            exts += _ext(0, _v16(b"\x00" + _v16(name)))
        if groups:
            exts += _ext(10, _v16(_u16s(groups)))
            exts += _ext(11, _v8(b"\x00"))
        if sigs and version >= TLS12:
            exts += _ext(13, _v16(_u16s(sigs)))
        if version == TLS13:
            exts += _ext(50, _v16(_u16s(ALL_SIGS)))                 # any chain will do; the leaf is what is asked for
            exts += _ext(43, _v8(_u16s([TLS13])))
            exts += _ext(45, _v8(b"\x01"))
            body = b"".join(struct.pack("!H", g) + _v16(k) for g, k in (shares or {}).items())
            exts += _ext(51, _v16(body))
        else:
            exts += _ext(0xFF01, _v8(b""))
    legacy = min(version, TLS12)
    session = os.urandom(32) if version == TLS13 else b""
    body = struct.pack("!H", legacy) + os.urandom(32) + _v8(session) + _v16(_u16s(suites)) + b"\x01\x00"
    if exts:
        body += _v16(exts)
    msg = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16" + struct.pack("!H", SSL3 if version == SSL3 else TLS10) + _v16(msg)


# MySQL and MariaDB stop talking to an address after this many connections that never sign in (max_connect_errors:
# 100 by default, 10 before MySQL 5.6.6), until an administrator clears it. The test stays well below.
_MYSQL_LIMIT, _OLD_MYSQL_LIMIT = 80, 7
_OLD_MYSQL = re.compile(r"^(?:4\.|5\.[0-5]\.)")
_NOT_IN_MYSQL = re.compile(r"ARIA|SEED|KRB5|PSK|SRP|anon|NULL|EXPORT|CCM|IDEA|ECCPWD|GOST|KUZNY|MAGMA|SM4|RC2|_DH_|_ECDH_|DSS")


class _Wire:
    """A TCP connection, read exactly; what the server closes early is a refusal, not an error."""

    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.first = b""
        self.server = ""

    def send(self, data: bytes) -> None:
        try:
            self.sock.sendall(data)
        except OSError as exc:
            raise _Refused(f"closed while sending ({exc})") from exc

    def recv(self, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            try:
                chunk = self.sock.recv(n - len(buf))
            except socket.timeout as exc:
                raise _Refused("no answer") from exc
            except OSError as exc:
                raise _Refused(f"connection reset ({exc})") from exc
            if not chunk:
                raise _Refused("closed")
            buf += chunk
        if not self.first:
            self.first = buf
        return buf

    def line(self, limit: int = 4096) -> bytes:
        buf = b""
        while not buf.endswith(b"\n") and len(buf) < limit:
            buf += self.recv(1)
        return buf

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


class _TdsWire(_Wire):
    """SQL Server carries the TLS handshake inside its own pre-login packets."""

    def __init__(self, sock):
        super().__init__(sock)
        self.buf = b""

    def send(self, data: bytes) -> None:
        super().send(struct.pack("!BBHHBB", 0x12, 1, len(data) + 8, 0, 1, 0) + data)

    def recv(self, n: int) -> bytes:
        while len(self.buf) < n:
            head = super().recv(8)
            length = struct.unpack("!H", head[2:4])[0]
            if head[0] not in (0x04, 0x12) or length < 8:
                raise _Refused("not a SQL Server packet")
            self.buf += super().recv(length - 8)
        out, self.buf = self.buf[:n], self.buf[n:]
        return out


# ── Switching a plain-text service to TLS ─────────────────────────────────────

STARTTLS_BY_PORT = {25: "smtp", 587: "smtp", 2525: "smtp", 143: "imap", 110: "pop3", 21: "ftp", 389: "ldap",
                    3268: "ldap", 5432: "postgres", 3306: "mysql", 1433: "mssql", 3389: "rdp"}


def _upgrade(w: _Wire, kind: str) -> _Wire:
    """The connection, ready for a ClientHello. ProbeError("starttls") when the service will not switch."""

    def no(why: str):
        raise ProbeError(why, "starttls", w.first)

    def multi(code: bytes) -> bytes:
        text = b""
        while True:
            ln = w.line()
            text += ln
            if len(ln) < 4 or ln[3:4] != b"-":
                if not ln.startswith(code):
                    no(f"The {kind.upper()} service answered {ln.strip()[:120].decode('latin-1')!r}.")
                return text

    if kind == "smtp":
        multi(b"220")
        w.send(b"EHLO pqc-audit.local\r\n")
        if b"STARTTLS" not in multi(b"250").upper():
            no("The mail server does not offer STARTTLS: mail to it can travel unencrypted.")
        w.send(b"STARTTLS\r\n")
        multi(b"220")
    elif kind == "ftp":
        multi(b"220")
        w.send(b"AUTH TLS\r\n")
        ln = w.line()
        if not ln.startswith(b"234"):
            no("The FTP server does not offer TLS (AUTH TLS refused): logins and files travel unencrypted.")
    elif kind == "imap":
        w.line()
        w.send(b"a1 STARTTLS\r\n")
        for _ in range(20):
            ln = w.line()
            if ln.lower().startswith(b"a1 "):
                break
        if not ln.lower().startswith(b"a1 ok"):
            no("The IMAP server does not offer STARTTLS.")
    elif kind == "pop3":
        w.line()
        w.send(b"STLS\r\n")
        if not w.line().startswith(b"+OK"):
            no("The POP3 server does not offer STLS.")
    elif kind == "ldap":
        oid = b"1.3.6.1.4.1.1466.20037"
        w.send(b"\x30" + bytes([len(oid) + 7]) + b"\x02\x01\x01\x77" + bytes([len(oid) + 2]) + b"\x80" + bytes([len(oid)]) + oid)
        head = w.recv(2)
        n = head[1]
        if n & 0x80:
            n = int.from_bytes(w.recv(n & 0x7F), "big")
        body = w.recv(min(n, 4096))
        if head[0] != 0x30 or b"\x0a\x01\x00" not in body:
            no("The directory server does not offer StartTLS on this port.")
    elif kind == "postgres":
        w.send(struct.pack("!ii", 8, 80877103))
        answer = w.recv(1)
        if answer == b"N":
            no("The PostgreSQL server does not offer TLS: connections to it are not encrypted.")
        if answer != b"S":
            no("Something answered, but it is not PostgreSQL.")
    elif kind == "mysql":
        head = w.recv(4)
        greeting = w.recv(int.from_bytes(head[:3], "little"))
        if greeting[:1] == b"\xff":
            no(f"The server refused the connection: {greeting[3:120].decode('latin-1', 'replace')}")
        if greeting[:1] != b"\x0a":
            no("Something answered, but it is not MySQL or MariaDB.")
        end = greeting.index(b"\x00", 1)
        w.server = greeting[1:end].decode("latin-1")
        caps = struct.unpack("<H", greeting[end + 14:end + 16])[0]
        if not caps & 0x0800:
            no("The MySQL server does not offer TLS: connections to it are not encrypted.")
        req = struct.pack("<IIB", 0x00000200 | 0x00000800 | 0x00008000, 1 << 24, 33) + bytes(23)
        w.send(struct.pack("<I", len(req))[:3] + b"\x01" + req)
    elif kind == "mssql":
        # VERSION, ENCRYPTION (on), INSTOPT, THREADID, MARS.
        opts, data, off = b"", b"", 5 * 5 + 1
        for token, value in ((0, b"\x10\x00\x00\x00\x00\x00"), (1, b"\x01"), (2, b"\x00"), (3, b"\x00\x00\x00\x00"), (4, b"\x00")):
            opts += struct.pack("!BHH", token, off + len(data), len(value))
            data += value
        payload = opts + b"\xff" + data
        w.send(struct.pack("!BBHHBB", 0x12, 1, len(payload) + 8, 0, 1, 0) + payload)
        head = w.recv(8)
        if head[0] != 0x04:
            no("Something answered, but it is not SQL Server.")
        reply = w.recv(struct.unpack("!H", head[2:4])[0] - 8)
        i, encryption = 0, 2
        while i + 5 <= len(reply) and reply[i] != 0xFF:
            token, o, length = struct.unpack("!BHH", reply[i:i + 5])
            if token == 1 and length:
                encryption = reply[o]
            i += 5
        if encryption == 2:
            no("The SQL Server does not support encryption: connections to it are not encrypted.")
        tds = _TdsWire(w.sock)
        tds.first = w.first
        return tds
    elif kind == "rdp":
        w.send(bytes.fromhex("030000130ee000000000000100080003000000"))
        head = w.recv(4)
        body = w.recv(max(0, struct.unpack("!H", head[2:4])[0] - 4))
        if head[0] != 3 or len(body) < 15 or body[7] != 2:
            no("The Remote Desktop service does not accept TLS.")
    return w


# ── Handshake messages ────────────────────────────────────────────────────────

def _records(w: _Wire):
    """(type, body, header) of each record; an alert is a refusal."""
    while True:
        head = w.recv(5)
        kind, version, length = head[0], struct.unpack("!H", head[1:3])[0], struct.unpack("!H", head[3:5])[0]
        if kind not in (20, 21, 22, 23) or version >> 8 != 3 or length > 18432:
            raise ProbeError("The service answered, but not in TLS.", "not-tls", w.first)
        body = w.recv(length)
        if kind == 21:
            raise _Refused(f"alert {body[1] if len(body) > 1 else '?'}")
        yield kind, body, head


def _messages(w: _Wire):
    """(type, body, raw) of each handshake message sent in clear."""
    buf = b""
    for kind, body, _head in _records(w):
        if kind != 22:
            continue
        buf += body
        while len(buf) >= 4:
            n = int.from_bytes(buf[1:4], "big")
            if len(buf) < 4 + n:
                break
            yield buf[0], buf[4:4 + n], buf[:4 + n]
            buf = buf[4 + n:]


@dataclass
class _Hello:
    version: int
    suite: int
    group: int = 0
    share: bytes = b""
    retry: bool = False


def _parse_server_hello(body: bytes) -> _Hello:
    version = struct.unpack("!H", body[:2])[0]
    random = body[2:34]
    i = 35 + body[34]
    suite = struct.unpack("!H", body[i:i + 2])[0]
    i += 3
    out = _Hello(version, suite, retry=random == _HRR)
    if i + 2 <= len(body):
        end = i + 2 + struct.unpack("!H", body[i:i + 2])[0]
        i += 2
        while i + 4 <= min(end, len(body)):
            kind, n = struct.unpack("!HH", body[i:i + 4])
            data = body[i + 4:i + 4 + n]
            i += 4 + n
            if kind == 43 and n == 2:
                out.version = struct.unpack("!H", data)[0]
            elif kind == 51 and n >= 2:
                out.group = struct.unpack("!H", data[:2])[0]
                if not out.retry and n > 4:
                    out.share = data[4:]
    return out


def _certificates(body: bytes, tls13: bool) -> List[bytes]:
    i = 0
    if tls13:
        i = 1 + body[0]                                          # certificate_request_context
    end = i + 3 + int.from_bytes(body[i:i + 3], "big")
    i += 3
    out = []
    while i + 3 <= min(end, len(body)):
        n = int.from_bytes(body[i:i + 3], "big")
        out.append(body[i + 3:i + 3 + n])
        i += 3 + n
        if tls13:
            i += 2 + struct.unpack("!H", body[i:i + 2])[0]      # this certificate's extensions
    return [c for c in out if c]


# ── Key shares and the TLS 1.3 key schedule, as far as the server's certificate ─

def _share(group: int):
    """(our public share, a function giving the shared secret from the server's share) or None."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, x25519, x448

    raw = (serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    def xdh(mod, cls):
        k = getattr(mod, cls + "PrivateKey").generate()
        pub = getattr(mod, cls + "PublicKey")
        return k.public_key().public_bytes(*raw), lambda peer: k.exchange(pub.from_public_bytes(peer))

    def nist(curve):
        k = ec.generate_private_key(curve)
        point = k.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        return point, lambda peer: k.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(curve, peer))

    def kem(size):
        from cryptography.hazmat.primitives.asymmetric import mlkem
        k = getattr(mlkem, f"MLKEM{size}PrivateKey").generate()
        return k.public_key().public_bytes_raw(), k.decapsulate

    if group == 29:
        return xdh(x25519, "X25519")
    if group == 30:
        return xdh(x448, "X448")
    if group in (23, 24, 25):
        return nist({23: ec.SECP256R1(), 24: ec.SECP384R1(), 25: ec.SECP521R1()}[group])
    try:
        if group in (513, 514):
            return kem(768 if group == 513 else 1024)
        if group == 4588:                                        # ML-KEM first, then X25519 (RFC 10024)
            (ek, dec), (pk, dh) = kem(768), xdh(x25519, "X25519")
            return ek + pk, lambda peer: dec(peer[:1088]) + dh(peer[1088:])
        if group == 4587:                                        # P-256 first, then ML-KEM
            (pk, dh), (ek, dec) = nist(ec.SECP256R1()), kem(768)
            return pk + ek, lambda peer: dh(peer[:65]) + dec(peer[65:])
        if group == 4589:
            (pk, dh), (ek, dec) = nist(ec.SECP384R1()), kem(1024)
            return pk + ek, lambda peer: dh(peer[:97]) + dec(peer[97:])
    except Exception:                                            # this cryptography build has no ML-KEM
        return None
    return None


class _Schedule:
    """The server's handshake keys (RFC 8446, 7.1), to read its certificate."""

    def __init__(self, suite: int, shared: bytes, transcript: bytes):
        from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM, ChaCha20Poly1305
        self.hash = hashlib.sha384 if suite == 0x1302 else hashlib.sha256
        size = self.hash().digest_size
        empty = self.hash(b"").digest()
        early = self._extract(bytes(size), bytes(size))
        secret = self._extract(self._expand(early, "derived", empty, size), shared)
        traffic = self._expand(secret, "s hs traffic", self.hash(transcript).digest(), size)
        key_len = 16 if suite in (0x1301, 0x1304, 0x1305) else 32
        key = self._expand(traffic, "key", b"", key_len)
        self.iv = self._expand(traffic, "iv", b"", 12)
        self.aead = {0x1303: lambda: ChaCha20Poly1305(key), 0x1304: lambda: AESCCM(key, 16),
                     0x1305: lambda: AESCCM(key, 8)}.get(suite, lambda: AESGCM(key))()
        self.seq = 0

    def _extract(self, salt: bytes, ikm: bytes) -> bytes:
        return hmac.new(salt, ikm, self.hash).digest()

    def _expand(self, secret: bytes, label: str, context: bytes, length: int) -> bytes:
        info = struct.pack("!H", length) + _v8(b"tls13 " + label.encode()) + _v8(context)
        out, block, i = b"", b"", 1
        while len(out) < length:
            block = hmac.new(secret, block + info + bytes([i]), self.hash).digest()
            out += block
            i += 1
        return out[:length]

    def open(self, head: bytes, body: bytes) -> Tuple[int, bytes]:
        nonce = bytes(a ^ b for a, b in zip(self.iv, self.seq.to_bytes(12, "big")))
        self.seq += 1
        plain = self.aead.decrypt(nonce, body, head).rstrip(b"\x00")
        return plain[-1], plain[:-1]


# ── The probe ─────────────────────────────────────────────────────────────────

class _Probe:
    def __init__(self, host: str, port: int, starttls: str, sni: Optional[str], timeout: float, progress=None):
        self.res = TlsResult(host=host, port=port, starttls=starttls)
        self.timeout, self.progress = timeout, progress or (lambda pct, step: None)
        self.deadline = time.monotonic() + MAX_SECONDS
        self.sni = sni if sni is not None else host
        if self.sni.replace(".", "").isdigit() or ":" in self.sni:
            self.sni = ""                                        # an address is not a server name
        self.suites, self.names = _tables()
        self.mysql = starttls == "mysql"
        self.limit = min(MAX_CONNECTIONS, _MYSQL_LIMIT) if self.mysql else MAX_CONNECTIONS
        self.addr = None
        self.silent = 0                                          # handshakes in a row with no answer at all

    def connect(self) -> _Wire:
        if self.res.connections >= self.limit or time.monotonic() > self.deadline:
            raise _Stop()
        self.res.connections += 1
        targets = [self.addr] if self.addr else [
            (i[0], i[4]) for i in socket.getaddrinfo(self.res.host, self.res.port, type=socket.SOCK_STREAM)]
        last = None
        for family, addr in targets:
            s = socket.socket(family, socket.SOCK_STREAM)
            s.settimeout(self.timeout)
            try:
                s.connect(addr)
                self.addr, self.res.ip = (family, addr), addr[0]
                w = _Wire(s)
                try:
                    if not self.res.starttls:
                        return w
                    up = _upgrade(w, self.res.starttls)
                    self.res.server = self.res.server or w.server
                    if self.mysql and _OLD_MYSQL.match(w.server):
                        self.limit = min(self.limit, _OLD_MYSQL_LIMIT)
                    return up
                except _Refused as exc:
                    raise ProbeError(f"The service did not answer as a {self.res.starttls.upper()} service does "
                                     f"({exc}).", "starttls", w.first) from exc
            except ProbeError:
                s.close()
                raise
            except OSError as exc:
                last = exc
                s.close()
        raise ProbeError(f"No connection to {self.res.host}:{self.res.port}: {last}", "network")

    def _try(self, fn):
        """fn(wire), or None when the server refuses. A server that stops answering altogether ends the probe."""
        w = self.connect()
        try:
            out = fn(w)
            self.silent = 0
            return out
        except _Refused as exc:
            self.silent = self.silent + 1 if str(exc) == "no answer" else 0
            if self.silent >= 4:
                self.res.notes.append("The service stopped answering part way: a firewall or rate limit may have "
                                      "cut the test short, so it may offer more than is listed.")
                raise _Stop() from exc
            return None
        finally:
            w.close()

    # TLS 1.3
    def hello13(self, suites, groups, sigs=ALL_SIGS, shares=None) -> Optional[_Hello]:
        def run(w):
            w.send(client_hello(TLS13, suites, groups, sigs, self.sni, shares or {}))
            for kind, body, _raw in _messages(w):
                if kind == 2:
                    h = _parse_server_hello(body)
                    return h if h.version == TLS13 else None
                return None
        return self._try(run)

    def certificate13(self, suite, group, sigs) -> Optional[Tuple[List[bytes], int]]:
        """(chain, signature scheme) the server authenticates with when offered these signature algorithms."""
        share = _share(group)
        if share is None:
            return None
        ours, derive = share

        def run(w):
            hello = client_hello(TLS13, [suite], [group], sigs, self.sni, {group: ours})
            w.send(hello)
            schedule, buf, chain = None, b"", []
            for kind, body, head in _records(w):
                if schedule is None:
                    if kind != 22:
                        continue
                    buf += body
                    n = int.from_bytes(buf[1:4], "big")
                    if len(buf) < 4 + n:
                        continue
                    h = _parse_server_hello(buf[4:4 + n])
                    if buf[0] != 2 or h.retry or not h.share or h.version != TLS13:
                        return None
                    schedule = _Schedule(h.suite, derive(h.share), hello[5:] + buf[:4 + n])
                    buf = b""
                    continue
                if kind != 23:
                    continue
                inner, plain = schedule.open(head, body)
                if inner == 21:
                    raise _Refused("alert")
                if inner != 22:
                    continue
                buf += plain
                while len(buf) >= 4:
                    n = int.from_bytes(buf[1:4], "big")
                    if len(buf) < 4 + n:
                        break
                    msg, buf, t = buf[4:4 + n], buf[4 + n:], buf[0]
                    if t == 11:
                        chain = _certificates(msg, True)
                    elif t == 15:
                        return chain, struct.unpack("!H", msg[:2])[0]
                    elif t == 20:
                        return chain, 0
        return self._try(run)

    # TLS 1.2 and older
    def hello12(self, version, suites, groups=(), want_keys=False):
        """(_Hello, chain, curve, dh bits) or None."""
        def run(w):
            w.send(client_hello(version, suites, groups, ALL_SIGS[:22] + _DSA_SIGS, self.sni))
            hello, chain, curve, bits = None, [], 0, 0
            try:
                for kind, body, _raw in _messages(w):
                    if kind == 2:
                        hello = _parse_server_hello(body)
                        if hello.version != version:
                            return None
                        if not want_keys:
                            return hello, chain, curve, bits
                    elif kind == 11:
                        chain = _certificates(body, False)
                    elif kind == 12:
                        name = self.names.get(hello.suite if hello else 0, "")
                        if "ECDH" in name and body[:1] == b"\x03":
                            curve = struct.unpack("!H", body[1:3])[0]
                        elif "DH" in name and "PSK" not in name:
                            n = struct.unpack("!H", body[:2])[0]
                            bits = int.from_bytes(body[2:2 + n], "big").bit_length()
                    elif kind == 14:
                        break
            except _Refused:
                if hello is None:
                    raise
            return (hello, chain, curve, bits) if hello else None
        return self._try(run)

    def suites_of(self, version) -> List[int]:
        groups = list(CLASSICAL_GROUPS)[:5] + list(OLD_GROUPS)[:8] if version != SSL3 else []
        found: List[int] = []
        pool = self.suites[version]
        if self.mysql:                                           # one hello's worth: what its TLS libraries have
            pool = [s for s in pool if not _NOT_IN_MYSQL.search(self.names[s])][:100]
        for i in range(0, len(pool), 100):
            left = pool[i:i + 100]
            while left:
                got = self.hello12(version, left, groups)
                if got is None or got[0].suite not in left:
                    break
                found.append(got[0].suite)
                left = [s for s in left if s != got[0].suite]
        return found

    def ssl2(self) -> List[str]:
        specs = b"".join(struct.pack("!I", c)[1:] for c in _SSL2_SUITES)
        body = b"\x01\x00\x02" + struct.pack("!HHH", len(specs), 0, 16) + specs + os.urandom(16)

        def run(w):
            w.send(struct.pack("!H", 0x8000 | len(body)) + body)
            head = w.recv(2)
            if not head[0] & 0x80:
                return None                                      # an SSL 3 / TLS alert, or not TLS at all
            n = struct.unpack("!H", head)[0] & 0x7FFF
            if n < 11 or n > 16384:
                return None
            msg = w.recv(n)
            if msg[0] != 4 or msg[3:5] != b"\x00\x02":
                return None
            cert_len, spec_len = struct.unpack("!HH", msg[5:9])
            if msg[2] == 1 and cert_len:                         # its certificate is an X.509 one
                self._chain([msg[11:11 + cert_len]])
            raw = msg[11 + cert_len:11 + cert_len + spec_len]
            return [_SSL2_SUITES.get(int.from_bytes(raw[i:i + 3], "big"), "unknown") for i in range(0, len(raw), 3)] or [""]
        return self._try(run) or []

    def run(self) -> TlsResult:
        r = self.res
        try:
            self._tls13()
            self._older()
        except _Stop:
            if self.mysql and r.connections >= self.limit:
                r.notes.append(f"The test stopped after {r.connections} connections, so that the database does not block "
                               f"this appliance (max_connect_errors): the service may offer more than is listed.")
            elif not r.notes:
                r.notes.append(f"The test stopped after {r.connections} connections: the service may offer more than is listed.")
        order = [VERSION_NAMES[v] for v in (TLS13, TLS12, TLS11, TLS10, SSL3, SSL2)]
        r.versions.sort(key=order.index)
        return r

    def _tls13(self):
        r = self.res
        self.progress(5, "TLS 1.3 and its key-exchange groups")
        groups = list(PQ_GROUPS) + list(CLASSICAL_GROUPS)
        first = self.hello13(_TLS13_SUITES, groups)
        if first is None:
            # A server that will not name a group for an empty share still answers a real one.
            shares = {g: s[0] for g in (29, 23) for s in [_share(g)] if s}
            first = self.hello13(_TLS13_SUITES, groups, shares=shares)
            if first is None:
                r.refused.append("TLSv1.3")
                return
        r.versions.append("TLSv1.3")
        found, left = [], list(groups)
        h = first
        while h is not None and h.group in left:
            found.append(h.group)
            left.remove(h.group)
            h = self.hello13(_TLS13_SUITES, left) if left else None
        # A group above a server's own order can hide behind a refusal of the rest: ask for each post-quantum one alone.
        for g in () if self.mysql else (4588, 4587, 4589, 513, 514, 512):
            if g not in found and self.hello13(_TLS13_SUITES, [g]) is not None:
                found.append(g)
        r.groups13 = [GROUP_NAMES[g] for g in found]
        self.progress(25, "TLS 1.3 cipher suites")
        left, suites = list(_TLS13_SUITES), []
        h = first
        while h is not None and h.suite in left:
            suites.append(h.suite)
            left.remove(h.suite)
            h = self.hello13(left, found or groups) if left else None
        r.suites["TLSv1.3"] = [self.names[s] for s in suites]
        self.progress(35, "Certificates")
        group = next((g for g in found if g in (29, 23, 24, 25, 30, 4588, 4587, 4589, 513, 514)), None)
        if group is None or not suites:
            return
        for sigs in (_ML_DSA_SIGS, _EC_SIGS, _RSA_SIGS[:9], _ED_SIGS):
            got = self.certificate13(suites[0], group, sigs)
            if got and got[0]:
                self._chain(got[0])
                name = SIG_NAMES.get(got[1], f"0x{got[1]:04x}" if got[1] else "")
                if name and name not in r.signatures:
                    r.signatures.append(name)

    def _chain(self, chain: List[bytes]):
        if chain and not any(c[0] == chain[0] for c in self.res.chains):
            self.res.chains.append(chain)

    def _older(self):
        r = self.res
        curves: List[int] = []
        # MySQL's few connections go to what it can have: its TLS libraries never offered SSL 2.0 or 3.0 by default.
        for at, version in ((45, TLS12), (62, TLS11), (70, TLS10)) + (() if self.mysql else ((78, SSL3),)):
            name = VERSION_NAMES[version]
            self.progress(at, f"{name.replace('v', ' ')} and its cipher suites")
            suites = self.suites_of(version)
            if not suites:
                r.refused.append(name)
                continue
            r.versions.append(name)
            r.suites[name] = [self.names[s] for s in suites]
            ecdhe = [s for s in suites if "_ECDHE_" in self.names[s] and "PSK" not in self.names[s]]
            dhe = [s for s in suites if "_DHE_" in self.names[s] and "PSK" not in self.names[s]]
            if ecdhe and version != SSL3 and not curves:
                left = list(CLASSICAL_GROUPS)[:5] + list(OLD_GROUPS)
                while left:
                    got = self.hello12(version, ecdhe, left, want_keys=True)
                    if got is None or got[2] not in left:
                        break
                    curves.append(got[2])
                    left.remove(got[2])
            if dhe:
                got = self.hello12(version, dhe, want_keys=True)
                if got and got[3] and got[3] not in r.dh_bits:
                    r.dh_bits.append(got[3])
            # A certificate per way of signing: the RSA one, the ECDSA one, a DSA one.
            for words in (("_RSA_",), ("_ECDSA_",), ("_DSS_",)):
                some = [s for s in suites if any(x in self.names[s] for x in words) and "PSK" not in self.names[s]]
                if some:
                    got = self.hello12(version, some, list(CLASSICAL_GROUPS)[:5] + [26, 27, 28], want_keys=True)
                    if got and got[1]:
                        self._chain(got[1])
        r.groups12 = [GROUP_NAMES[c] for c in curves]
        if self.mysql:
            return
        self.progress(92, "SSL 2.0")
        old = self.ssl2()
        if old:
            r.versions.append("SSLv2")
            r.suites["SSLv2"] = [s for s in old if s]
        else:
            r.refused.append("SSLv2")


def probe(host: str, port: int, starttls: Optional[str] = None, sni: Optional[str] = None,
          timeout: float = TIMEOUT, progress=None) -> TlsResult:
    """Everything a TLS service offers. starttls None: by the port's usual protocol; "" : TLS from the first byte.

    ProbeError when there is no connection, when the service does not speak TLS, or when it will not switch to it."""
    kind = STARTTLS_BY_PORT.get(port, "") if starttls is None else starttls
    p = _Probe(host, port, kind, sni, timeout, progress)
    first = p.connect()                                          # a clear network error before anything else
    first.close()
    res = p.run()
    if not res.versions:
        banner = p_banner(host, port, timeout) if not kind else b""
        raise ProbeError("The service accepted the connection but no TLS or SSL version was agreed.", "not-tls", banner)
    return res


def quick(host: str, port: int, starttls: Optional[str] = None, sni: Optional[str] = None, timeout: float = TIMEOUT) -> str:
    """The newest TLS or SSL version the service agrees to, from a few handshakes. ProbeError as probe() raises it."""
    kind = STARTTLS_BY_PORT.get(port, "") if starttls is None else starttls
    p = _Probe(host, port, kind, sni, timeout)
    p.connect().close()
    groups = list(PQ_GROUPS) + list(CLASSICAL_GROUPS)
    shares = {g: s[0] for g in (29, 23) for s in [_share(g)] if s}
    try:
        if p.hello13(_TLS13_SUITES, groups, shares=shares):
            return VERSION_NAMES[TLS13]
        for version in (TLS12, TLS11, TLS10) + (() if p.mysql else (SSL3,)):
            pool = p.suites[version]
            for i in range(0, 100 if p.mysql else len(pool), 100):
                if p.hello12(version, pool[i:i + 100], list(CLASSICAL_GROUPS)[:5] + list(OLD_GROUPS)[:8]):
                    return VERSION_NAMES[version]
        if not p.mysql and p.ssl2():
            return VERSION_NAMES[SSL2]
    except _Stop:
        pass
    raise ProbeError("The service accepted the connection but no TLS or SSL version was agreed.", "not-tls",
                     b"" if kind else p_banner(host, port, timeout))


def p_banner(host: str, port: int, timeout: float = TIMEOUT) -> bytes:
    """What a service says first (an SSH server names itself), or what it answers to a plain HTTP request."""
    for say in (b"", b"GET / HTTP/1.0\r\n\r\n"):
        try:
            with socket.create_connection((host, port), timeout=min(timeout, 3.0)) as s:
                if say:
                    s.sendall(say)
                got = s.recv(256)
                if got:
                    return got
        except OSError:
            continue
    return b""
