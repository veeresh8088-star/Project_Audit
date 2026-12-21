"""What an IPSec VPN gateway offers, seen from outside: no tunnel is set up and no login is tried.

IKEv2 (RFC 7296): the first message names the key exchanges, ciphers and hashes the caller takes; the gateway
picks or refuses. The key share sent is deliberately for another group than the one offered, so a gateway that
likes the offer answers "wrong group, use N" (INVALID_KE_PAYLOAD) and keeps nothing: no half-open connection is
left behind. ML-KEM is asked for the way RFC 9370 adds it, as an additional key exchange (RFC 9370, and the
ML-KEM numbers 35-37 of the IANA list read on 2026-12-20).

IKEv1 (RFC 2409): the gateway picks one complete proposal. An accepted one leaves a half-open entry on the
gateway until it times out (strongSwan: 30 s, and it ignores an address with five of them), so the test stops
at three.
"""
import os
import socket
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from src.backend.inventory.probes.tls import ProbeError

TIMEOUT = float(os.environ.get("INVENTORY_IKE_TIMEOUT", "2.5"))

# IANA "IKEv2 Key Exchange Method Transform IDs": number -> (the name the scanner reads, bytes in a key share)
GROUPS = {
    1: ("MODP-768 (DH group 1)", 96), 2: ("MODP-1024 (DH group 2)", 128), 5: ("MODP-1536 (DH group 5)", 192),
    14: ("MODP-2048 (DH group 14)", 256), 15: ("MODP-3072 (DH group 15)", 384), 16: ("MODP-4096 (DH group 16)", 512),
    17: ("MODP-6144 (DH group 17)", 768), 18: ("MODP-8192 (DH group 18)", 1024),
    19: ("ECP-256 (DH group 19)", 64), 20: ("ECP-384 (DH group 20)", 96), 21: ("ECP-521 (DH group 21)", 132),
    22: ("MODP-1024-S160 (DH group 22)", 128), 23: ("MODP-2048-S224 (DH group 23)", 256),
    24: ("MODP-2048-S256 (DH group 24)", 256), 25: ("ECP-192 (DH group 25)", 48), 26: ("ECP-224 (DH group 26)", 56),
    27: ("brainpoolP224r1 (DH group 27)", 56), 28: ("brainpoolP256r1 (DH group 28)", 64),
    29: ("brainpoolP384r1 (DH group 29)", 96), 30: ("brainpoolP512r1 (DH group 30)", 128),
    31: ("X25519 (DH group 31)", 32), 32: ("X448 (DH group 32)", 56),
}
ML_KEM = {35: "ML-KEM-512", 36: "ML-KEM-768", 37: "ML-KEM-1024"}
# (transform id, key length) -> name. The first five carry their own integrity check.
_AEAD = {(20, 256): "AES-256-GCM", (20, 128): "AES-128-GCM", (20, 192): "AES-192-GCM", (28, 0): "ChaCha20-Poly1305",
         (16, 256): "AES-256-CCM", (16, 128): "AES-128-CCM"}
_CBC = {(12, 256): "AES-256-CBC", (12, 192): "AES-192-CBC", (12, 128): "AES-128-CBC", (13, 256): "AES-256-CTR",
        (13, 128): "AES-128-CTR", (3, 0): "3DES-CBC", (2, 0): "DES-CBC", (23, 256): "CAMELLIA-256-CBC",
        (23, 128): "CAMELLIA-128-CBC"}
_PRF = {5: "HMAC-SHA-256", 6: "HMAC-SHA-384", 7: "HMAC-SHA-512", 2: "HMAC-SHA1", 1: "HMAC-MD5", 4: "AES-XCBC"}
_INTEG = {12: "HMAC-SHA-256-128", 13: "HMAC-SHA-384-192", 14: "HMAC-SHA-512-256", 2: "HMAC-SHA1-96", 1: "HMAC-MD5-96",
          5: "AES-XCBC-96"}
_V1_CIPHERS = {(7, 256): "AES-256-CBC", (7, 192): "AES-192-CBC", (7, 128): "AES-128-CBC", (5, 0): "3DES-CBC", (1, 0): "DES-CBC"}
_V1_HASHES = {4: "SHA-256", 5: "SHA-384", 6: "SHA-512", 2: "SHA1", 1: "MD5"}
_V1_AUTH = {1: "pre-shared key", 3: "RSA signatures", 2: "DSS signatures", 9: "ECDSA P-256 signatures",
            10: "ECDSA P-384 signatures", 11: "ECDSA P-521 signatures", 65001: "pre-shared key with XAUTH",
            65005: "RSA signatures with XAUTH", 64221: "hybrid RSA signatures"}


@dataclass
class IkeResult:
    host: str
    port: int
    ip: str = ""
    versions: List[str] = field(default_factory=list)            # "IKEv2", "IKEv1"
    groups: List[str] = field(default_factory=list)              # IKEv2 key exchanges, in the gateway's own order
    ml_kem: List[str] = field(default_factory=list)              # additional key exchanges (RFC 9370)
    hybrid: List[str] = field(default_factory=list)              # "X25519 (DH group 31) + ML-KEM-768"
    ciphers: List[str] = field(default_factory=list)
    prfs: List[str] = field(default_factory=list)
    integrity: List[str] = field(default_factory=list)
    v1: List[Dict[str, str]] = field(default_factory=list)       # IKEv1: cipher, hash, auth, group accepted together
    vendor: List[str] = field(default_factory=list)
    packets: int = 0
    notes: List[str] = field(default_factory=list)

    @property
    def post_quantum(self) -> List[str]:
        return list(self.ml_kem)


class _Silent(Exception):
    """No answer at all."""


def _payload(next_kind: int, body: bytes) -> bytes:
    return struct.pack("!BBH", next_kind, 0, len(body) + 4) + body


def _transform(last: bool, kind: int, ident: int, key_len: int = 0) -> bytes:
    attr = struct.pack("!HH", 0x800E, key_len) if key_len else b""
    return struct.pack("!BBHBBH", 0 if last else 3, 0, 8 + len(attr), kind, 0, ident) + attr


def _proposal(last: bool, number: int, rows: Sequence[Tuple[int, int, int]]) -> bytes:
    body = b"".join(_transform(i == len(rows) - 1, *r) for i, r in enumerate(rows))
    return struct.pack("!BBHBBBB", 0 if last else 2, 0, 8 + len(body), number, 1, 0, len(rows)) + body


def _chain(first: int, data: bytes) -> List[Tuple[int, bytes]]:
    out, kind, i = [], first, 0
    while kind and i + 4 <= len(data):
        nxt, _r, n = struct.unpack("!BBH", data[i:i + 4])
        if n < 4:
            break
        out.append((kind, data[i + 4:i + n]))
        kind, i = nxt, i + n
    return out


class _Probe:
    def __init__(self, host: str, port: int, timeout: float, natt: Optional[bool] = None, tries: int = 2):
        self.res = IkeResult(host=host, port=port)
        self.timeout, self.tries = timeout, tries
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
        except OSError as exc:
            raise ProbeError(f"The name {host} does not resolve: {exc}", "network") from exc
        # IPv4 first: a VPN gateway listens there even where it has an IPv6 address.
        self.family, self.addr = sorted(((i[0], i[4]) for i in infos), key=lambda x: x[0] != socket.AF_INET)[0]
        self.res.ip = self.addr[0]
        # IKE on port 4500 has four zero bytes in front (RFC 3948).
        self.natt = port == 4500 if natt is None else natt

    def ask(self, spi: bytes, message: bytes) -> bytes:
        s = socket.socket(self.family, socket.SOCK_DGRAM)
        s.settimeout(self.timeout)
        try:
            s.connect(self.addr)
            for _ in range(self.tries):
                self.res.packets += 1
                try:
                    s.send((bytes(4) if self.natt else b"") + message)
                    while True:
                        got = s.recv(65535)
                        if self.natt and got[:4] == bytes(4):
                            got = got[4:]
                        if got[:8] == spi and len(got) >= 28:
                            return got
                except socket.timeout:
                    continue
                except ConnectionError as exc:
                    raise ProbeError(f"Nothing listens on UDP port {self.res.port} ({exc}).", "network") from exc
            raise _Silent()
        finally:
            s.close()

    # ── IKEv2 ────────────────────────────────────────────────────────────────
    def offer(self, groups: Sequence[int], aead=None, cbc=None, prfs=None, integ=None, addke: Sequence[int] = ()):
        """("group", n) when the gateway takes the offer, None when it refuses. _Silent when it does not answer."""
        aead = list(_AEAD) if aead is None else aead
        cbc = list(_CBC) if cbc is None else cbc
        prfs = list(_PRF) if prfs is None else prfs
        integ = list(_INTEG) if integ is None else integ
        tail = [(2, p, 0) for p in prfs], [(4, g, 0) for g in groups] + [(6, k, 0) for k in addke]
        sets = []
        if aead:
            sets.append([(1, i, n) for i, n in aead] + tail[0] + tail[1])
        if cbc and integ:
            sets.append([(1, i, n) for i, n in cbc] + tail[0] + [(3, i, 0) for i in integ] + tail[1])
        sa = b"".join(_proposal(i == len(sets) - 1, i + 1, rows) for i, rows in enumerate(sets))
        wrong = 1 if 1 not in groups else 2
        cookie = b""
        for _ in range(3):
            spi = os.urandom(8)
            ke = struct.pack("!HH", wrong, 0) + b"\x01" + os.urandom(GROUPS[wrong][1] - 1)
            body = _payload(34, sa) + _payload(40, ke) + _payload(41 if addke else 0, os.urandom(32))
            if addke:                                            # INTERMEDIATE_EXCHANGE_SUPPORTED (RFC 9242)
                body += _payload(0, struct.pack("!BBH", 0, 0, 16438))
            first = 33
            if cookie:
                body = _payload(33, struct.pack("!BBH", 0, 0, 16390) + cookie) + body
                first = 41
            head = spi + bytes(8) + struct.pack("!BBBBII", first, 0x20, 34, 0x08, 0, 28 + len(body))
            got = self.ask(spi, head + body)
            if got[17] >> 4 != 2:
                return None
            for kind, data in _chain(got[16], got[28:]):
                if kind == 43 and data not in (b"",):
                    self._vendor(data)
                if kind == 33:
                    return "group", wrong
                if kind != 41 or len(data) < 4:
                    continue
                code = struct.unpack("!H", data[2:4])[0]
                extra = data[4 + data[1]:]
                if code == 16390:                                # COOKIE: the same question again, with it
                    cookie = extra
                    break
                if code == 17:                                   # INVALID_KE_PAYLOAD
                    return "group", struct.unpack("!H", extra[:2])[0] if len(extra) >= 2 else 0
                if code < 16384:
                    return None
            else:
                return None
        return None

    def _vendor(self, data: bytes) -> None:
        text = data.decode("latin-1")
        if len(text) >= 5 and all(32 <= ord(c) < 127 for c in text) and text not in self.res.vendor:
            self.res.vendor.append(text)

    def groups_of(self, addke: Sequence[int] = ()) -> List[int]:
        """The groups the gateway takes, in its own order, by taking away each one it picks."""
        left, found = [g for g in GROUPS if g != 1], []
        while left:
            got = self.offer(left, addke=addke)
            if got is None or got[1] not in left:
                break
            found.append(got[1])
            left.remove(got[1])
        if not addke and self.offer([1]):                        # last and alone: the others are offered with its share
            found.append(1)
        return found

    def v2(self, say) -> bool:
        r = self.res
        plain = self.groups_of()
        say(35, "IKEv2 post-quantum key exchange")
        mixed = self.groups_of(list(ML_KEM))                     # a gateway may want both, and refuse a plain group
        if not plain and not mixed:
            return False
        r.versions.append("IKEv2")
        r.groups = [GROUPS[g][0] for g in plain]
        kems = [k for k in ML_KEM if mixed and self.offer(mixed, addke=[k])]
        r.ml_kem = [ML_KEM[k] for k in kems]
        r.hybrid = [f"{GROUPS[g][0]} + {ML_KEM[k]}" for g in mixed for k in kems if self.offer([g], addke=[k])]
        ways = ([(plain, [])] if plain else []) + ([(mixed, kems)] if kems else [])

        def takes(**one) -> bool:
            """A gateway's proposals are complete sets: a cipher may only be taken together with one group."""
            return any(self.offer(groups, addke=ke, **one) for groups, ke in ways)

        say(55, "IKEv2 ciphers")
        r.ciphers = [name for key, name in _AEAD.items() if takes(aead=[key], cbc=[])]
        r.ciphers += [name for key, name in _CBC.items() if takes(aead=[], cbc=[key])]
        r.prfs = [name for key, name in _PRF.items() if takes(prfs=[key])]
        if any(c in _CBC.values() for c in r.ciphers):
            r.integrity = [name for key, name in _INTEG.items() if takes(aead=[], integ=[key])]
        return True

    # ── IKEv1 ────────────────────────────────────────────────────────────────
    def offer1(self, groups: Sequence[int]) -> Optional[Dict[str, object]]:
        def tv(kind, value):
            return struct.pack("!HH", 0x8000 | kind, value)
        rows = []
        for g in groups:
            for enc, bits in _V1_CIPHERS:
                for h in (4, 2, 1):
                    for auth in (1, 3):
                        rows.append(tv(1, enc) + tv(2, h) + tv(3, auth) + tv(4, g) + tv(11, 1) + tv(12, 28800)
                                    + (tv(14, bits) if bits else b""))
        body = b"".join(struct.pack("!BBHBBH", 0 if i == len(rows) - 1 else 3, 0, 8 + len(a), i + 1, 1, 0) + a
                        for i, a in enumerate(rows))
        prop = struct.pack("!BBHBBBB", 0, 0, 8 + len(body), 1, 1, 0, len(rows)) + body
        sa = _payload(0, struct.pack("!II", 1, 1) + prop)
        spi = os.urandom(8)
        got = self.ask(spi, spi + bytes(8) + struct.pack("!BBBBII", 1, 0x10, 2, 0, 0, 28 + len(sa)) + sa)
        if got[17] >> 4 != 1:
            return None
        for kind, data in _chain(got[16], got[28:]):
            if kind != 1 or len(data) < 24:
                continue
            attrs, i = {}, 8 + 8 + 8
            while i + 4 <= len(data):
                k, v = struct.unpack("!HH", data[i:i + 4])
                i += 4
                if k & 0x8000:
                    attrs[k & 0x7FFF] = v
                else:
                    i += v
            return attrs
        return None

    def v1(self) -> bool:
        r = self.res
        # 30 transforms per group: two groups fit in one packet that is not fragmented.
        pools = [[14, 19], [5, 2], [20, 15], [1, 16]]
        seen, answered = 0, False
        for pool in pools:
            left = list(pool)
            while left and seen < 3:
                try:
                    got = self.offer1(left)
                except _Silent:
                    if not answered:
                        raise
                    r.notes.append("The gateway stopped answering IKEv1 part way: it may accept more than is listed.")
                    r.versions.append("IKEv1")
                    return True
                if not got or got.get(4) not in left:
                    break
                answered, seen = True, seen + 1
                left.remove(got[4])
                r.v1.append({"cipher": _V1_CIPHERS.get((got.get(1), got.get(14, 0)), f"cipher {got.get(1)}"),
                             "hash": _V1_HASHES.get(got.get(2), f"hash {got.get(2)}"),
                             "auth": _V1_AUTH.get(got.get(3), f"method {got.get(3)}"),
                             "group": GROUPS.get(got[4], (f"DH group {got[4]}", 0))[0]})
        if r.v1:
            r.versions.append("IKEv1")
        if seen == 3:
            r.notes.append("IKEv1 was asked for three proposals only: the gateway may accept more than is listed.")
        return bool(r.v1)


def answers(host: str, port: int = 500, timeout: float = 2.0, tries: int = 1) -> str:
    """"IKEv2" or "IKEv1" when a VPN gateway answers here (a refusal is an answer), "" when nothing does."""
    try:
        p = _Probe(host, port, timeout, tries=tries)
        for name, ask in (("IKEv2", lambda: p.offer([g for g in GROUPS if g != 1])), ("IKEv1", lambda: p.offer1([14, 2]))):
            try:
                ask()
                return name
            except _Silent:
                continue
    except (ProbeError, OSError, struct.error):
        pass
    return ""


def probe(host: str, port: int = 500, timeout: float = TIMEOUT, progress=None, natt: Optional[bool] = None) -> IkeResult:
    """What a VPN gateway accepts in IKEv2 and IKEv1. ProbeError when it does not answer."""
    say = progress or (lambda pct, step: None)
    p = _Probe(host, port, timeout, natt)
    say(10, "IKEv2 key exchange groups")
    silent = 0
    try:
        p.v2(say)
    except _Silent:
        silent += 1
        if p.res.groups:
            p.res.notes.append("The gateway stopped answering part way: it may accept more than is listed.")
    say(85, "IKEv1")
    try:
        p.v1()
    except _Silent:
        silent += 1
    if not p.res.versions:
        if silent == 2 or not p.res.packets:
            raise ProbeError(f"No answer on UDP port {port}. A VPN gateway that only knows its own partners stays silent "
                             "to others, a firewall may be dropping the packets, and a gateway that was just "
                             "tested can ignore this address for half a minute.", "network")
        p.res.notes.append("The gateway answered but accepted none of the usual proposals: it may be set to its own "
                           "partners' addresses only.")
    return p.res
