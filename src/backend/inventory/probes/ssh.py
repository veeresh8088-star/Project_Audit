"""What an SSH service offers, seen from outside: no login is tried.

An SSH server names every algorithm it takes in its first packet (RFC 4253, 7.1). That packet does not say
how long its host keys are or which Diffie-Hellman group it hands out, so a key exchange is started once per
host-key type and stopped as soon as the server has shown its key. Nobody is signed in and nothing is run.
"""
import base64
import hashlib
import os
import socket
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from src.backend.inventory.probes.tls import TIMEOUT, ProbeError

_IDENT = b"SSH-2.0-PQCAudit_1.0"

# Key exchanges this probe can start, the first one both sides know is used to see the host key.
_STARTABLE = ["curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384",
              "ecdh-sha2-nistp521", "diffie-hellman-group14-sha256", "diffie-hellman-group14-sha1",
              "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512", "diffie-hellman-group1-sha1",
              "mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384",
              "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
              "diffie-hellman-group-exchange-sha256", "diffie-hellman-group-exchange-sha1"]
# One request per kind of host key; RSA keys are offered under several signature names.
_KEY_KINDS = {
    "RSA": ("rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"),
    "ECDSA P-256": ("ecdsa-sha2-nistp256",), "ECDSA P-384": ("ecdsa-sha2-nistp384",),
    "ECDSA P-521": ("ecdsa-sha2-nistp521",),
    "Ed25519": ("ssh-ed25519",), "Ed448": ("ssh-ed448",), "DSA": ("ssh-dss",),
    "ML-DSA-44": ("ssh-mldsa-44", "ssh-mldsa44@openssh.com"), "ML-DSA-65": ("ssh-mldsa-65", "ssh-mldsa65@openssh.com"),
    "ML-DSA-87": ("ssh-mldsa-87", "ssh-mldsa87@openssh.com"),
}
_PQ_KEX = ("mlkem", "ml-kem", "sntrup761", "kyber", "frodokem")


@dataclass
class SshResult:
    host: str
    port: int
    ip: str = ""
    banner: str = ""
    kex: List[str] = field(default_factory=list)
    host_key_algorithms: List[str] = field(default_factory=list)
    ciphers: List[str] = field(default_factory=list)
    macs: List[str] = field(default_factory=list)
    compression: List[str] = field(default_factory=list)
    host_keys: List[Tuple[str, int, str]] = field(default_factory=list)   # (kind, bits, SHA256 fingerprint)
    gex_bits: List[int] = field(default_factory=list)                     # group sizes handed out, smallest first
    connections: int = 0
    notes: List[str] = field(default_factory=list)

    @property
    def software(self) -> str:
        """OpenSSH_9.9, from SSH-2.0-OpenSSH_9.9 Debian-1."""
        return self.banner.split("-", 2)[2].strip() if self.banner.count("-") >= 2 else ""

    @property
    def post_quantum(self) -> List[str]:
        return [k for k in self.kex if any(w in k.lower() for w in _PQ_KEX)]


def _s(b: bytes) -> bytes:
    return struct.pack("!I", len(b)) + b


def _mpint(n: int) -> bytes:
    return _s(n.to_bytes(n.bit_length() // 8 + 1, "big")) if n else _s(b"")


class _Conn:
    def __init__(self, host: str, port: int, timeout: float):
        try:
            self.sock = socket.create_connection((host, port), timeout=timeout)
        except OSError as exc:
            raise ProbeError(f"No connection to {host}:{port}: {exc}", "network") from exc
        self.sock.settimeout(timeout)
        self.ip = self.sock.getpeername()[0]
        self.banner = b""

    def _recv(self, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            try:
                chunk = self.sock.recv(n - len(buf))
            except OSError as exc:
                raise ProbeError(f"The SSH service stopped answering ({exc}).", "not-ssh", self.banner) from exc
            if not chunk:
                if not self.banner:
                    # OpenSSH 9.8 and later turns away an address that opened many connections without signing in.
                    raise ProbeError("The service closed the connection before naming itself. An SSH service does this "
                                     "to an address it is limiting, for a minute or more.", "limited")
                raise ProbeError("The SSH service closed the connection.", "not-ssh", self.banner)
            buf += chunk
        return buf

    def hello(self) -> str:
        """The server's identification line; a server may say other things before it (RFC 4253, 4.2)."""
        self.sock.sendall(_IDENT + b"\r\n")
        for _ in range(50):
            line = b""
            while not line.endswith(b"\n") and len(line) < 1024:
                line += self._recv(1)
                if len(line) == 4 and not line.startswith(b"SSH-") and not line.isascii():
                    raise ProbeError("The service answered, but not in SSH.", "not-ssh", line)
            self.banner = self.banner or line
            if line.startswith(b"SSH-"):
                return line.strip().decode("latin-1")
        raise ProbeError("The service answered, but not in SSH.", "not-ssh", self.banner)

    def packet(self) -> bytes:
        head = self._recv(5)
        length, pad = struct.unpack("!IB", head)
        if length < 2 or length > 262144:
            raise ProbeError("The service answered, but not in SSH.", "not-ssh", self.banner)
        return self._recv(length - 1)[:length - 1 - pad]

    def message(self, *kinds: int) -> Optional[bytes]:
        """The next message of one of these kinds; None when the server ends the talk instead."""
        for _ in range(20):
            p = self.packet()
            if p[:1] and p[0] in kinds:
                return p
            if p[:1] == b"\x01":                                 # SSH_MSG_DISCONNECT
                return None
        return None

    def send(self, payload: bytes) -> None:
        pad = 8 - (len(payload) + 5) % 8
        pad += 8 if pad < 4 else 0
        self.sock.sendall(struct.pack("!IB", len(payload) + pad + 1, pad) + payload + bytes(pad))

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def _name_lists(p: bytes) -> List[List[str]]:
    i, out = 17, []
    for _ in range(10):
        n = struct.unpack("!I", p[i:i + 4])[0]
        out.append([x for x in p[i + 4:i + 4 + n].decode("ascii", "replace").split(",") if x])
        i += 4 + n
    return out


def _kexinit(kex: str, host_key: str, server: List[List[str]]) -> bytes:
    """Our side of the negotiation: one key exchange, one host-key type, and whatever else the server takes."""
    lists = [[kex], [host_key], server[2], server[3], server[4], server[5], server[6], server[7], [], []]
    return b"\x14" + os.urandom(16) + b"".join(_s(",".join(x).encode()) for x in lists) + b"\x00" + bytes(4)


def _share(kex: str) -> Optional[bytes]:
    """A public value the server accepts for this key exchange, or None for the two-step group exchange."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, x25519

    def point(curve):
        return ec.generate_private_key(curve).public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)

    def x():
        return x25519.X25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    if kex.startswith("curve25519"):
        return _s(x())
    if kex.startswith("ecdh-sha2-nistp"):
        return _s(point({"256": ec.SECP256R1(), "384": ec.SECP384R1(), "521": ec.SECP521R1()}[kex[-3:]]))
    if "group-exchange" in kex:
        return None
    if kex.startswith("diffie-hellman-group"):
        return _mpint(int.from_bytes(os.urandom(120), "big") | 1)
    if kex.startswith("mlkem"):
        from cryptography.hazmat.primitives.asymmetric import mlkem
        size = 1024 if "1024" in kex else 768
        ek = getattr(mlkem, f"MLKEM{size}PrivateKey").generate().public_key().public_bytes_raw()
        return _s(ek + (x() if "x25519" in kex else point(ec.SECP256R1() if size == 768 else ec.SECP384R1())))
    if kex.startswith("sntrup761"):
        # Any 1158 bytes whose coefficients are in range encode a key; all zero is one. The answer is not used.
        return _s(bytes(1158) + x())
    return None


def _key_facts(blob: bytes) -> Tuple[str, int]:
    """(kind, bits) of a host key as it travels on the wire (RFC 4253, 6.6)."""
    def take(i):
        n = struct.unpack("!I", blob[i:i + 4])[0]
        return blob[i + 4:i + 4 + n], i + 4 + n
    name, i = take(0)
    name = name.decode("ascii", "replace")
    if name == "ssh-rsa":
        _e, i = take(i)
        n, i = take(i)
        return "RSA", int.from_bytes(n, "big").bit_length()
    if name == "ssh-dss":
        p, i = take(i)
        return "DSA", int.from_bytes(p, "big").bit_length()
    if name.startswith("ecdsa-sha2-nistp"):
        return "ECDSA P-" + name[-3:], int(name[-3:])
    if name == "ssh-ed25519":
        return "Ed25519", 256
    if name == "ssh-ed448":
        return "Ed448", 448
    for size in ("44", "65", "87"):
        if "mldsa" in name and size in name:
            return "ML-DSA-" + size, 0
    return name, 0


def _start(host, port, timeout, res: SshResult, server, kex: str, host_key: str) -> Optional[bytes]:
    """The server's host key blob, for one key exchange and one host-key type."""
    c = _Conn(host, port, timeout)
    res.connections += 1
    try:
        c.hello()
        c.packet()
        c.send(_kexinit(kex, host_key, server))
        share = _share(kex)
        if share is None:
            c.send(b"\x22" + struct.pack("!III", 2048, 3072, 8192))
            if c.message(31) is None:
                return None
            c.send(b"\x20" + _mpint(int.from_bytes(os.urandom(120), "big") | 1))
            reply = c.message(33)
        else:
            c.send(b"\x1e" + share)
            reply = c.message(31)
        if reply is None:
            return None
        n = struct.unpack("!I", reply[1:5])[0]
        return reply[5:5 + n]
    except (ProbeError, OSError, struct.error):
        return None
    finally:
        c.close()


def _gex(host, port, timeout, res: SshResult, server, kex: str, host_key: str, want: int) -> int:
    """The size in bits of the group the server hands out when a client asks for `want` bits; 0 when refused."""
    c = _Conn(host, port, timeout)
    res.connections += 1
    try:
        c.hello()
        c.packet()
        c.send(_kexinit(kex, host_key, server))
        c.send(b"\x22" + struct.pack("!III", min(want, 1024), want, want if want < 2048 else 8192))
        reply = c.message(31)
        if reply is None:
            return 0
        n = struct.unpack("!I", reply[1:5])[0]
        return int.from_bytes(reply[5:5 + n], "big").bit_length()
    except (ProbeError, OSError, struct.error):
        return 0
    finally:
        c.close()


def probe(host: str, port: int = 22, timeout: float = TIMEOUT, progress=None) -> SshResult:
    """Everything an SSH service offers. ProbeError when there is no connection or it does not speak SSH 2."""
    say = progress or (lambda pct, step: None)
    res = SshResult(host=host, port=port)
    c = _Conn(host, port, timeout)
    res.connections, res.ip = 1, c.ip
    say(10, "SSH algorithms")
    try:
        res.banner = c.hello()
        if not res.banner.startswith(("SSH-2.0", "SSH-1.99")):
            raise ProbeError(f"The service only speaks SSH version 1 ({res.banner}).", "ssh1", res.banner.encode("latin-1"))
        if res.banner.startswith("SSH-1.99"):
            res.notes.append("The service also accepts SSH version 1, which has no safe algorithm.")
        server = _name_lists(c.packet())
    except struct.error as exc:
        raise ProbeError("The service answered, but not in SSH.", "not-ssh", c.banner) from exc
    finally:
        c.close()
    # Not algorithms: markers for extensions and the strict key exchange.
    res.kex = [k for k in server[0] if not k.startswith(("ext-info-", "kex-strict-"))]
    res.host_key_algorithms = server[1]
    res.ciphers = list(dict.fromkeys(server[2] + server[3]))
    res.macs = list(dict.fromkeys(server[4] + server[5]))
    res.compression = [x for x in dict.fromkeys(server[6] + server[7]) if x != "none"]

    kex = next((k for k in _STARTABLE if k in res.kex), "")
    say(40, "SSH host keys")
    if kex:
        for _kind, names in _KEY_KINDS.items():
            name = next((n for n in names if n in res.host_key_algorithms), "")
            if not name:
                continue
            blob = _start(host, port, timeout, res, server, kex, name)
            if blob is None and kex != "diffie-hellman-group14-sha256":
                again = next((k for k in _STARTABLE if k in res.kex and k != kex), "")
                blob = _start(host, port, timeout, res, server, again, name) if again else None
            if blob:
                kind, bits = _key_facts(blob)
                mark = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
                if not any(k[2] == mark for k in res.host_keys):
                    res.host_keys.append((kind, bits, mark))
            else:
                res.notes.append(f"The {name} host key could not be read; its length is not known.")
    else:
        res.notes.append("No key exchange this test can start: the host keys' lengths are not known.")
    say(75, "SSH Diffie-Hellman group size")
    gex = next((k for k in res.kex if k.startswith("diffie-hellman-group-exchange-")), "")
    host_key = next((n for names in _KEY_KINDS.values() for n in names if n in res.host_key_algorithms), "")
    if gex and host_key:
        sizes = {_gex(host, port, timeout, res, server, gex, host_key, want) for want in (1024, 2048, 3072)}
        res.gex_bits = sorted(s for s in sizes if s)
    return res


def summary(res: SshResult) -> Dict[str, List[str]]:
    """The four algorithm lists under the names sshd_config gives them."""
    return {"KexAlgorithms": res.kex, "HostKeyAlgorithms": res.host_key_algorithms, "Ciphers": res.ciphers, "MACs": res.macs}
