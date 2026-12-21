"""What any asset with an address offers on the network, read without a login.

This is why every type of asset gets an answer: a firewall, a payment switch or
an appliance nobody has a reader for still speaks TLS, SSH or IPSec, and those
three say which key exchange, signatures, ciphers and certificates it uses.

  1. which of its ports answer: the one the auditor gave, and the ones this type
     of asset usually has (PORTS). Only connections, nothing is sent to a port
     that is not then read.
  2. what each one speaks: what it says first (SSH, mail, FTP, MySQL, Telnet),
     else the protocol of its port, else a TLS greeting.
  3. everything it offers (inventory/probes): TLS versions, cipher suites, key-
     exchange groups and certificates; SSH algorithms and host keys; the IKE
     proposals a VPN gateway accepts.

One evidence file per service, in words the PQC scanner reads (its verdicts are
the same as for an uploaded configuration or scan). Nothing is changed on the
asset, nobody is signed in, and no handshake is completed with data in it.
"""
import ipaddress
import re
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from src.backend.inventory import records as rec
from src.backend.inventory.probes import ike, ssh, tls
from src.backend.inventory.probes.tls import ProbeError
from src.backend.inventory.records import Doc, Item
from .base import Collected, CollectorError, header, reach

CONNECT_TIMEOUT = 3.0
WORKERS = 4

# ── Ports ─────────────────────────────────────────────────────────────────────
# What a type of asset usually answers on, besides the port the auditor gives.
_ADMIN = (443, 22, 8443, 23)
_SSL_VPN = (10443, 4443)
_HOST = (22, 443, 8443, 3389, 5986, 636, 25, 465, 587, 993, 995, 990, 21, 23, 5061, 5671, 6514, 8883, 9443)
PORTS: Dict[str, Tuple[int, ...]] = {
    "oracle": (1521, 2484), "redis": (6379, 6380), "db2": (50000, 50001), "cassandra": (9042, 9142),
    "elasticsearch": (9200, 9300),
    "web_server": (443, 8443), "app_server": (8443, 443, 9443, 7002, 8181), "api_gateway": (443, 8443),
    "mail_server": (25, 465, 587, 993, 995, 143, 110), "other_web": (443, 8443),
    "firewall": _ADMIN + _SSL_VPN, "router": _ADMIN, "switch": _ADMIN, "load_balancer": _ADMIN, "vpn_gateway": _ADMIN + _SSL_VPN,
    "waf": _ADMIN, "wireless_controller": _ADMIN, "other_network": _ADMIN,
    "hsm": (5696, 1792, 443, 22), "kms": (443, 5696), "pki_ca": (443, 636, 8443, 389), "secrets_vault": (8200, 443),
    "other_crypto": (443, 5696, 636),
    "linux_server": _HOST, "windows_server": (5986, 3389, 443, 636, 1433, 22), "mainframe": (992, 443, 990, 22, 23, 21),
    "hypervisor": (443, 22, 5986, 8006, 5480, 3389), "other_server": _HOST,
    "nas": (443, 22, 8443, 5001, 9443), "san": (443, 22, 8443, 9443), "object_storage": (443, 9000, 8443),
    "backup": (443, 22, 8443, 9443, 3389), "other_storage": (443, 22, 8443, 9443),
    "kubernetes": (6443, 443, 10250, 2379), "container_registry": (443, 5000), "other_container": (443, 2376, 6443, 22),
    "other_db": (1433, 1521, 2484, 3306, 5432, 6379, 6380, 9042, 9200, 27017, 30015, 50000, 50001, 5000, 443),
    "web_app": (443,), "api": (443,), "mobile_backend": (443,), "payment_system": (443, 8443),
    "middleware": (9093, 5671, 8883, 1414, 61617, 443, 9443), "directory": (636, 389, 3269, 443),
    "cicd": (443, 8443, 22), "saas": (443,), "external_link": (443, 22), "other_app": (443, 8443),
    "laptop": (22, 3389, 5986, 443), "other_endpoint": (443, 22, 3389), "other": _HOST,
}
# These answer on one address for many uses, so their usual ports are tested whatever port was given. For a
# database or a web service the port given is the asset: its neighbours are looked at only when it is the usual one.
MANY_SERVICES = {"firewall", "router", "switch", "load_balancer", "vpn_gateway", "waf", "wireless_controller", "other_network",
                 "linux_server", "windows_server", "mainframe", "hypervisor", "other_server", "nas", "san", "backup",
                 "other_storage", "hsm", "other_container", "laptop", "other_endpoint", "directory", "mail_server"}
IPSEC_TYPES = {"firewall", "router", "vpn_gateway", "load_balancer", "other_network", "external_link"}
IKE_PORTS = (500, 4500)

# A type whose port speaks its own protocol before TLS.
STARTTLS_BY_TYPE = {"postgresql": "postgres", "mysql": "mysql", "mariadb": "mysql", "mssql": "mssql", "directory": "ldap"}
# These answer either in TLS or in plain text: a port that took the connection and refused TLS sends everything open.
_PLAIN_WITHOUT_TLS = {"mongodb": "MongoDB", "redis": "Redis", "cassandra": "Cassandra", "elasticsearch": "Elasticsearch",
                      "db2": "Db2", "mysql": "MySQL", "mariadb": "MariaDB", "postgresql": "PostgreSQL", "mssql": "SQL Server"}
# Ports that speak TLS from the first byte: no need to wait for them to say something.
_TLS_FIRST = {443, 8443, 9443, 10443, 4443, 465, 636, 3269, 993, 995, 990, 992, 2376, 2379, 2484, 5061, 5671, 5696, 5986,
              6443, 6514, 8006, 8200, 8883, 9093, 10250, 1792}

_WINRM_HTTP = {5985, 47001}

_SSL2_NAMES = {"SSL_CK_RC4_128_WITH_MD5": "RC4-MD5", "SSL_CK_RC4_128_EXPORT40_WITH_MD5": "EXP-RC4-MD5",
               "SSL_CK_RC2_128_CBC_WITH_MD5": "RC2-CBC-MD5", "SSL_CK_RC2_128_CBC_EXPORT40_WITH_MD5": "EXP-RC2-CBC-MD5",
               "SSL_CK_IDEA_128_CBC_WITH_MD5": "IDEA-CBC-MD5", "SSL_CK_DES_64_CBC_WITH_MD5": "DES-CBC-MD5",
               "SSL_CK_DES_192_EDE3_CBC_WITH_MD5": "DES-CBC3-MD5"}


# ── Where the asset is ────────────────────────────────────────────────────────
_URL_PORTS = {"https": 443, "http": 80, "ssh": 22, "git": 9418, "svn": 3690, "svn+ssh": 22, "ldaps": 636, "ldap": 389,
              "rediss": 6380, "redis": 6379, "amqps": 5671, "mqtts": 8883, "ftps": 990, "sftp": 22, "kmip": 5696}


def address(asset: dict) -> Tuple[str, Optional[int]]:
    """(host, port) from the host field, or from the address the asset has instead. Port None: none was given."""
    host = str(asset.get("host") or "").strip()
    port = int(asset.get("port") or 0) or None
    if not host:
        url = str(asset.get("url") or "").strip()
        m = re.match(r"^[\w.\-]+@([\w.\-]+):(?!//)", url)         # git@host:team/repo
        if m:
            return m.group(1), port or 22
        if url and "://" not in url:
            url = "https://" + url
        try:
            parts = urlsplit(url)
            host = parts.hostname or ""
            port = port or parts.port or _URL_PORTS.get(parts.scheme.lower())
        except ValueError:
            host = ""
    return host.strip("[]"), port


def exposure_of(asset: dict, ip: str = "") -> str:
    """"external" / "internal" as the auditor said; a public address is external; otherwise it is not known."""
    said = str((asset.get("details") or {}).get("exposure") or "").strip().lower()
    if said.startswith(("internet", "external", "public")):
        return "external"
    if said.startswith(("internal", "private")):
        return "internal"
    try:
        return "external" if ip and ipaddress.ip_address(ip).is_global else "unknown"
    except ValueError:
        return "unknown"


_VENDORS = [
    (r"fortin|fortigate|fortios", "fortios"), (r"palo\s*alto|pan-?os", "panos"),
    (r"\bcisco\b|\basav?\b|\bios[- ]?x[er]\b|firepower|catalyst|\bisr\b|nexus", "cisco"), (r"juniper|junos|\bsrx\b", "junos"),
    (r"\bf5\b|big-?ip", "f5"), (r"haproxy", "haproxy"), (r"nginx", "nginx"), (r"kafka", "kafka"),
    (r"strongswan|libreswan", "strongswan"), (r"\biis\b|windows|microsoft|exchange|\badfs\b|hyper-?v", "windows"),
    (r"tomcat|weblogic|jboss|wildfly|jetty|websphere|spring|glassfish", "java"), (r"\bapache\b|httpd", "apache"),
]
_TYPE_PLATFORM = {"postgresql": "postgresql", "mysql": "mysql", "mariadb": "mysql", "mongodb": "mongodb", "redis": "redis",
                  "oracle": "oracle", "cassandra": "cassandra", "elasticsearch": "elasticsearch", "kubernetes": "k8s",
                  "windows_server": "windows"}


def platform_of(asset: dict, kind: str, banner: str = "", host: str = "") -> str:
    """The product whose settings the advice should name; a neutral word when it is not known."""
    d = asset.get("details") or {}
    said = " ".join(str(x or "") for x in (d.get("vendor"), d.get("model"), d.get("version"), asset.get("type_label")))
    vendor = next((p for rx, p in _VENDORS if re.search(rx, said, re.I)), "")
    if kind == "ssh":
        return "openssh" if "openssh" in banner.lower() else (vendor if vendor in ("cisco", "fortios", "panos", "junos") else "ssh")
    if kind == "ipsec":
        return vendor if vendor in ("cisco", "fortios", "panos", "junos", "strongswan") else "ipsec"
    if host.lower().endswith(".elb.amazonaws.com"):
        return "aws-elb"
    return vendor or _TYPE_PLATFORM.get(asset.get("type") or "", "tls")


# ── What a port speaks ────────────────────────────────────────────────────────

@dataclass
class Found:
    port: int
    state: str = "open"            # open | closed | silent | unreachable
    kind: str = ""                 # "ssh", "telnet", "vnc" when it named itself, else ""
    starttls: Optional[str] = None
    banner: str = ""
    ip: str = ""
    error: str = ""


def _printable(data: bytes, limit: int = 90) -> str:
    return "".join(c for c in data.decode("latin-1").split("\n")[0] if 32 <= ord(c) < 127)[:limit].strip()


def look(host: str, port: int, code: str = "", own: bool = False, timeout: float = CONNECT_TIMEOUT) -> Found:
    """Whether a port answers, and what it says first."""
    f = Found(port)
    try:
        s = socket.create_connection((host, port), timeout=timeout)
    except ConnectionRefusedError as exc:
        f.state, f.error = "closed", str(exc)
        return f
    except (socket.timeout, TimeoutError) as exc:
        f.state, f.error = "silent", str(exc)
        return f
    except OSError as exc:
        f.state, f.error = "unreachable", str(exc)
        return f
    try:
        f.ip = s.getpeername()[0]
        f.starttls = STARTTLS_BY_TYPE.get(code) if own and port not in _TLS_FIRST else None
        if f.starttls is None:
            f.starttls = tls.STARTTLS_BY_PORT.get(port)
        if port in _TLS_FIRST:
            f.starttls = f.starttls or ""
            return f
        s.settimeout(1.5)
        try:
            said = s.recv(512)
        except OSError:
            said = b""
    finally:
        s.close()
    up = said[:400].upper()
    if said.startswith(b"SSH-"):
        f.kind, f.banner = "ssh", _printable(said)
    elif said.startswith(b"RFB "):
        f.kind, f.banner = "vnc", _printable(said)
    elif said[:1] == b"\xff" and said[1:2] in (b"\xfb", b"\xfc", b"\xfd", b"\xfe"):
        f.kind = "telnet"
    elif said[:3] == b"220":
        f.banner = _printable(said)
        f.starttls = "ftp" if port == 21 or (b"FTP" in up and b"SMTP" not in up) else "smtp"
    elif said.startswith(b"+OK"):
        f.starttls, f.banner = "pop3", _printable(said)
    elif said.startswith(b"* OK"):
        f.starttls, f.banner = "imap", _printable(said)
    elif len(said) > 5 and said[4:5] in (b"\x0a", b"\xff") and int.from_bytes(said[:3], "little") <= 400 and said[3:4] == b"\x00":
        f.starttls = "mysql"
    elif f.starttls is None and port not in (80,):
        f.starttls = ""
    return f


# ── A service as records and evidence ─────────────────────────────────────────

def _named(suite: str) -> str:
    return _SSL2_NAMES.get(suite, suite)


def _short_version(v: str) -> str:
    return v.replace("TLSv", "TLS ").replace("SSLv", "SSL ").replace("SSL 3", "SSL 3.0").replace("SSL 2", "SSL 2.0")


def tls_items(r: tls.TlsResult) -> List[Item]:
    """A TLS service: its versions, key-exchange groups, cipher suites and certificates."""
    from cryptography import x509
    how = f" after {r.starttls.upper()} STARTTLS" if r.starttls in ("smtp", "imap", "pop3", "ftp", "ldap") else (
        f" inside the {r.starttls} protocol" if r.starttls else "")
    where = f"TLS handshake, port {r.port}{how}"
    items: List[Item] = []
    refused = [_short_version(v) for v in r.refused]
    for i, v in enumerate(r.versions):
        items.append(Item(
            "protocol", f"{_short_version(v)} accepted" + (f", with {len(r.suites[v])} cipher suites" if len(r.suites.get(v, [])) > 1
                                                           else ""), where,
            "tls_versions = " + " ".join(r.versions) if i == 0 else "",
            comment=f"{where}: protocol versions accepted" + (f"; refused: {', '.join(refused)}" if refused else ""),
            judge_as=f"tls_versions = {v}"))

    groups = list(dict.fromkeys(r.groups13 + r.groups12))
    hybrid = next((g for g in groups if g in r.post_quantum), "")
    for i, g in enumerate(groups):
        there = [v for v, gs in (("TLS 1.3", r.groups13), ("TLS 1.2 and older", r.groups12)) if g in gs]
        pq = g in r.post_quantum
        items.append(Item(
            "algorithm", f"Key exchange {g} ({', '.join(there)}){' - post-quantum' if pq else ''}", where,
            "Key exchange groups: " + ", ".join(groups) if i == 0 else "",
            comment=f"{where}: key-exchange groups accepted, the service's own order first"
                    + (f" (TLS 1.2 and older: {', '.join(r.groups12)})" if r.groups12 and r.groups13 else ""),
            judge_as="Key exchange groups: " + (f"{hybrid}, {g}" if hybrid and not pq else g)))
    for bits in sorted(r.dh_bits):
        items.append(Item("algorithm", f"Key exchange Diffie-Hellman with a {bits}-bit group (TLS 1.2 and older)", where,
                          f"Diffie-Hellman {bits}-bit", comment=f"{where}: the size of the DHE group the service uses"))

    every: List[str] = []
    for v in r.versions:
        names = [_named(s) for s in r.suites.get(v, [])]
        every.extend(n for n in names if n not in every)
        if names:
            # One line each, so a finding quotes the suite it is about.
            items.append(Item("", "", where, "\n".join(f"TLS cipher suite: {n}" for n in names),
                              comment=f"{where}: {_short_version(v)} cipher suites accepted", judge_as=""))
    if every:
        items.append(Item("algorithm", "", where, "", judge_as="\n".join(f"TLS cipher suite: {n}" for n in every),
                          each="cipher suite"))

    seen = set()
    for chain in r.chains:
        for depth, der in enumerate(chain):
            if der in seen:
                continue
            seen.add(der)
            place = where + ("" if depth == 0 else ", certificate chain")
            try:
                cert = x509.load_der_x509_certificate(der)
                items.append(Item("certificate", rec.cert_what(cert), place, rec.cert_dump(cert),
                                  comment=f"{'The certificate the service presents' if depth == 0 else 'A CA certificate it sends with it'}"
                                          f", {place}: {rec.cert_names(cert)}"))
            except Exception as exc:
                items.append(Item("certificate", f"A certificate that could not be decoded ({type(exc).__name__})", place, ""))
    return items


def ssh_items(r: ssh.SshResult) -> List[Item]:
    """An SSH service: its four algorithm lists as sshd_config names them, and its host keys' sizes."""
    where = f"SSH handshake, port {r.port}"
    items: List[Item] = []
    hybrid = r.post_quantum[0] if r.post_quantum else ""
    words = {"KexAlgorithms": "SSH key exchange", "HostKeyAlgorithms": "SSH host-key signature", "Ciphers": "SSH cipher",
             "MACs": "SSH integrity (MAC)"}
    for name, algorithms in ssh.summary(r).items():
        for i, a in enumerate(algorithms):
            pq = a in r.post_quantum
            beside = f"{hybrid}," if name == "KexAlgorithms" and hybrid and not pq else ""
            items.append(Item(
                "algorithm", f"{words[name]} {a}{' - post-quantum' if pq else ''}", where,
                f"{name} {','.join(algorithms)}" if i == 0 else "",
                comment=f"{where}: what {r.software or 'the service'} offers, its own order first",
                judge_as=f"{name} {beside}{a}"))
    for kind, bits, fingerprint in r.host_keys:
        size = f" {bits}-bit" if bits and kind in ("RSA", "DSA") else ""
        items.append(Item("related-crypto-material", f"SSH host key {kind}{size} ({fingerprint[:20]}...)", where,
                          f"SSH host key: {kind}{size}", comment=f"{where}: host key {fingerprint}"))
    for bits in r.gex_bits[:1]:
        if bits < 2048:
            items.append(Item("algorithm", f"SSH group exchange hands out a {bits}-bit Diffie-Hellman group", where,
                              f"Diffie-Hellman {bits}-bit",
                              comment=f"{where}: the smallest group it gives a client that asks for one"))
    return items


_IKE_GROUP = re.compile(r"^(.+?) \(DH group (\d+)\)$")
_SWAN = {"2": "modp1024", "5": "modp1536", "14": "modp2048", "15": "modp3072", "16": "modp4096", "17": "modp6144",
         "18": "modp8192", "19": "ecp256", "20": "ecp384", "21": "ecp521", "28": "ecp256bp", "29": "ecp384bp", "30": "ecp512bp",
         "31": "x25519", "32": "x448"}


def _dh(name: str) -> str:
    """"X25519 (DH group 31)" as the scanner reads it: the number first."""
    m = _IKE_GROUP.match(name)
    return f"DH group {m.group(2)} ({m.group(1)})" if m else name


def ike_items(r: ike.IkeResult) -> List[Item]:
    """A VPN gateway: the IKEv2 and IKEv1 proposals it accepts."""
    where = f"IKE handshake, UDP port {r.port}"
    items: List[Item] = []
    for v in r.versions:
        said = f"{v} accepted" if v == "IKEv1" and r.v1 else ""
        items.append(Item("protocol", f"{v} answered", where, said, comment=f"{where}: {v}" if said else ""))
    pairs = []
    for h in r.hybrid:
        group, kem = h.rsplit(" + ", 1)
        m = _IKE_GROUP.match(group)
        token = f"{_SWAN.get(m.group(2), 'dh' + m.group(2)) if m else 'dh'}-ke1_{kem.lower().replace('-', '')}"
        pairs.append(token)
        items.append(Item("algorithm", f"IKEv2 hybrid key exchange {h} - post-quantum", where, "",
                          judge_as=f"IKEv2 key exchange: {token}"))
    line = ", ".join(pairs + [_dh(g) for g in r.groups])
    if line:
        items.append(Item("", "", where, f"IKEv2 key exchange: {line}", judge_as="",
                          comment=f"{where}: IKEv2 key exchanges accepted"
                                  + (" (x25519-ke1_mlkem768: both together, RFC 9370)" if pairs else "")))
    for g in r.groups:
        items.append(Item("algorithm", f"IKEv2 key exchange {g}" + (" without ML-KEM" if pairs else ""), where, "",
                          judge_as="IKEv2 key exchange: " + (f"{pairs[0]}, " if pairs else "") + _dh(g)))
    for word, names in (("cipher", r.ciphers), ("integrity", r.integrity), ("PRF", r.prfs)):
        if names:
            items.append(Item("", "", where, "\n".join(f"IKEv2 {word}: {n}" for n in names), judge_as="",
                              comment=f"{where}: IKEv2 {word}s accepted" if word != "integrity" else f"{where}: IKEv2 integrity accepted"))
        for n in names:
            items.append(Item("algorithm", f"IKEv2 {word} {n}", where, "", judge_as=f"IKEv2 {word}: {n}"))
    for p in r.v1:
        h = p["hash"] if p["hash"].startswith("SHA-") else f"HMAC-{p['hash']}"
        signed = "" if "pre-shared" in p["auth"] else f"\nIKEv1 authentication: {p['auth']}"
        items.append(Item(
            "algorithm", f"IKEv1 proposal {p['cipher']}, {p['hash']}, {p['auth']}, {p['group']}", where,
            f"IKEv1 key exchange: {_dh(p['group'])}\nIKEv1 cipher: {p['cipher']}\nIKEv1 integrity: {h}{signed}",
            comment=f"{where}: an IKEv1 proposal accepted as a whole (IKEv1 cannot carry ML-KEM)"))
    return items


def plain_item(product: str, port: int, why: str) -> Item:
    return Item("protocol", f"{product} on port {port} sends everything unencrypted", f"Port {port}",
                "Encryption in transit: none", comment=f"Port {port}: {why}")


# ── Testing one port in full ──────────────────────────────────────────────────

def _read_port(f: Found, host: str, asset: dict, own: bool, say) -> Tuple[List[Item], str, str, List[str]]:
    """(items, kind, banner, notes) of one open port; no items when it offers nothing the scanner judges."""
    code = asset.get("type") or ""
    if f.port in _WINRM_HTTP:
        return [], "", "", []                                   # Windows encrypts the messages themselves (Kerberos, NTLM)
    if f.kind == "telnet":
        return [plain_item("Telnet", f.port, "a Telnet service, which has no encryption")], "tls", "", []
    if f.kind == "vnc":
        return [], "", f.banner, [f"Port {f.port} is a VNC screen-sharing service; what protects it is not shown to an outsider."]
    if f.kind == "ssh":
        r = ssh.probe(host, f.port, progress=say)
        return ssh_items(r), "ssh", r.banner, [f"Port {f.port} (SSH): {n}" for n in r.notes]
    try:
        r = tls.probe(host, f.port, starttls=f.starttls or "", progress=say)
        notes = [f"Port {f.port} (TLS): {n}" for n in r.notes]
        return tls_items(r), "tls", r.server or f.banner, notes
    except ProbeError as exc:
        if exc.kind == "network":
            raise
        product = _PLAIN_WITHOUT_TLS.get(code) if own else None
        said = _printable(exc.banner)
        if f.starttls == "mssql" and exc.kind == "starttls":     # SQL Server 2022 "strict": TLS from the first byte
            try:
                r = tls.probe(host, f.port, starttls="", progress=say)
                return tls_items(r), "tls", "", [f"Port {f.port} (TLS): {n}" for n in r.notes]
            except ProbeError:
                pass
        # MongoDB answers bytes it cannot read with an HTTP reply ("... MongoDB over HTTP"): its own port keeps its name.
        if said.startswith("HTTP/") and not product:
            return [plain_item("The web service (HTTP)", f.port, f"answered a plain HTTP request ({said})")], "tls", said, []
        if exc.kind == "starttls" and f.starttls == "mysql" and "refused the connection" in str(exc):
            return [], "", "", [f"Port {f.port}: {exc} Ask the DBA to allow this appliance's address."]
        if exc.kind == "starttls" and f.starttls:
            name = product or {"smtp": "Mail (SMTP)", "imap": "Mail (IMAP)", "pop3": "Mail (POP3)", "ftp": "FTP", "ldap": "LDAP",
                               "rdp": "Remote Desktop", "postgres": "PostgreSQL", "mysql": "MySQL",
                               "mssql": "SQL Server"}.get(f.starttls, f.starttls)
            if "but it is not" in str(exc) or "did not answer as a" in str(exc):
                return [], "", "", [f"Port {f.port}: {exc}"]
            return [plain_item(name, f.port, str(exc))], "tls", f.banner, []
        if product:
            return [plain_item(product, f.port, "took the connection and agreed to no TLS version")], "tls", said, []
        if code == "oracle" and f.port == 1521:
            return [], "", "", ["Port 1521 (Oracle Net) offers no TLS. Its own network encryption can be seen only with a login."]
        return [], "", said, [f"Port {f.port} answered, but not in TLS or SSH" + (f": it says {said!r}." if said else ".")
                              + " If it carries data, check that something else encrypts it."]


def _read_ike(host: str, ports, say) -> Tuple[Optional[ike.IkeResult], str]:
    """The gateway's answer on the first of these UDP ports that gives one, else why there is none."""
    why = (f"No answer on UDP port {' or '.join(map(str, ports))}. A VPN gateway that only knows its own partners stays silent "
           f"to others, and a firewall may be dropping the packets: export its VPN configuration and upload it as evidence.")
    say(5, "asking the gateway")
    with ThreadPoolExecutor(max_workers=3) as pool:
        there = list(pool.map(lambda p: ike.answers(host, p, tries=2), ports))
    for port, answer in zip(ports, there):
        if not answer:
            continue
        try:
            r = ike.probe(host, port, progress=say)
            if r.versions:
                return r, ""
            why = " ".join(r.notes)
        except ProbeError as exc:
            why = str(exc)
    return None, why


# ── Planning what to test ─────────────────────────────────────────────────────

def plan(asset: dict) -> Tuple[str, List[int], List[int], Optional[int]]:
    """(host, TCP ports, UDP ports for IKE, the port the auditor gave) for an asset."""
    from src.backend.inventory import asset_types
    code = asset.get("type") or ""
    host, own = address(asset)
    spec = asset_types.spec(code) or {}
    usual = spec.get("default_port")
    own = own or usual
    extra = list(PORTS.get(code, ()))
    if own and code not in MANY_SERVICES and own != usual and extra and own != extra[0]:
        extra = []                                              # the port given is the asset
    tcp = list(dict.fromkeys(([own] if own and own not in IKE_PORTS else []) + extra))
    if not tcp and not own:
        tcp = list(_HOST)
    udp = list(IKE_PORTS) if code in IPSEC_TYPES or own in IKE_PORTS else []
    if own in IKE_PORTS:
        udp = [own] + [p for p in udp if p != own]
    return host, tcp, udp, own


def _look_all(host: str, tcp: List[int], code: str, own: Optional[int]) -> List[Found]:
    with ThreadPoolExecutor(max_workers=max(1, min(12, len(tcp)))) as pool:
        return list(pool.map(lambda p: look(host, p, code, p == own), tcp))


def _resolve(host: str) -> None:
    try:
        socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError) as exc:
        raise CollectorError(
            f"The server name '{host}' was not found (DNS).", "address",
            "Check the spelling of the host, or enter its IP address. If the name is right, this appliance's "
            "DNS server does not know it: add it to the appliance's DNS or hosts file.") from exc


def _nothing_answered(host: str, looked: List[Found], own: Optional[int], label: str, ike_why: str = "") -> CollectorError:
    """Why no port could be read, as the step it failed at and what to correct."""
    ports = ", ".join(str(f.port) for f in looked)
    if own and len(looked) == 1:
        try:
            reach(host, own, label, own, timeout=CONNECT_TIMEOUT)
        except CollectorError as exc:
            return exc
    if looked and all(f.state == "closed" for f in looked):
        return CollectorError(
            f"{host} is reachable, but nothing answers on the ports tested ({ports}).", "network",
            "Enter the port the service listens on, and make sure the service is running and accepts connections "
            "from this appliance.")
    return CollectorError(
        f"No answer from {host} on the ports tested ({ports})." + (f" {ike_why}" if ike_why else ""), "network",
        "A firewall is probably dropping the traffic: ask the network team to allow this appliance's IP address to reach "
        "this asset. Also check the address, and that the asset is switched on.")


# ── The two things a reader offers ────────────────────────────────────────────

def _no_address() -> CollectorError:
    return CollectorError("This asset has no address to test.", "address",
                          "Enter its host name or IP address (or its URL), or upload its configuration or a scan as evidence.")


def test(asset: dict) -> Tuple[str, List[Found]]:
    """(what answered, in one line; the ports looked at). CollectorError when nothing did."""
    code = asset.get("type") or ""
    host, tcp, udp, own = plan(asset)
    if not host:
        raise _no_address()
    _resolve(host)
    looked = _look_all(host, tcp, code, own)
    said: List[str] = []

    def one(f: Found) -> str:
        if f.kind == "ssh":
            return f"SSH on {f.port} ({f.banner.split('-', 2)[-1][:40]})"
        if f.kind == "telnet":
            return f"Telnet on {f.port} (no encryption)"
        if f.kind == "vnc":
            return f"VNC on {f.port}"
        try:
            return f"{_short_version(tls.quick(host, f.port, starttls=f.starttls or ''))} on {f.port}"
        except ProbeError as exc:
            if exc.kind == "network":
                return ""
            return f"{f.port} answers without TLS"

    opened = [f for f in looked if f.state == "open"]
    udp = _vpn_ports(code, udp, own, looked)
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        jobs = [pool.submit(one, f) for f in opened]
        vpn = pool.submit(_read_ike_quick, host, udp) if udp else None
        said = [w for w in (j.result() for j in jobs) if w]
        if vpn is not None and vpn.result():
            said.append(vpn.result())
    if not said:
        raise _nothing_answered(host, looked, own, "service")
    first = next((f for f in looked if f.port == own), None)
    miss = f" Port {own} did not answer." if first is not None and first.state != "open" and f"UDP {own}" not in said[-1] else ""
    return "Answers: " + ", ".join(said) + "." + miss, looked


def _read_ike_quick(host: str, ports) -> str:
    with ThreadPoolExecutor(max_workers=3) as pool:
        for port, answer in zip(ports, list(pool.map(lambda p: ike.answers(host, p), ports))):
            if answer:
                return f"IPSec ({answer}) on UDP {port}"
    return ""


def _vpn_ports(code: str, udp: List[int], own: Optional[int], looked: List[Found]) -> List[int]:
    """A gateway's own port that takes no TCP connection is its IKE port."""
    first = next((f for f in looked if f.port == own), None)
    return [own] + udp if code in IPSEC_TYPES and first is not None and first.state != "open" and own not in PORTS[code] else udp


def collect(asset: dict, label: str, progress) -> Collected:
    """Every service of the asset, read. CollectorError when nothing answered."""
    code = asset.get("type") or ""
    from src.backend.inventory import asset_types
    host, tcp, udp, own = plan(asset)
    if not host:
        raise _no_address()
    progress(3, f"Looking for {asset.get('name') or host} on the network")
    _resolve(host)
    looked = _look_all(host, tcp, code, own)
    opened = [f for f in looked if f.state == "open"]
    udp = _vpn_ports(code, udp, own, looked)
    out = Collected(meta={"ports": {str(f.port): f.state for f in looked}})
    if not opened and not udp:
        raise _nothing_answered(host, looked, own, label)

    share: Dict[object, int] = {f.port: 0 for f in opened}
    if udp:
        share["ike"] = 0

    def sayer(key, word):
        def say(pct, step):
            share[key] = pct
            progress(8 + int(80 * sum(share.values()) / (100 * max(1, len(share)))), f"{word}: {step}")
        return say

    results: Dict[object, tuple] = {}
    failures: List[str] = []
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        work = {pool.submit(_read_port, f, host, asset, f.port == own, sayer(f.port, f"Port {f.port}")): f for f in opened}
        vpn = pool.submit(_read_ike, host, udp, sayer("ike", "IPSec")) if udp else None
        for job in as_completed(work):
            f = work[job]
            try:
                results[f.port] = job.result()
            except ProbeError as exc:
                failures.append(f"Port {f.port}: {exc}")
            share[f.port] = 100
        gateway, ike_why = vpn.result() if vpn is not None else (None, "")

    category = asset_types.scan_category(code)
    ip = next((f.ip for f in opened if f.ip), "")
    exposure = exposure_of(asset, ip or host)
    stem = f"realtime_a{asset.get('id') or 0}_{rec.slug(asset.get('name') or host)}"
    where = f"{host}" + (f" ({ip})" if ip and ip != host else "")

    def doc(kind: str, port, items: List[Item], banner: str) -> Doc:
        about = [x for x in (f"The service calls itself: {banner}" if banner else "",) if x]
        return Doc(filename=f"{stem}_{kind}_{port}.conf",
                   header=header(asset, label, f"{where}, port {port}", "", "PQC")
                   + ["Read from the network without a login: every line below was accepted or sent by the service itself."] + about,
                   items=items,
                   asset={"category": category, "service": kind, "platform": platform_of(asset, kind, banner, host),
                          "port": port, "exposure": exposure, "name": asset.get("name") or host})

    for f in opened:
        if f.port not in results:
            continue
        items, kind, banner, notes = results[f.port]
        out.notes.extend(notes)
        if items:
            out.docs.append(doc(kind, f.port, items, banner))
    if gateway is not None:
        out.docs.append(doc("ipsec", gateway.port, ike_items(gateway), ", ".join(gateway.vendor)[:80]))
        out.notes.extend(f"IPSec: {n}" for n in gateway.notes)
    elif udp and (own in IKE_PORTS or code == "vpn_gateway"):
        out.notes.append(f"IPSec: {ike_why}")
    out.notes.extend(failures)
    first = next((f for f in looked if f.port == own), None)
    if first is not None and first.state != "open" and (out.docs or opened) and not (gateway and gateway.port == own):
        out.notes.append(f"Port {own} did not answer ({'refused' if first.state == 'closed' else 'no reply'}); the other services of "
                         f"this asset were read.")
    if not out.docs and not opened:
        raise _nothing_answered(host, looked, own, label, ike_why if own in IKE_PORTS else "")
    out.meta["tested"] = [d.filename.rsplit("_", 2)[-2] + " " + d.filename.rsplit("_", 1)[-1][:-5] for d in out.docs]
    return out
