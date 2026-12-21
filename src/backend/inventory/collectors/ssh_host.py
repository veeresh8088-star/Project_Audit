"""A server or device read over SSH with a read-only login. Nothing is changed on it.

Linux / Unix (servers, web and application servers, appliances with a shell):
  - the SSH server's settings (sshd -T when the account may run it, else
    sshd_config and its includes), the system crypto policy, openssl.cnf
  - web servers' TLS settings (nginx, Apache) and the config path the auditor gave
  - certificates under the usual folders; for a private key, only its public half
    (openssl pkey -pubout runs on the server: the private key never leaves it)
  - the SSH host keys' public halves; crypto library and Java versions
Network devices (firewall, router, switch, load balancer, VPN gateway ...):
  - the vendor's read-only "show" commands for its running configuration, SSH,
    IKE/IPSec and certificates, picked by the vendor the auditor named

Every file is judged whole by the PQC scanner, exactly as the same file uploaded
would be. Commands are fixed here: nothing typed by a user is run.
"""
import re
import shlex
import socket
from typing import Callable, Dict, List, Optional, Tuple

from src.backend.inventory import records as rec
from src.backend.inventory.records import Doc, Item
from .base import Collected, CollectorError, header, reach

# What a login adds to what the network shows (collectors/reader.py says it when none is given).
LOGIN_ADDS = "its configuration files (SSH, TLS, crypto policy), certificates, public keys and crypto library versions"

CMD_TIMEOUT = 20
MAX_FILE = 256 * 1024
MAX_CERTS = 150

DEVICE_TYPES = {"firewall", "router", "switch", "load_balancer", "vpn_gateway", "waf", "wireless_controller",
                "other_network", "nas", "san", "backup", "other_storage"}

# vendor -> the read-only commands that print its crypto settings
_DEVICE_COMMANDS: Dict[str, List[str]] = {
    "cisco": ["terminal length 0", "show running-config", "show ip ssh", "show crypto isakmp policy",
              "show crypto ikev2 proposal", "show crypto ipsec transform-set", "show crypto pki certificates"],
    "fortios": ["show full-configuration system global", "show vpn ipsec phase1-interface",
                "show vpn ipsec phase2-interface", "show vpn ssl settings", "get vpn certificate local"],
    "panos": ["set cli pager off", "show config running"],
    "junos": ["show configuration | display set | no-more"],
    "f5": ["tmsh -q list ltm profile client-ssl all-properties", "tmsh -q list ltm profile server-ssl",
           "tmsh -q list sys httpd ssl-ciphersuite ssl-protocol", "tmsh -q list sys sshd include"],
}

_UNIX_FILES = ["/etc/ssh/sshd_config", "/etc/crypto-policies/config", "/etc/ssl/openssl.cnf", "/etc/pki/tls/openssl.cnf",
               "/usr/lib/ssl/openssl.cnf", "/etc/nginx/nginx.conf", "/etc/apache2/mods-enabled/ssl.conf",
               "/etc/httpd/conf.d/ssl.conf", "/etc/ssh/ssh_config"]
_CERT_DIRS = "/etc/ssl /etc/pki /etc/nginx /etc/apache2 /etc/httpd /etc/letsencrypt/live /opt /usr/local/etc"
_CERT_FIND = (f"find {_CERT_DIRS} -maxdepth 5 -type f \\( -name '*.crt' -o -name '*.pem' -o -name '*.cer' "
              f"-o -name '*.key' \\) -size -64k 2>/dev/null | grep -v -E '/(certs/ca-certificates|ca-bundle|"
              f"ca-certificates|mozilla|trust-source|share/ca-certificates)' | head -{MAX_CERTS}")
_LIBS = ("(openssl version 2>/dev/null; ssh -V 2>&1; "
         "dpkg-query -W -f='${Package} ${Version}\\n' openssl 'libssl*' openssh-server 'libgnutls*' 'libgcrypt*' "
         "'libnss3' 'bouncycastle*' 2>/dev/null || rpm -q openssl openssl-libs openssh-server gnutls libgcrypt nss "
         "2>/dev/null || apk info -v 2>/dev/null | grep -E '^(openssl|libssl|libcrypto|openssh|gnutls)'; "
         "java -version 2>&1 | head -1) 2>/dev/null")


# ── Signing in ────────────────────────────────────────────────────────────────

def _paramiko():
    try:
        import paramiko
        return paramiko
    except ImportError as exc:                              # pragma: no cover - shipped in the image
        raise CollectorError("The SSH client (paramiko) is not installed on this appliance.") from exc


def _private_key(paramiko, secret: str):
    """The secret as a private key, or None when it is a password."""
    s = (secret or "").strip()
    if not s.startswith("-----BEGIN") and not s.startswith("PuTTY-User-Key-File"):
        return None
    import io
    for cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
        try:
            return cls.from_private_key(io.StringIO(s))
        except Exception:
            continue
    raise CollectorError("The SSH private key could not be read (or it is protected by a passphrase).", "login",
                         "Paste an OpenSSH or PEM private key without a passphrase, for a read-only account.")


def connect(asset: dict, secret: str, port: int, timeout: float = 15.0):
    paramiko = _paramiko()
    host = asset.get("host") or ""
    reach(host, port, "SSH", 22)
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())      # its key is recorded, not trusted for anything
    key = _private_key(paramiko, secret)
    try:
        client.connect(host, port=port, username=asset.get("username") or "", password=None if key else secret,
                       pkey=key, timeout=timeout, banner_timeout=timeout, auth_timeout=timeout,
                       allow_agent=False, look_for_keys=False)
    except paramiko.AuthenticationException as exc:
        raise CollectorError("The server rejected the user ID or " + ("SSH key." if key else "password."), "login",
                             "Check both. If they are right, ask the administrator whether the account may sign in "
                             "over SSH (AllowUsers, AllowGroups, a locked or expired password).") from exc
    except paramiko.SSHException as exc:
        raise CollectorError(f"The SSH sign-in failed: {exc}", "tls",
                             "Check that this port is an SSH server and that it offers an algorithm this appliance "
                             "supports.") from exc
    except (socket.timeout, OSError) as exc:
        raise CollectorError(f"The SSH connection to {host}:{port} failed: {exc}", "network",
                             "Check the host and port, and that a firewall allows this appliance through.") from exc
    return client


def run(client, command: str, timeout: int = CMD_TIMEOUT) -> Tuple[int, str]:
    """(exit status, output) of one fixed command."""
    try:
        _in, out, err = client.exec_command(command, timeout=timeout)
        data = out.read(MAX_FILE + 1)
        status = out.channel.recv_exit_status()
        if not data:
            data = err.read(4096)
        return status, data[:MAX_FILE].decode("utf-8", "replace")
    except Exception as exc:
        return -1, f"{type(exc).__name__}: {exc}"


def _vendor(asset: dict, banner: str = "") -> str:
    from .network import platform_of
    p = platform_of(asset, "ssh", banner)
    if p in _DEVICE_COMMANDS:
        return p
    d = asset.get("details") or {}
    said = " ".join(str(x or "") for x in (d.get("vendor"), d.get("model"), asset.get("type_label")))
    if re.search(r"\bf5\b|big-?ip", said, re.I):
        return "f5"
    return ""


# ── Test connection ───────────────────────────────────────────────────────────

def test_connection(asset: dict, secret: str) -> str:
    port = int(asset.get("port") or 22)
    if port in (443, 8443, 9443):                           # the form's port is the web port: SSH is on 22
        port = 22
    client = connect(asset, secret, port)
    try:
        banner = client.get_transport().remote_version or ""
        if (asset.get("type") or "") in DEVICE_TYPES and _vendor(asset, banner):
            v = _vendor(asset, banner)
            status, out = run(client, _DEVICE_COMMANDS[v][1] if v in ("cisco", "panos") else _DEVICE_COMMANDS[v][0])
            ok = status in (0, -1) and len(out.strip()) > 20 and "invalid" not in out.lower()[:200]
            return (f"Connected over SSH as {asset.get('username')} ({banner}) · "
                    + ("read access confirmed" if ok else
                       "read access LIMITED: the device did not print its configuration for this account. "
                       "Fix: give the account a read-only administrator profile."))
        status, out = run(client, "uname -sr; cat /etc/ssh/sshd_config >/dev/null 2>&1 && echo SSHD_READABLE")
        system = out.splitlines()[0] if out.strip() else "an SSH server"
        access = ("read access confirmed" if "SSHD_READABLE" in out else
                  "read access LIMITED: the account cannot read /etc/ssh/sshd_config. Fix: use an account that can "
                  "read /etc/ssh, /etc/ssl and the crypto policy (no root needed on most systems).")
        return f"Connected over SSH as {asset.get('username')} · {system} · {access}"
    finally:
        client.close()


# ── Discovery ─────────────────────────────────────────────────────────────────

def _raw_doc(stem: str, asset: dict, label: str, where: str, text: str, platform: str, category: str) -> Doc:
    name = re.sub(r"[^\w.\-]+", "_", where.strip("/"))[-60:] or "output"
    return Doc(filename=f"{stem}_{name}.conf", header=header(asset, label, f"{asset.get('host')}: {where}",
                                                             asset.get("username") or "", "PQC"),
               raw=rec.redact_secrets(text), raw_where=where,
               asset={"category": category, "platform": platform, "name": asset.get("name") or asset.get("host")})


def _unix(client, asset: dict, label: str, stem: str, category: str, out: Collected, progress) -> None:
    progress(15, "Reading the SSH server's settings")
    status, sshd = run(client, "sshd -T 2>/dev/null || /usr/sbin/sshd -T 2>/dev/null")
    if status == 0 and "kexalgorithms" in sshd.lower():
        out.docs.append(_raw_doc(stem, asset, label, "sshd -T (effective SSH settings)", sshd, "openssh", category))
        files = [f for f in _UNIX_FILES if f != "/etc/ssh/sshd_config"]
    else:
        files = list(_UNIX_FILES)
        out.notes.append("sshd -T needs root on this system: the SSH settings were read from sshd_config, so a default "
                         "that the file does not state is not shown.")
    _s, inc = run(client, "ls /etc/ssh/sshd_config.d/*.conf /etc/nginx/conf.d/*.conf /etc/nginx/http.d/*.conf "
                          "/etc/nginx/sites-enabled/* /etc/httpd/conf.d/*.conf /etc/apache2/sites-enabled/* "
                          "/etc/haproxy/haproxy.cfg /etc/postfix/main.cf /etc/dovecot/conf.d/10-ssl.conf "
                          "/opt/*/conf/server.xml /etc/tomcat*/server.xml /etc/strongswan/swanctl/conf.d/*.conf "
                          "/etc/swanctl/conf.d/*.conf /etc/ipsec.conf /etc/mysql/my.cnf /etc/my.cnf "
                          "/etc/postgresql/*/main/postgresql.conf /etc/redis/redis.conf /etc/mongod.conf "
                          "/etc/java-*/security/java.security /usr/lib/jvm/*/conf/security/java.security 2>/dev/null | head -60")
    files += [f for f in inc.split() if f.startswith("/")]
    if asset.get("path"):
        files.insert(0, asset["path"])
    progress(30, "Reading configuration files")
    platform = {"sshd": "openssh", "nginx": "nginx", "apache2": "apache", "httpd": "apache", "crypto-policies": "linux",
                "ssl": "openssl", "pki": "openssl"}
    for f in dict.fromkeys(files):
        st, text = run(client, f"cat -- {shlex.quote(f)} 2>/dev/null")
        if st != 0 or not text.strip():
            continue
        if "PRIVATE KEY-----" in text:
            out.notes.append(f"{f} holds a private key: only its public half is read (below), the file itself is not.")
            continue
        p = next((v for k, v in platform.items() if f"/{k}" in f), "linux")
        out.docs.append(_raw_doc(stem, asset, label, f, text, p, category))
    progress(55, "Reading certificates and keys")
    _keys(client, asset, label, stem, category, out)
    progress(80, "Reading crypto library versions")
    _s, libs = run(client, _LIBS)
    lines = [ln.strip() for ln in libs.splitlines() if ln.strip()][:40]
    if lines:
        doc = Doc(filename=f"{stem}_crypto_libraries.conf",
                  header=header(asset, label, f"{asset.get('host')}: installed crypto libraries", asset.get("username") or "", "PQC"),
                  asset={"category": category, "platform": "linux", "name": asset.get("name") or asset.get("host")})
        for ln in lines:
            doc.items.append(Item("related-crypto-material", f"Crypto library: {ln}", "installed packages",
                                  f"# crypto library: {ln}", comment="installed crypto library or runtime"))
        out.docs.append(doc)
        out.meta["libraries"] = lines


def _keys(client, asset: dict, label: str, stem: str, category: str, out: Collected) -> None:
    from .github import _key_items
    _s, found = run(client, _CERT_FIND)
    paths = [p for p in found.splitlines() if p.startswith("/")]
    _s, hostkeys = run(client, "ls /etc/ssh/ssh_host_*_key.pub 2>/dev/null")
    paths += [p for p in hostkeys.split() if p.startswith("/")]
    items: List[Item] = []
    unreadable = 0
    for p in paths:
        if p.endswith(".key") or p.endswith("_key"):
            # The server prints the public half; the private key is never sent here.
            st, pub = run(client, f"openssl pkey -in {shlex.quote(p)} -pubout 2>/dev/null")
            if st != 0 or "PUBLIC KEY" not in pub:
                unreadable += 1
                continue
            for it in _key_items(p, pub.encode()):
                it.what = it.what.replace("Public key:", "Private key (its public half):")
                it.comment = f"{p}: private key; its public half printed by openssl on the server, the key itself not read"
                items.append(it)
            continue
        st, text = run(client, f"cat -- {shlex.quote(p)} 2>/dev/null")
        if st != 0:
            unreadable += 1
            continue
        if "PRIVATE KEY-----" in text:
            st, pub = run(client, f"openssl pkey -in {shlex.quote(p)} -pubout 2>/dev/null")
            text = re.sub(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", "", text, flags=re.S)
            text += "\n" + (pub if st == 0 else "")
        items.extend(_key_items(p, text.encode()))
    if unreadable:
        out.notes.append(f"{unreadable} key or certificate file(s) were not readable by this account (private keys are "
                         f"usually root-only): their algorithms are not in the records.")
    if items:
        out.docs.append(Doc(filename=f"{stem}_certificates_and_keys.conf",
                            header=header(asset, label, f"{asset.get('host')}: certificates and keys",
                                          asset.get("username") or "", "PQC"),
                            items=items, asset={"category": category, "name": asset.get("name") or asset.get("host")}))


def _device(client, asset: dict, label: str, stem: str, category: str, vendor: str, out: Collected, progress) -> None:
    texts = []
    cmds = _DEVICE_COMMANDS[vendor]
    for i, cmd in enumerate(cmds):
        progress(15 + int(70 * i / max(1, len(cmds))), f"Running '{cmd}'")
        st, text = run(client, cmd, timeout=60)
        if text.strip() and not re.search(r"^\s*(%\s*)?(invalid|unknown|error)", text.strip()[:120], re.I):
            texts.append(f"! ---- {cmd} ----\n{text}")
    if not texts:
        raise CollectorError("Signed in, but the device printed none of its configuration for this account.", "access",
                             "Give the account a read-only administrator profile that may run 'show' commands.")
    out.docs.append(_raw_doc(stem, asset, label, f"{vendor} running configuration", "\n".join(texts), vendor, category))


def collect(asset: dict, secret: str, profile: str, progress) -> Collected:
    from src.backend.inventory import asset_types
    port = int(asset.get("port") or 22)
    if port in (443, 8443, 9443):
        port = 22
    out = Collected()
    progress(5, "Signing in over SSH")
    client = connect(asset, secret, port)
    try:
        banner = client.get_transport().remote_version or ""
        out.meta["ssh"] = banner
        code = asset.get("type") or ""
        category = asset_types.scan_category(code)
        stem = f"realtime_a{asset.get('id') or 0}_{rec.slug(asset.get('name') or asset.get('host'))}"
        label = asset.get("source_label") or "Server"
        vendor = _vendor(asset, banner)
        if code in DEVICE_TYPES and vendor:
            _device(client, asset, label, stem, category, vendor, out, progress)
        else:
            st, probe = run(client, "uname -s")
            if st != 0 or not probe.strip():
                if code in DEVICE_TYPES:
                    raise CollectorError(
                        "Signed in, but this device's make is not known, so its commands are not known either.",
                        "target", "Enter the vendor (Cisco, Fortinet, Palo Alto, Juniper or F5) in the asset's details.")
                raise CollectorError("Signed in, but the system did not run a shell command.", "access",
                                     "Use an account with a shell (bash or sh).")
            _unix(client, asset, label, stem, category, out, progress)
    finally:
        client.close()
    progress(100, "Done")
    return out
