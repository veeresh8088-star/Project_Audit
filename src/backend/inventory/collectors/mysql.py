"""MySQL and MariaDB, PQC profile: what protects connections and passwords. Read-only.

Read with any account (no privilege is needed for the server's variables):
  - the TLS settings: protocol versions, TLS 1.2 cipher list, TLS 1.3 suites,
    whether a secure connection is required, FIPS mode, the admin port's TLS
  - how passwords are hashed: the default sign-in plugin, and with SELECT on
    mysql.user, how many accounts use each plugin (mysql_native_password is SHA-1)
  - encryption at rest: block_encryption_mode, redo/undo/table encryption
  - what this appliance's own connection negotiated
The server's certificate comes from the network part (its TLS handshake).

Settings are written as my.cnf lines, so the PQC scanner reads them exactly as
it reads an uploaded my.cnf. The password never crosses the network in clear:
a server asking for it in clear without TLS is refused (see _NoClearText).
"""
import ssl
from typing import Dict, List

from src.backend.inventory import records as rec
from src.backend.inventory.records import Doc, Item
from .base import Collected, CollectorError, header, reach

LOGIN_ADDS = "the server's TLS settings, how account passwords are hashed and encryption at rest"

VARIABLES = ("have_ssl", "have_openssl", "tls_version", "ssl_cipher", "tls_ciphersuites", "require_secure_transport",
             "ssl_fips_mode", "admin_tls_version", "admin_ssl_cipher", "admin_tls_ciphersuites",
             "default_authentication_plugin", "authentication_policy", "block_encryption_mode",
             "default_table_encryption", "innodb_redo_log_encrypt", "innodb_undo_log_encrypt", "binlog_encryption",
             "innodb_encrypt_tables", "innodb_encrypt_log", "encrypt_binlog", "encrypt_tmp_files",
             "file_key_management_encryption_algorithm", "version_ssl_library", "tls_library_version", "ssl_curves")

_WHAT = {
    "have_ssl": "TLS on the server", "have_openssl": "TLS on the server",
    "tls_version": "TLS versions accepted", "ssl_cipher": "TLS 1.2 cipher list", "tls_ciphersuites": "TLS 1.3 suites",
    "require_secure_transport": "Secure connection required", "ssl_fips_mode": "FIPS mode",
    "admin_tls_version": "Admin port: TLS versions", "admin_ssl_cipher": "Admin port: TLS 1.2 ciphers",
    "admin_tls_ciphersuites": "Admin port: TLS 1.3 suites",
    "default_authentication_plugin": "Password hashing for new accounts",
    "authentication_policy": "Sign-in plugin policy for new accounts",
    "block_encryption_mode": "AES_ENCRYPT() mode", "default_table_encryption": "Tables encrypted by default",
    "innodb_redo_log_encrypt": "Redo log encrypted", "innodb_undo_log_encrypt": "Undo log encrypted",
    "binlog_encryption": "Binary log encrypted", "innodb_encrypt_tables": "Tables encrypted",
    "innodb_encrypt_log": "Redo log encrypted", "encrypt_binlog": "Binary log encrypted",
    "encrypt_tmp_files": "Temporary files encrypted",
    "file_key_management_encryption_algorithm": "At-rest encryption algorithm",
    "version_ssl_library": "TLS library", "tls_library_version": "TLS library", "ssl_curves": "TLS key-exchange curves",
}
_PROTOCOL = {"have_ssl", "have_openssl", "tls_version", "require_secure_transport", "admin_tls_version"}
_LIBRARY = {"version_ssl_library", "tls_library_version"}


class _NoClearText:
    """Sign-in plugins that send the password as it is: refused unless the connection is TLS."""

    def __init__(self, con):
        self.con = con

    def authenticate(self, pkt):
        if not getattr(self.con, "_secure", False):
            raise CollectorError(
                "The server asked for the password in clear text over a connection without TLS: it was not sent.",
                "tls", "Turn on TLS on the server (MySQL 8 does by default), or give this account a hashed sign-in "
                       "plugin (caching_sha2_password).")
        self.con.write_packet(self.con.password + b"\0")
        out = self.con._read_packet()
        out.check_error()
        return out


class _NoClearDialog(_NoClearText):
    """MariaDB's PAM "dialog": the driver answers its prompts itself, over TLS only."""

    def authenticate(self, pkt):
        if not getattr(self.con, "_secure", False):
            super().authenticate(pkt)
        raise AttributeError("let the driver run the dialog")    # pymysql then answers the prompts


def _product(asset: dict) -> str:
    return "MariaDB" if (asset.get("type") or "") == "mariadb" else "MySQL"


def _classify(exc: Exception, asset: dict) -> CollectorError:
    if isinstance(exc, CollectorError):
        return exc
    code = exc.args[0] if getattr(exc, "args", None) and isinstance(exc.args[0], int) else 0
    msg = str(exc.args[1] if len(getattr(exc, "args", ())) > 1 else exc)
    low = msg.lower()
    where = f"{asset.get('host')}:{asset.get('port') or 3306}"
    if code == 1045 or "access denied" in low:
        return CollectorError("The database rejected the user ID or password.", "login",
                              "Check both (the password is case-sensitive). If they are right, ask the DBA whether "
                              "the account exists for this appliance's address (user@'host') and is not locked.")
    if code in (1129, 1130) or "is blocked" in low or "not allowed to connect" in low:
        return CollectorError(f"The server does not accept a sign-in from this appliance's address: {msg}", "login",
                              "Ask the DBA to create the account for this appliance's address, e.g. "
                              "CREATE USER 'auditor'@'<appliance IP>' ...; a blocked host is cleared with "
                              "FLUSH HOSTS (or TRUNCATE performance_schema.host_cache).")
    if code == 3159 or "secure transport" in low:
        return CollectorError("The server requires TLS and this connection was not encrypted.", "tls",
                              "Check the server's certificate settings (ssl_cert, ssl_key).")
    if code == 2059 or "authentication plugin" in low:
        return CollectorError(f"The account's sign-in method is not supported here: {msg}", "login",
                              "Use an account with caching_sha2_password, mysql_native_password or ed25519.")
    if "timed out" in low or code == 2013:
        return CollectorError(f"{where} accepted the connection but did not finish signing in in time.", "network",
                              "Check that this port is the database's, and that no proxy is in between.")
    if code == 2003 or "can't connect" in low or "refused" in low:
        return CollectorError(f"Cannot reach {where} from the appliance: {msg}", "network",
                              "Check the host and port, and that a firewall allows this appliance through.")
    if "ssl" in low or "tls" in low:
        return CollectorError(f"The secure connection (TLS) to {where} failed: {msg}", "tls",
                              "Check the server's TLS settings and certificate.")
    return CollectorError(msg)


def _connect(asset: dict, password: str, timeout: int = 10):
    try:
        import pymysql
    except ImportError as exc:                              # pragma: no cover - shipped in the image
        raise CollectorError("The MySQL driver (PyMySQL) is not installed on this appliance.") from exc
    host, port = asset.get("host"), int(asset.get("port") or 3306)
    reach(host, port, _product(asset), 3306)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE                         # the certificate is read, not trusted for anything
    ctx.minimum_version = ssl.TLSVersion.TLSv1              # an old server is still read: its old TLS is the finding
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    try:
        return pymysql.connect(host=host, port=port, user=asset.get("username") or "", password=password or "",
                               database=None, connect_timeout=timeout, read_timeout=30, ssl=ctx,
                               auth_plugin_map={"mysql_clear_password": _NoClearText, "dialog": _NoClearDialog},
                               program_name="AISecurityAuditOps discovery (read-only)")
    except Exception as exc:
        raise _classify(exc, asset) from exc


def _query(cur, sql: str, args=None) -> list:
    cur.execute(sql, args)
    return list(cur.fetchall())


def _read(conn) -> Dict[str, object]:
    with conn.cursor() as cur:
        version = _query(cur, "SELECT VERSION()")[0][0]
        marks = ",".join(["%s"] * len(VARIABLES))
        settings = {k.lower(): v for k, v in _query(cur, f"SHOW GLOBAL VARIABLES WHERE Variable_name IN ({marks})",
                                                    VARIABLES)}
        status = {k.lower(): v for k, v in _query(cur, "SHOW SESSION STATUS WHERE Variable_name IN "
                                                       "('Ssl_version', 'Ssl_cipher')")}
        plugins, plugin_note = [], ""
        try:
            plugins = _query(cur, "SELECT plugin, COUNT(*) FROM mysql.user GROUP BY plugin ORDER BY plugin")
        except Exception:
            plugin_note = ("How each account's password is hashed is not recorded: the account may not read "
                           "mysql.user. To include it: GRANT SELECT ON mysql.user TO <user>;")
    return {"version": version, "settings": settings, "status": status, "plugins": plugins, "plugin_note": plugin_note}


def test_connection(asset: dict, secret: str) -> str:
    conn = _connect(asset, secret)
    try:
        got = _read(conn)
    except Exception as exc:
        raise _classify(exc, asset) from exc
    finally:
        conn.close()
    tls = got["status"].get("ssl_version") or ""
    access = ("read access confirmed" if not got["plugin_note"] else
              "read access LIMITED: the account may not read mysql.user, so how account passwords are hashed "
              "is not read. Fix: GRANT SELECT ON mysql.user TO <user>;")
    return (f"Connected · {_product(asset)} {got['version']} · "
            + (f"connection over {tls}" if tls else "connection NOT encrypted") + f" · {access}")


def collect(asset: dict, secret: str, profile: str, progress) -> Collected:
    product = _product(asset)
    host, port = asset.get("host"), int(asset.get("port") or 3306)
    out = Collected()
    progress(10, "Connecting to the database")
    conn = _connect(asset, secret)
    try:
        progress(40, "Reading TLS, password and encryption settings")
        got = _read(conn)
    except Exception as exc:
        raise _classify(exc, asset) from exc
    finally:
        conn.close()
    out.meta["version"] = f"{product} {got['version']}"
    if got["plugin_note"]:
        out.notes.append(got["plugin_note"])
    progress(80, "Writing the evidence")
    s = got["settings"]
    doc = Doc(filename=f"realtime_a{asset['id']}_{rec.slug(asset.get('name'))}_{product.lower()}.cnf",
              header=header(asset, out.meta["version"], f"{host}:{port}", asset.get("username") or "", profile),
              asset={"category": "Database", "platform": "mysql", "port": port,
                     "name": f"{asset.get('name')} ({product})"})
    for name in VARIABLES:
        value = s.get(name)
        if value is None or (value == "" and name not in ("ssl_cipher", "tls_version")):
            continue
        if name in _LIBRARY:
            doc.items.append(Item("related-crypto-material", f"{_WHAT[name]}: {value}", f"variable {name}",
                                  f"# {name} = {value}", comment=f"SHOW GLOBAL VARIABLES: {name}"))
            continue
        shown = value if value != "" else "(not set: the TLS library's defaults)"
        doc.items.append(Item("protocol" if name in _PROTOCOL else "algorithm", f"{_WHAT[name]}: {shown}",
                              f"variable {name}", f"{name} = {value}" if value != "" else f"# {name} is empty",
                              comment=f"SHOW GLOBAL VARIABLES: {name}"))
    on = str(s.get("have_ssl") or s.get("have_openssl") or "").upper()
    if on in ("DISABLED", "NO") or (not on and not s.get("tls_version") and not got["status"].get("ssl_version")):
        out.notes.append("TLS is off on this server: connections to it are not encrypted.")
    for plugin, count in got["plugins"]:
        p = plugin.decode() if isinstance(plugin, bytes) else str(plugin or "")
        if not p:
            continue
        doc.items.append(Item("algorithm", f"{count} account(s) sign in with {p}", "mysql.user",
                              f"account_authentication_plugin = {p}",
                              comment=f"mysql.user: {count} account(s) use the {p} plugin"))
    v, c = got["status"].get("ssl_version"), got["status"].get("ssl_cipher")
    if v:
        doc.items.append(Item("protocol", f"This appliance's connection negotiated {v}, {c}",
                              "Ssl_version / Ssl_cipher (this connection)", f"negotiated_tls = {v} {c}",
                              comment="SHOW SESSION STATUS: what this appliance's own connection negotiated"))
    out.docs.append(doc)
    progress(100, "Done")
    return out
