"""PostgreSQL, PQC profile: what protects connections and passwords. Read-only.

Read with a service account (the pg_monitor role is enough):
  - pg_settings: ssl, protocol versions, cipher list, key-exchange group(s),
    password hashing
  - pg_stat_ssl: what this appliance's own connection negotiated
  - pg_hba_file_rules: how each client range signs in (superuser only unless
    SELECT on it is granted in the database; said so when not readable)
  - the certificate the server presents, from a TLS handshake (SSLRequest)

Settings are written as postgresql.conf lines, so the PQC scanner reads them
exactly as it reads an uploaded postgresql.conf.
"""
import socket
import ssl
import struct
from typing import Optional, Tuple

from src.backend.inventory import records as rec
from src.backend.inventory.records import Doc, Item
from .base import Collected, CollectorError, header, reach

# What a login adds to what the network shows (collectors/reader.py says it when none is given).
LOGIN_ADDS = "the server's TLS settings, password hashing and sign-in rules (pg_hba)"

SETTINGS = ("ssl", "ssl_min_protocol_version", "ssl_max_protocol_version", "ssl_ciphers",
            "ssl_ecdh_curve", "ssl_groups", "ssl_prefer_server_ciphers", "password_encryption")

_WHAT = {
    "ssl": "TLS on the server",
    "ssl_min_protocol_version": "Lowest TLS version accepted",
    "ssl_max_protocol_version": "Highest TLS version accepted",
    "ssl_ciphers": "TLS 1.2 cipher list",
    "ssl_ecdh_curve": "Key-exchange curve (ECDHE)",
    "ssl_groups": "Key-exchange groups",
    "ssl_prefer_server_ciphers": "Server cipher order preferred",
    "password_encryption": "Password hashing for new passwords",
}
_TYPE = {"ssl": "protocol", "ssl_min_protocol_version": "protocol", "ssl_max_protocol_version": "protocol",
         "ssl_prefer_server_ciphers": "protocol"}


def _friendly(exc: Exception, asset: dict) -> str:
    return str(_classify(exc, asset))


def _classify(exc: Exception, asset: dict) -> CollectorError:
    """The driver's error as the step it failed at and what to correct."""
    msg = str(exc).strip().splitlines()[0] if str(exc).strip() else type(exc).__name__
    low = str(exc).lower()
    where = f"{asset.get('host')}:{asset.get('port') or 5432}"
    user, dbname = asset.get("username") or "", asset.get("database") or "postgres"
    if "password authentication failed" in low or "authentication failed" in low or "no password supplied" in low:
        return CollectorError(
            "The database rejected the user ID or password.", "login",
            "Check both (the password is case-sensitive). If they are right, ask the DBA whether the account "
            "exists, may log in (LOGIN) and has not expired (VALID UNTIL).")
    if "no pg_hba.conf entry" in low:
        return CollectorError(
            "The server does not accept a sign-in from this appliance's address (no pg_hba.conf entry for it).",
            "login",
            f"Ask the DBA to add a line to pg_hba.conf, e.g. 'hostssl {dbname} {user} <appliance IP>/32 "
            f"scram-sha-256', then reload PostgreSQL (SELECT pg_reload_conf()).")
    if "role" in low and "does not exist" in low:
        return CollectorError(f"The user '{user}' does not exist on this server.", "login",
                              "Check the user ID, or ask the DBA to create the account.")
    if "database" in low and "does not exist" in low:
        return CollectorError(
            f"The database '{dbname}' does not exist on this server.", "target",
            "Check the database name, or leave it blank to use 'postgres' (every server has it).")
    if "permission denied" in low or "must be superuser" in low:
        return CollectorError(
            f"Signed in, but this account may not read the settings: {msg}", "access",
            f"Ask the DBA to run: GRANT pg_monitor TO \"{user}\";")
    if "server closed the connection unexpectedly" in low or "invalid response to ssl negotiation" in low \
            or "expected authentication request" in low or "received invalid response" in low:
        return CollectorError(
            f"Something answered on {where}, but it is not PostgreSQL.", "network",
            "Check the port: PostgreSQL usually listens on 5432. Another service is on this one.")
    if "ssl" in low and ("error" in low or "certificate" in low or "handshake" in low):
        return CollectorError(f"The secure connection (TLS) to {where} failed: {msg}", "tls",
                              "Check the server's TLS settings (ssl = on, a valid certificate and key).")
    if "timeout" in low:
        return CollectorError(
            f"{where} accepted the connection but did not finish signing in within the time allowed.", "network",
            "The server is overloaded or a firewall/proxy is interfering; try again, or ask the DBA.")
    if "could not connect" in low or "connection refused" in low or "translate host" in low:
        return CollectorError(f"Cannot reach {where} from the appliance: {msg}", "network",
                              "Check the host and port, and that a firewall allows this appliance through.")
    return CollectorError(msg)


def _connect(asset: dict, password: str, timeout: int = 10):
    try:
        import psycopg2
    except ImportError as exc:                              # pragma: no cover - shipped in the image
        raise CollectorError("The PostgreSQL driver (psycopg2) is not installed on this appliance.") from exc
    kw = dict(host=asset.get("host"), port=int(asset.get("port") or 5432),
              dbname=asset.get("database") or "postgres", user=asset.get("username"), password=password,
              connect_timeout=timeout, application_name="AISecurityAuditOps discovery (read-only)")
    reach(kw["host"], kw["port"], "PostgreSQL", 5432)
    try:
        conn = psycopg2.connect(sslmode="require", **kw)
    except Exception as exc:
        if "does not support ssl" not in str(exc).lower():
            raise _classify(exc, asset) from exc
        # No TLS on the server. Its settings are still worth reading -- "TLS is
        # off" is the finding -- but only over SCRAM sign-in, which proves the
        # password without sending it. libpq refuses any other method here.
        try:
            conn = psycopg2.connect(sslmode="disable", require_auth="scram-sha-256", **kw)
        except Exception as exc2:
            err = _classify(exc2, asset)
            if err.step == "login" and "rejected" in str(err):
                raise err from exc2
            raise CollectorError(
                "The server offers no TLS, and it does not sign this account in with SCRAM: the appliance "
                "will not send the password over the network unprotected.", "tls",
                "Turn on TLS on the server (ssl = on in postgresql.conf, with a certificate), or give this "
                "account a SCRAM password (password_encryption = scram-sha-256, then set the password again).") from exc2
    conn.set_session(readonly=True, autocommit=True)
    return conn


def server_certificate(host: str, port: int, timeout: int = 10) -> Optional[Tuple[bytes, str, str]]:
    """(DER certificate, TLS version, cipher) the server presents, or None without TLS."""
    with socket.create_connection((host, port), timeout=timeout) as raw:
        raw.sendall(struct.pack("!ii", 8, 80877103))        # SSLRequest
        if raw.recv(1) != b"S":
            return None
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE                     # read the certificate; trust is not the question
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
            return der, tls.version() or "", (tls.cipher() or ("",))[0]


def _access_word(cur, asset: dict) -> str:
    """Whether the account can read what discovery reads (pg_monitor, or a superuser)."""
    try:
        cur.execute("SELECT pg_has_role(current_user, 'pg_monitor', 'MEMBER') OR "
                    "(SELECT rolsuper FROM pg_roles WHERE rolname = current_user)")
        if cur.fetchone()[0]:
            return "read access confirmed"
    except Exception:
        pass
    return (f"read access LIMITED: the account is not in pg_monitor, so some settings will not be read. "
            f"Fix: GRANT pg_monitor TO \"{asset.get('username') or ''}\";")


def test_connection(asset: dict, secret: str) -> str:
    conn = _connect(asset, secret)
    try:
        cur = conn.cursor()
        cur.execute("SHOW server_version")
        version = cur.fetchone()[0]
        tls = ""
        try:
            cur.execute("SELECT ssl, version FROM pg_stat_ssl WHERE pid = pg_backend_pid()")
            row = cur.fetchone()
            tls = f" · connection over {row[1]}" if row and row[0] else " · connection NOT encrypted"
        except Exception:
            pass
        return f"Connected · PostgreSQL {version}{tls} · " + _access_word(cur, asset)
    finally:
        conn.close()


def collect(asset: dict, secret: str, profile: str, progress) -> Collected:
    host, port = asset.get("host"), int(asset.get("port") or 5432)
    out = Collected()
    progress(5, "Connecting to the database")
    conn = _connect(asset, secret)
    try:
        cur = conn.cursor()
        cur.execute("SHOW server_version")
        version = cur.fetchone()[0]
        out.meta["version"] = f"PostgreSQL {version}"

        progress(25, "Reading TLS and cipher settings")
        cur.execute("SELECT name, setting FROM pg_settings WHERE name = ANY(%s)", (list(SETTINGS),))
        settings = {name: setting for name, setting in cur.fetchall()}

        negotiated = None
        try:
            cur.execute("SELECT ssl, version, cipher, bits FROM pg_stat_ssl WHERE pid = pg_backend_pid()")
            negotiated = cur.fetchone()
        except Exception:
            out.notes.append("pg_stat_ssl not readable: the negotiated protocol is not recorded.")

        progress(45, "Reading sign-in rules (pg_hba)")
        hba = []
        try:
            cur.execute("SELECT line_number, type, database, user_name, address, netmask, auth_method "
                        "FROM pg_hba_file_rules WHERE error IS NULL ORDER BY line_number")
            hba = cur.fetchall()
        except Exception:
            # Checked on PostgreSQL 16: pg_monitor (which includes pg_read_all_settings)
            # is not enough; the view is per database, so the grant is made in this one.
            out.notes.append("How clients sign in (pg_hba) is not recorded: PostgreSQL shows pg_hba_file_rules "
                             "only to superusers. To include it, run in this database: GRANT SELECT ON "
                             "pg_hba_file_rules TO <user>; GRANT EXECUTE ON FUNCTION pg_hba_file_rules() TO <user>;")

        progress(60, "Reading crypto extensions")
        cur.execute("SELECT extname, extversion FROM pg_extension "
                    "WHERE extname IN ('pgcrypto', 'sslinfo', 'pgsodium') ORDER BY extname")
        extensions = cur.fetchall()
    except CollectorError:
        raise
    except Exception as exc:
        raise CollectorError(f"Reading the server failed: {_friendly(exc, asset)}") from exc
    finally:
        conn.close()

    progress(75, "Reading the server certificate")
    cert_info = None
    if (settings.get("ssl") or "").lower() == "on":
        try:
            cert_info = server_certificate(host, port)
        except Exception as exc:
            out.notes.append(f"The server certificate could not be read over TLS: {exc}")

    progress(90, "Writing the evidence")
    location = f"{host}:{port}, database {asset.get('database') or 'postgres'}"
    doc = Doc(filename=f"realtime_a{asset['id']}_{rec.slug(asset.get('name'))}_postgresql.conf",
              header=header(asset, out.meta["version"], location, asset.get("username") or "", profile),
              asset={"category": "Database", "platform": "postgresql", "port": port,
                     "name": f"{asset.get('name')} (PostgreSQL)"})

    for name in SETTINGS:
        if name not in settings:
            continue
        value = settings[name]
        line = f"{name} = '{value}'" if name not in ("ssl", "ssl_prefer_server_ciphers") else f"{name} = {value}"
        doc.items.append(Item(_TYPE.get(name, "algorithm"), f"{_WHAT[name]}: {value or '(not set)'}",
                              f"pg_settings.{name}", line, comment=f"pg_settings: {name}"))
    if (settings.get("ssl") or "").lower() != "on":
        out.notes.append("TLS is off on this server: connections to it are not encrypted.")

    if negotiated and negotiated[0]:
        doc.items.append(Item("protocol", f"This appliance's connection negotiated {negotiated[1]}, {negotiated[2]}",
                              "pg_stat_ssl (this connection)",
                              f"negotiated_tls = {negotiated[1]} {negotiated[2]} ({negotiated[3]} bits)",
                              comment="pg_stat_ssl: what this appliance's own connection negotiated"))

    for line_no, typ, dbs, users, address, netmask, method in hba:
        dbs = ",".join(dbs) if isinstance(dbs, (list, tuple)) else (dbs or "")
        users = ",".join(users) if isinstance(users, (list, tuple)) else (users or "")
        addr = " ".join(x for x in (address or "", netmask or "") if x)
        rule = " ".join(x for x in (typ, dbs, users, addr, method) if x)
        # Database and user names stay in the comment: the judged line holds
        # only the connection type and the sign-in method.
        doc.items.append(Item("algorithm", f"Sign-in rule {line_no}: {rule}", f"pg_hba.conf line {line_no}",
                              f"pg_hba sign-in method ({typ}): {method}",
                              comment=f"pg_hba_file_rules line {line_no}: {rule}"))

    for name, ver in extensions:
        doc.items.append(Item("related-crypto-material", f"Extension {name} {ver} installed (in-database crypto functions)",
                              "pg_extension", f"# extension {name} {ver} installed",
                              comment="pg_extension"))

    if cert_info:
        der, tls_version, cipher = cert_info
        try:
            from cryptography import x509
            cert = x509.load_der_x509_certificate(der)
            doc.items.append(Item("certificate", rec.cert_what(cert), f"TLS handshake, port {port}",
                                  rec.cert_dump(cert),
                                  comment=f"Server certificate from a TLS handshake on port {port}, "
                                          f"{rec.cert_names(cert)} (this appliance negotiated {tls_version}, {cipher})"))
        except Exception as exc:
            out.notes.append(f"The server certificate could not be decoded: {exc}")

    out.docs.append(doc)
    progress(100, "Done")
    return out
