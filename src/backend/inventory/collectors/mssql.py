"""Microsoft SQL Server, PQC profile: keys, certificates, TDE, Always Encrypted, TLS. Read-only.

Read with a service account (VIEW SERVER STATE and VIEW ANY DEFINITION are
enough; whatever it cannot read is said so in the evidence, never guessed):
  - sys.symmetric_keys / sys.asymmetric_keys / sys.certificates of the database
    (the database master key included)
  - sys.dm_database_encryption_keys: TDE, and the certificate protecting it
  - Always Encrypted: how column encryption keys are wrapped, how columns are encrypted
  - sys.dm_exec_connections: whether this appliance's connection is encrypted
  - the certificate the server presents, from a TLS handshake inside TDS pre-login

SQL Server names algorithms its own way (TRIPLE_DES, RSA_2048, RSA_OAEP,
AEAD_AES_256_CBC_HMAC_SHA_256); each is written with its standard name first and
SQL Server's in brackets, so the PQC scanner reads what it is.
"""
import re
import socket
import ssl
import struct
from typing import Optional, Tuple

from src.backend.inventory import records as rec
from src.backend.inventory.records import Doc, Item
from .base import Collected, CollectorError, header, reach

# What a login adds to what the network shows (collectors/reader.py says it when none is given).
LOGIN_ADDS = "the database's keys, certificates, TDE and Always Encrypted settings"

# SQL Server algorithm names -> the standard name the PQC scanner reads
_SYM = {
    "TRIPLE_DES": "3DES", "TRIPLE_DES_3KEY": "3DES", "DES": "DES", "DESX": "DES", "RC2": "RC2",
    "RC4": "RC4", "RC4_128": "RC4", "AES_128": "AES-128", "AES_192": "AES-192", "AES_256": "AES-256",
}


def _sym_name(desc: str, bits=None) -> str:
    desc = (desc or "").upper()
    std = _SYM.get(desc, desc)
    size = f", {bits}-bit" if bits else ""
    return f"{std} ({desc}){size}" if std != desc else f"{desc}{size}"


def _asym_name(desc: str, bits=None) -> str:
    desc = (desc or "").upper()
    if desc.startswith("RSA_"):
        return f"RSA {desc[4:]} ({desc})"
    return f"{desc}" + (f", {bits}-bit" if bits else "")


def _column_alg(name: str) -> str:
    n = (name or "").upper()
    if n.startswith("AEAD_AES_256"):
        return f"AES-256 ({n}, authenticated encryption)"
    return n


def _raw(exc: Exception) -> str:
    raw = " ".join((a.decode("utf-8", "replace") if isinstance(a, bytes) else str(a))
                   for a in getattr(exc, "args", ()) if a) or str(exc) or type(exc).__name__
    return raw


def _friendly(exc: Exception, asset: dict) -> str:
    return str(_classify(exc, asset))


def _classify(exc: Exception, asset: dict) -> CollectorError:
    """pymssql's error as the step it failed at and what to correct. pymssql tags every
    failure 18456, so the words decide, never the number."""
    low = _raw(exc).lower()
    where = f"{asset.get('host')}:{asset.get('port') or 1433}"
    if "cannot open database" in low or "4060" in low:
        return _wrong_database(asset)
    if "unexpected eof" in low:
        return CollectorError(
            f"Something answered on {where}, but it is not SQL Server (or it closed the connection at once).",
            "network",
            "Check the port: SQL Server usually listens on 1433; a named instance has its own port (SQL Server "
            "Configuration Manager > Protocols > TCP/IP > IP Addresses > IPAll).")
    if "login failed" in low or "20018" in low:
        return CollectorError(
            "SQL Server rejected the user ID or password.", "login",
            "Check both (the password is case-sensitive). A SQL login needs the server in 'SQL Server and Windows "
            "Authentication mode', and the login must be enabled and not locked out.")
    if "permission" in low and "denied" in low:
        return CollectorError(
            f"Signed in, but this account may not read it: {_raw(exc)[:200]}", "access",
            f"Ask the DBA to run: GRANT VIEW SERVER STATE, VIEW ANY DEFINITION TO [{asset.get('username') or ''}];")
    if "unable to connect" in low or "adaptive server is unavailable" in low or "20009" in low:
        return CollectorError(
            f"{where} accepted the connection, but no encrypted (TLS) session could be set up.", "tls",
            "The appliance signs in to SQL Server only over TLS, so the password is never sent unprotected. "
            "Check that the server accepts encrypted connections (a certificate in SQL Server Configuration "
            "Manager, or its self-signed one) and that its TLS versions include TLS 1.2.")
    if "timed out" in low or "timeout" in low:
        return CollectorError(f"{where} did not finish signing in within the time allowed.", "network",
                              "The server is busy or a firewall/proxy is interfering; try again, or ask the DBA.")
    return CollectorError(_raw(exc)[:300])


def _wrong_database(asset: dict) -> CollectorError:
    return CollectorError(
        f"Signed in, but the database '{asset.get('database')}' does not exist or this account cannot open it.",
        "target",
        "Check the database name (SELECT name FROM sys.databases), or ask the DBA to give the account a user in it: "
        f"USE [{asset.get('database')}]; CREATE USER [{asset.get('username') or ''}] FOR LOGIN "
        f"[{asset.get('username') or ''}];")


def _open(pymssql, asset: dict, password: str, database: str, timeout: int):
    # encryption="require": the whole session, the sign-in included, goes over TLS.
    # Checked on SQL Server 2022: "request" left the session unencrypted
    # (encrypt_option FALSE); "require" gives TRUE. A server that refuses TLS is
    # not read: the service account's password is never sent unprotected.
    return pymssql.connect(server=asset.get("host"), port=str(asset.get("port") or 1433),
                           user=asset.get("username"), password=password, database=database,
                           login_timeout=timeout, timeout=60, encryption="require",
                           appname="AISecurityAuditOps discovery (read-only)")


def _connect(asset: dict, password: str, timeout: int = 10):
    try:
        import pymssql
    except ImportError as exc:                              # pragma: no cover - shipped in the image
        raise CollectorError("The SQL Server driver (pymssql) is not installed on this appliance.") from exc
    reach(asset.get("host"), int(asset.get("port") or 1433), "SQL Server", 1433)
    database = asset.get("database") or "master"
    try:
        return _open(pymssql, asset, password, database, timeout)
    except Exception as exc:
        err = _classify(exc, asset)
        if err.step == "login" and database.lower() != "master":
            # SQL Server answers a database it cannot open exactly as a wrong password.
            # Signing in to master tells them apart.
            try:
                _open(pymssql, asset, password, "master", timeout).close()
                err = _wrong_database(asset)
            except Exception:
                pass
        raise err from exc


# ── The server's TLS certificate, from TDS pre-login ──────────────────────────
# TDS 7.x carries the TLS handshake inside PRELOGIN packets (type 0x12) after the
# pre-login exchange; TDS 8 (strict encryption) starts with TLS directly.

def _tds_packet(ptype: int, payload: bytes, packet_id: int = 1) -> bytes:
    return struct.pack(">BBHHBB", ptype, 0x01, len(payload) + 8, 0, packet_id, 0) + payload


def _prelogin() -> bytes:
    options = [(0x00, b"\x10\x00\x00\x00\x00\x00"),        # VERSION
               (0x01, b"\x01"),                            # ENCRYPTION: on
               (0x02, b"\x00"),                            # INSTOPT
               (0x03, b"\x00\x00\x00\x00"),                # THREADID
               (0x04, b"\x00")]                            # MARS
    head_len = 5 * len(options) + 1
    head, data = b"", b""
    for token, value in options:
        head += struct.pack(">BHH", token, head_len + len(data), len(value))
        data += value
    return head + b"\xff" + data


def _recv_exact(sock, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("the server closed the connection")
        buf += chunk
    return buf


def _read_packet(sock) -> Tuple[int, bytes]:
    hdr = _recv_exact(sock, 8)
    ptype, _status, length = struct.unpack(">BBH", hdr[:4])
    return ptype, _recv_exact(sock, length - 8)


def _context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE                         # read the certificate; trust is not the question
    return ctx


def server_certificate(host: str, port: int, timeout: int = 10) -> Optional[Tuple[bytes, str, str]]:
    """(DER certificate, TLS version, cipher) the server presents, or None when it offers no TLS."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.sendall(_tds_packet(0x12, _prelogin()))
            _ptype, resp = _read_packet(sock)
            encryption = None
            i = 0
            while i < len(resp) and resp[i] != 0xFF:
                token, off, ln = struct.unpack(">BHH", resp[i:i + 5])
                if token == 0x01 and ln >= 1:
                    encryption = resp[off]
                i += 5
            if encryption == 0x02:                          # ENCRYPT_NOT_SUP
                return None
            inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
            tls = _context().wrap_bio(inc, out, server_hostname=host)
            while True:
                try:
                    tls.do_handshake()
                    break
                except ssl.SSLWantReadError:
                    pending = out.read()
                    if pending:
                        sock.sendall(_tds_packet(0x12, pending))
                    _ptype, payload = _read_packet(sock)
                    inc.write(payload)
            return tls.getpeercert(binary_form=True), tls.version() or "", (tls.cipher() or ("",))[0]
    except (ConnectionError, struct.error, ssl.SSLError, OSError):
        # TDS 8 (strict encryption): TLS first, with ALPN "tds/8.0"
        ctx = _context()
        ctx.set_alpn_protocols(["tds/8.0"])
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                return tls.getpeercert(binary_form=True), tls.version() or "", (tls.cipher() or ("",))[0]


def _access_word(cur, asset: dict) -> str:
    """Whether the account holds what discovery reads with (VIEW SERVER STATE, VIEW ANY DEFINITION)."""
    missing = []
    for perm in ("VIEW SERVER STATE", "VIEW ANY DEFINITION"):
        try:
            cur.execute(f"SELECT HAS_PERMS_BY_NAME(NULL, NULL, '{perm}')")
            if not cur.fetchone()[0]:
                missing.append(perm)
        except Exception:
            missing.append(perm)
    if not missing:
        return "read access confirmed"
    return (f"read access LIMITED: the account lacks {' and '.join(missing)}, so TDE, keys or connection details "
            f"may not be read. Fix: GRANT {', '.join(missing)} TO [{asset.get('username') or ''}];")


def test_connection(asset: dict, secret: str) -> str:
    conn = _connect(asset, secret)
    try:
        cur = conn.cursor()
        cur.execute("SELECT CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(50)), "
                    "CAST(SERVERPROPERTY('Edition') AS nvarchar(100))")
        version, edition = cur.fetchone()
        enc = ""
        try:
            cur.execute("SELECT encrypt_option FROM sys.dm_exec_connections WHERE session_id = @@SPID")
            row = cur.fetchone()
            enc = " · connection encrypted" if row and str(row[0]).upper() == "TRUE" else " · connection NOT encrypted"
        except Exception:
            pass
        return f"Connected · SQL Server {version} ({edition}){enc} · " + _access_word(cur, asset)
    finally:
        conn.close()


def _rows(cur, sql, notes, what):
    try:
        cur.execute(sql)
        return cur.fetchall()
    except Exception as exc:
        notes.append(f"{what} not readable by this account: {_friendly(exc, {})}")
        return []


def collect(asset: dict, secret: str, profile: str, progress) -> Collected:
    host, port = asset.get("host"), int(asset.get("port") or 1433)
    database = asset.get("database") or "master"
    out = Collected()
    progress(5, "Connecting to the database")
    conn = _connect(asset, secret)
    try:
        cur = conn.cursor()
        cur.execute("SELECT CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(50)), "
                    "CAST(SERVERPROPERTY('Edition') AS nvarchar(100))")
        version, edition = cur.fetchone()
        out.meta["version"] = f"SQL Server {version} ({edition})"

        progress(20, "Reading connection encryption")
        conn_enc = _rows(cur, "SELECT encrypt_option, auth_scheme FROM sys.dm_exec_connections "
                              "WHERE session_id = @@SPID", out.notes, "Connection encryption (sys.dm_exec_connections)")

        progress(35, "Reading keys and certificates")
        sym = _rows(cur, "SELECT name, algorithm_desc, key_length FROM sys.symmetric_keys ORDER BY name",
                    out.notes, "Symmetric keys (sys.symmetric_keys)")
        asym = _rows(cur, "SELECT name, algorithm_desc, key_length FROM sys.asymmetric_keys ORDER BY name",
                     out.notes, "Asymmetric keys (sys.asymmetric_keys)")
        certs = _rows(cur, "SELECT name, key_length, pvt_key_encryption_type_desc, "
                           "CONVERT(varchar(10), expiry_date, 23), subject FROM sys.certificates "
                           "WHERE name NOT LIKE '##%' ORDER BY name",
                      out.notes, "Certificates (sys.certificates)")

        progress(55, "Reading TDE and Always Encrypted")
        tde = _rows(cur, "SELECT DB_NAME(database_id), encryption_state, key_algorithm, key_length, "
                         "encryptor_type, CONVERT(varchar(64), encryptor_thumbprint, 2) "
                         "FROM sys.dm_database_encryption_keys ORDER BY database_id",
                    out.notes, "TDE keys (sys.dm_database_encryption_keys)")
        tde_certs = {}
        for row in tde:
            thumb = row[5]
            if thumb and thumb not in tde_certs and re.fullmatch(r"[0-9A-Fa-f]{1,64}", str(thumb)):
                found = _rows(cur, "SELECT name, key_length FROM master.sys.certificates "
                                   f"WHERE CONVERT(varchar(64), thumbprint, 2) = '{thumb}'",
                              out.notes, "The certificate protecting TDE (master.sys.certificates)")
                tde_certs[thumb] = found[0] if found else None
        ae_keys = _rows(cur, "SELECT cek.name, cmk.name, v.encryption_algorithm_name, cmk.key_store_provider_name "
                             "FROM sys.column_encryption_key_values v "
                             "JOIN sys.column_encryption_keys cek ON cek.column_encryption_key_id = v.column_encryption_key_id "
                             "JOIN sys.column_master_keys cmk ON cmk.column_master_key_id = v.column_master_key_id "
                             "ORDER BY cek.name", out.notes, "Always Encrypted keys")
        ae_cols = _rows(cur, "SELECT OBJECT_SCHEMA_NAME(c.object_id) + '.' + OBJECT_NAME(c.object_id), c.name, "
                             "c.encryption_algorithm_name, c.encryption_type_desc FROM sys.columns c "
                             "WHERE c.encryption_type IS NOT NULL ORDER BY 1, 2",
                        out.notes, "Always Encrypted columns")
    except CollectorError:
        raise
    except Exception as exc:
        raise CollectorError(f"Reading the server failed: {_friendly(exc, asset)}") from exc
    finally:
        conn.close()

    progress(75, "Reading the server certificate")
    cert_info = None
    try:
        cert_info = server_certificate(host, port)
        if cert_info is None:
            out.notes.append("The server does not offer TLS: connections to it are not encrypted.")
    except Exception as exc:
        out.notes.append(f"The server certificate could not be read over TLS: {exc}")

    progress(90, "Writing the evidence")
    location = f"{host}:{port}, database {database}"
    doc = Doc(filename=f"realtime_a{asset['id']}_{rec.slug(asset.get('name'))}_sqlserver.txt",
              header=header(asset, out.meta["version"], location, asset.get("username") or "", profile),
              asset={"category": "Database", "platform": "mssql", "port": port,
                     "name": f"{asset.get('name')} (SQL Server)"})

    # Object names (keys, certificates, databases, columns) go in the record and
    # the comment line only: the judged line says what the key IS, so a key named
    # "Legacy-DES-Key" is not read as DES.
    for enc, auth in conn_enc:
        doc.items.append(Item("protocol", f"This appliance's connection: encrypt_option = {enc}, sign-in {auth}",
                              "sys.dm_exec_connections (this connection)",
                              f"# connection encrypt_option = {enc}, auth_scheme = {auth}",
                              comment="sys.dm_exec_connections"))
        if str(enc).upper() != "TRUE":
            out.notes.append("This appliance's connection to the server is not encrypted (encrypt_option FALSE).")
    for name, desc, bits in sym:
        label = {"##MS_DatabaseMasterKey##": "Database master key",
                 "##MS_ServiceMasterKey##": "Service master key"}.get(name)
        kind = (label or "Symmetric key").lower()
        doc.items.append(Item("related-crypto-material", f"{label or 'Symmetric key ' + name}: {_sym_name(desc, bits)}",
                              "sys.symmetric_keys", f"{kind} (encryption at rest): {_sym_name(desc, bits)}",
                              comment=f"sys.symmetric_keys: {name}"))
    for name, desc, bits in asym:
        doc.items.append(Item("related-crypto-material", f"Asymmetric key {name}: {_asym_name(desc, bits)}",
                              "sys.asymmetric_keys",
                              f"asymmetric key (key hierarchy for encryption at rest): {_asym_name(desc, bits)}",
                              comment=f"sys.asymmetric_keys: {name}"))
    for name, bits, pvt, expiry, subject in certs:
        doc.items.append(Item("certificate", f"Certificate {name}: RSA {bits}-bit key, expires {expiry}",
                              "sys.certificates", f"certificate: RSA {bits}-bit key",
                              comment=f"sys.certificates: {name} (subject {subject}, private key {pvt}, expires {expiry})"))
    for db_name, state, alg, bits, enc_type, thumb in tde:
        protector = tde_certs.get(thumb)
        key = _sym_name(f"{alg}_{bits}" if alg and str(alg).upper() == "AES" else alg, None)
        by_rec = f", encrypted by certificate {protector[0]} (RSA {protector[1]}-bit key)" if protector else \
                 (f", encrypted by {enc_type}" if enc_type else "")
        by_line = f", wrapped with an RSA {protector[1]}-bit key" if protector else ""
        doc.items.append(Item("related-crypto-material", f"TDE on {db_name} (state {state}): {key}{by_rec}",
                              "sys.dm_database_encryption_keys",
                              f"TDE database encryption key: {key}{by_line}",
                              comment=f"sys.dm_database_encryption_keys: {db_name}, encryption_state {state}"
                                      + (f", protector {protector[0]}" if protector else "")))
    for cek, cmk, alg, provider in ae_keys:
        wrap = "RSA-OAEP" if str(alg).upper() == "RSA_OAEP" else str(alg)
        doc.items.append(Item("algorithm", f"Always Encrypted key {cek} wrapped with {wrap} by {cmk} ({provider})",
                              "sys.column_encryption_key_values",
                              f"column encryption key (encryption at rest) wrapped with {wrap} by a column master key",
                              comment=f"Always Encrypted: {cek} / {cmk} ({provider})"))
    for table, column, alg, etype in ae_cols:
        doc.items.append(Item("algorithm", f"Column {table}.{column}: {_column_alg(alg)}, {etype}",
                              "sys.columns", f"column encryption at rest: {_column_alg(alg)}",
                              comment=f"Always Encrypted column {table}.{column} ({etype})"))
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
