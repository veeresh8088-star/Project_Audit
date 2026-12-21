"""Database logins beyond PostgreSQL and SQL Server: MySQL / MariaDB, Redis, MongoDB.

Checked by hand on 2026-12-21 against real servers in Docker (MySQL 8.4.13,
MariaDB 11.4.14, Redis 7.4.12 with and without TLS, MongoDB 7.0). Here the
drivers are replaced by fakes answering what those servers answered, and Redis
by a small TLS server speaking its protocol.
"""
import datetime
import os
import socket
import ssl
import tempfile
import threading

import pytest

from src.backend.inventory import records as rec
from src.backend.inventory.collectors import CollectorError, for_source, mongodb, mysql, redis_db


def _found(out):
    return " | ".join(f"{r['status']} {r['what']}" for d in out.docs for r in rec.records_for(d))


def _asset(code, port, **kw):
    a = {"id": 3, "name": "db01", "type": code, "host": "127.0.0.1", "port": port, "username": "auditor",
         "database": None, "details": {}}
    a.update(kw)
    return a


def test_each_database_has_its_login_reader():
    for code, module in (("mysql", "mysql"), ("mariadb", "mysql"), ("redis", "redis_db"), ("mongodb", "mongodb")):
        r = for_source(code)
        assert r.login.__name__.endswith("." + module), code


# ── MySQL / MariaDB ───────────────────────────────────────────────────────────

class _Cursor:
    def __init__(self, answers):
        self.answers, self.rows = answers, []

    def execute(self, sql, args=None):
        for key, rows in self.answers.items():
            if key in sql:
                if isinstance(rows, Exception):
                    raise rows
                self.rows = rows
                return
        raise AssertionError(sql)

    def fetchall(self):
        return self.rows

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class _MyConn:
    def __init__(self, answers):
        self.answers = answers

    def cursor(self):
        return _Cursor(self.answers)

    def close(self):
        pass


MYSQL_84 = {
    "SELECT VERSION()": [("8.4.13",)],
    "SHOW GLOBAL VARIABLES": [("tls_version", "TLSv1,TLSv1.1,TLSv1.2"), ("ssl_cipher", "DES-CBC3-SHA:ECDHE-RSA-AES256-GCM-SHA384"),
                              ("tls_ciphersuites", ""), ("require_secure_transport", "OFF"),
                              ("block_encryption_mode", "aes-128-ecb"), ("have_ssl", "YES"),
                              ("authentication_policy", "*,,"), ("tls_library_version", "OpenSSL 3.0.13")],
    "SHOW SESSION STATUS": [("Ssl_version", "TLSv1.3"), ("Ssl_cipher", "TLS_AES_256_GCM_SHA384")],
    "FROM mysql.user": [("caching_sha2_password", 4), ("mysql_native_password", 1)],
}


def test_mysql_settings_and_account_hashing_are_judged(monkeypatch):
    monkeypatch.setattr(mysql, "_connect", lambda a, s, timeout=10: _MyConn(MYSQL_84))
    out = mysql.collect(_asset("mysql", 3306), "pw", "PQC", lambda p, s: None)
    found = _found(out)
    for want in ("WEAK TLS versions accepted: TLSv1,TLSv1.1,TLSv1.2", "WEAK AES_ENCRYPT() mode: aes-128-ecb",
                 "WEAK 1 account(s) sign in with mysql_native_password"):
        assert want in found, found
    assert "VULNERABLE TLS 1.2 cipher list: DES-CBC3-SHA" in found
    # The audit judges the same file per algorithm.
    names = {v["name"] for d in out.docs for v in rec.judge(d.filename, rec.doc_text(d))}
    assert {"3DES / Triple DES", "TLS 1.0", "SHA-1", "ECB-mode cipher"} <= names, names
    assert out.meta["version"] == "MySQL 8.4.13" and not out.notes


def test_mysql_without_the_mysql_user_grant_says_what_to_grant(monkeypatch):
    answers = dict(MYSQL_84, **{"FROM mysql.user": Exception("SELECT command denied")})
    monkeypatch.setattr(mysql, "_connect", lambda a, s, timeout=10: _MyConn(answers))
    msg = mysql.test_connection(_asset("mariadb", 3306), "pw")
    assert msg.startswith("Connected · MariaDB 8.4.13") and "LIMITED" in msg and "GRANT SELECT ON mysql.user" in msg


def test_mysql_never_sends_a_clear_text_password_without_tls():
    class Con:
        _secure, password = False, b"secret"

        def write_packet(self, data):
            raise AssertionError("the password was sent")

    with pytest.raises(CollectorError) as e:
        mysql._NoClearText(Con()).authenticate(None)
    assert e.value.step == "tls"
    with pytest.raises(CollectorError):
        mysql._NoClearDialog(Con()).authenticate(None)


def test_mysql_errors_name_the_step():
    a = _asset("mysql", 3306)
    assert mysql._classify(Exception(1045, "Access denied for user 'auditor'"), a).step == "login"
    assert mysql._classify(Exception(1130, "Host '10.0.0.9' is not allowed to connect"), a).step == "login"
    assert mysql._classify(Exception(2003, "Can't connect to MySQL server"), a).step == "network"


# ── MongoDB ───────────────────────────────────────────────────────────────────

class _Admin:
    def __init__(self, answers):
        self.answers = answers

    def command(self, cmd):
        name = cmd if isinstance(cmd, str) else next(iter(cmd))
        got = self.answers[name]
        if isinstance(got, Exception):
            raise got
        return got


class _Mongo:
    def __init__(self, answers):
        self.admin = _Admin(answers)

    def close(self):
        pass


MONGO_7 = {
    "buildInfo": {"version": "7.0.50", "openssl": {"running": "OpenSSL 3.0.13 30 Jan 2024"}},
    "getCmdLineOpts": {"parsed": {"net": {"tls": {"mode": "allowTLS", "disabledProtocols": "TLS1_0,TLS1_1"}}}},
    "getParameter": {"authenticationMechanisms": ["SCRAM-SHA-1", "SCRAM-SHA-256"], "opensslCipherConfig": "HIGH:!aNULL",
                     "ok": 1},
    "connectionStatus": {"ok": 1},
}


def test_mongodb_settings_are_judged_and_turned_off_versions_are_not_findings(monkeypatch):
    monkeypatch.setattr(mongodb, "_connect", lambda a, s: (_Mongo(MONGO_7), True))
    out = mongodb.collect(_asset("mongodb", 27017, database="admin"), "pw", "PQC", lambda p, s: None)
    found = _found(out)
    assert "WEAK Sign-in methods allowed: SCRAM-SHA-1,SCRAM-SHA-256" in found, found
    assert "WEAK TLS 1.0" not in found and "WEAK TLS 1.1" not in found
    assert "TLS versions turned off: TLS1_0,TLS1_1" in found
    assert not out.notes


def test_mongodb_without_tls_says_so_and_without_the_role_says_which(monkeypatch):
    answers = dict(MONGO_7, getCmdLineOpts=Exception("not authorized on admin"))
    monkeypatch.setattr(mongodb, "_connect", lambda a, s: (_Mongo(answers), False))
    out = mongodb.collect(_asset("mongodb", 27017), "pw", "PQC", lambda p, s: None)
    assert any("clusterMonitor" in n for n in out.notes) and any("TLS is off" in n for n in out.notes)
    assert "not authorized" in str(mongodb._classify(Exception("command not authorized on admin"), {}))
    assert mongodb._classify(Exception("Authentication failed."), {}).step == "login"


# ── Redis (a TLS server speaking RESP) ────────────────────────────────────────

def _cert_files(tmp):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    k = ec.generate_private_key(ec.SECP256R1())
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "redis.test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(1)
         .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1)).sign(k, hashes.SHA256()))
    crt, key = os.path.join(tmp, "r.crt"), os.path.join(tmp, "r.key")
    open(crt, "wb").write(c.public_bytes(serialization.Encoding.PEM))
    open(key, "wb").write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    return crt, key


REDIS_CONFIG = {"tls-port": "6380", "port": "6379", "tls-protocols": "TLSv1.1 TLSv1.2",
                "tls-ciphers": "ECDHE-RSA-AES128-SHA", "tls-auth-clients": "no"}


@pytest.fixture
def redis_tls():
    tmp = tempfile.mkdtemp()
    crt, key = _cert_files(tmp)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(5)
    asked = []

    def bulk(s):
        return b"$%d\r\n%s\r\n" % (len(s), s.encode())

    def handle(c):
        try:
            t = ctx.wrap_socket(c, server_side=True)
        except OSError:
            return
        f = t.makefile("rb")
        try:
            while True:
                head = f.readline()
                if not head:
                    return
                args = []
                for _ in range(int(head[1:])):
                    n = int(f.readline()[1:])
                    args.append(f.read(n + 2)[:n].decode())
                asked.append(args)
                cmd = args[0].upper()
                if cmd == "AUTH":
                    t.sendall(b"+OK\r\n" if args[-1] == "right" else b"-WRONGPASS invalid username-password pair\r\n")
                elif cmd == "PING":
                    t.sendall(b"+PONG\r\n")
                elif cmd == "INFO":
                    t.sendall(bulk("# Server\r\nredis_version:7.4.12\r\n"))
                elif cmd == "CONFIG":
                    v = REDIS_CONFIG.get(args[2])
                    t.sendall(b"*2\r\n" + bulk(args[2]) + bulk(v) if v is not None else b"*0\r\n")
        except OSError:
            return

    def serve():
        while True:
            try:
                c, _ = sock.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    yield sock.getsockname()[1], asked
    sock.close()


@pytest.mark.asset_network
def test_redis_is_read_over_tls_and_never_asked_for_its_secrets(redis_tls):
    port, asked = redis_tls
    assert "read access confirmed" in redis_db.test_connection(_asset("redis", port), "right")
    out = redis_db.collect(_asset("redis", port), "right", "PQC", lambda p, s: None)
    found = _found(out)
    assert "WEAK TLS versions accepted: TLSv1.1 TLSv1.2" in found, found
    assert any("also accepts connections without TLS" in n for n in out.notes)
    config_gets = [a[2] for a in asked if a[0] == "CONFIG"]
    assert config_gets and all(k.startswith("tls") or k == "port" for k in config_gets), config_gets


@pytest.mark.asset_network
def test_redis_wrong_password_is_the_sign_in(redis_tls):
    port, _ = redis_tls
    with pytest.raises(CollectorError) as e:
        redis_db.test_connection(_asset("redis", port), "wrong")
    assert e.value.step == "login"


@pytest.mark.asset_network
def test_redis_without_tls_is_not_sent_the_password():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    got = []

    def serve():
        c, _ = sock.accept()
        c.settimeout(3)
        try:
            got.append(c.recv(4096))
        except OSError:
            pass
        c.close()

    threading.Thread(target=serve, daemon=True).start()
    with pytest.raises(CollectorError) as e:
        redis_db.test_connection(_asset("redis", sock.getsockname()[1]), "secret-password")
    sock.close()
    assert e.value.step == "tls" and b"secret-password" not in b"".join(got)
