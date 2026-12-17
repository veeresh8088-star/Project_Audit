# -*- coding: utf-8 -*-
"""Real-time inventory (src/backend/inventory, api/inventory.py).

Pinned here:
  - the asset catalog: sources are rows linked to their category
  - credentials are encrypted and never returned
  - what each collector writes is judged by the PQC scanner as intended, and an
    object's NAME never becomes a finding (a key named "Legacy-DES-Key" is AES)
  - the brief's locks, under one lock: no audit while discovering; no discovery
    and no new asset while the audit runs; assets may be added while discovering
  - framework-selective: only a PQC session discovers
  - evidence: written once per asset, re-used on re-discovery, removed with the asset
  - schedules: next-run arithmetic, and a due run waits for a running audit
  - an audit start with no discovery is untouched (the other modes run as before)
  - a discovered finding says where it was found, and its control, exposure and
    advice come from what the asset is, not from words in its code or its name
  - a config pulled from a repository is judged exactly as the same file uploaded
  - no secret leaves the asset: a stored credential cannot be re-pointed elsewhere,
    and passwords, private keys and hard-coded keys never reach an evidence file
  - an internal CA adds to the public roots; a corrected asset can be discovered again,
    and one moved elsewhere takes its old records out of the audit
  - a page newer than its server says so instead of showing empty sections
"""
import datetime as dt
import io
import json
import threading
import time
import zipfile

import pytest
from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import src.backend.api.audit as audit_ep
import src.backend.api.inventory as inv_api
import src.backend.jobs.runner as runner
import src.database.db as dbmod
from src.backend.inventory import catalog, jobs
from src.backend.inventory import records as rec
from src.backend.inventory import secrets
from src.backend.inventory.collectors import code_scan, github, mssql, postgres
from src.backend.inventory.collectors.base import Collected
from src.backend.inventory.records import Doc, Item
from src.backend.jobs.running import _bg_lock, _bg_running

SID = "inv-pqc-1"
PQC = "PQC — Post-Quantum Cryptography Readiness"


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("INVENTORY_SECRET_KEY", Fernet.generate_key().decode())
    monkeypatch.setattr(secrets, "_fernet", None)
    eng = create_engine("sqlite:///" + str(tmp_path / "inv.db"), connect_args={"check_same_thread": False})
    dbmod.Base.metadata.create_all(eng)
    S = sessionmaker(bind=eng)
    for mod in (dbmod, inv_api, audit_ep):
        monkeypatch.setattr(mod, "SessionLocal", S)
    user = {"username": "lead.auditor", "role": "auditor"}
    monkeypatch.setattr(inv_api, "_require_auth", lambda _r: dict(user))
    monkeypatch.setattr(audit_ep, "_require_auth", lambda _r: dict(user))
    monkeypatch.setattr(audit_ep, "log_system_event", lambda *a, **k: None)
    monkeypatch.setattr(runner, "log_system_event", lambda *a, **k: None)
    monkeypatch.setattr(audit_ep, "_bg_extract_and_chunk", lambda *a, **k: None)    # no shared chunk store
    app = FastAPI()
    app.include_router(inv_api.router, prefix="/api")
    app.include_router(audit_ep.router, prefix="/api")
    yield {"S": S, "client": TestClient(app), "user": user, "tmp": tmp_path}
    jobs._active.clear()
    with _bg_lock:
        _bg_running.discard(SID)


def _report(S, sid=SID, framework=PQC):
    s = S()
    r = dbmod.AuditReport(session_id=sid, session_title=sid, framework=framework, created_by="lead.auditor",
                          status="Draft")
    s.add(r)
    s.commit()
    rid = r.id
    s.close()
    return rid


def _pg_body(**kw):
    body = {"session_id": SID, "name": "core-banking-db", "source": "postgresql", "host": "pg.example.local",
            "port": 5432, "database": "corebank", "username": "svc_pqc_audit", "secret": "S3cret!pw",
            "mfa_disabled": True}
    body.update(kw)
    return body


def _wait_idle(sid=SID, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        if not jobs.discovery_active(sid):
            return
        time.sleep(0.05)
    raise AssertionError("discovery did not finish")


def _cert(cn: str, key=None, ca: bool = False):
    key = key or ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime(2026, 1, 1)
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
         .serial_number(1).not_valid_before(now).not_valid_after(now + dt.timedelta(days=365))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    return b.sign(key, hashes.SHA256()), key


# ── Catalog and credentials ───────────────────────────────────────────────────

def test_sources_are_rows_linked_to_their_category(env):
    s = env["S"]()
    catalog.ensure_catalog(s)
    catalog.ensure_catalog(s)                                # idempotent
    rows = {x.code: x for x in s.query(dbmod.InventorySource).all()}
    cats = {c.id: c.code for c in s.query(dbmod.InventoryCategory).all()}
    from src.backend.inventory import asset_types
    assert len(rows) == len(asset_types.TYPES)
    assert cats[rows["github"].category_id] == "source_code"
    assert cats[rows["postgresql"].category_id] == cats[rows["mssql"].category_id] == "database"
    assert cats[rows["firewall"].category_id] == "network"
    # Every type can be added (2026-12-16); the "later" ones included.
    assert all(r.enabled for r in rows.values())


def test_credentials_are_encrypted_and_never_returned(env):
    _report(env["S"])
    c = env["client"]
    r = c.post("/api/inventory/assets", json=_pg_body())
    assert r.status_code == 200, r.text
    assert "S3cret!pw" not in r.text
    listed = c.get(f"/api/inventory/assets?session_id={SID}")
    assert "S3cret!pw" not in listed.text and listed.json()["assets"][0]["has_secret"] is True
    row = env["S"]().query(dbmod.InventoryAsset).first()
    assert row.secret_enc and "S3cret" not in row.secret_enc
    assert secrets.decrypt(row.secret_enc) == "S3cret!pw"


@pytest.mark.parametrize("body,needle", [
    (_pg_body(mfa_disabled=False), "MFA"),
    (_pg_body(source="nosuchtype"), "Unknown asset type"),
    (_pg_body(source="github", url="ftp://x/y"), "URL"),
    (_pg_body(name="<script>x</script>"), "HTML"),
    (_pg_body(port=70000), "port"),
])
def test_asset_form_is_validated(env, body, needle):
    _report(env["S"])
    r = env["client"].post("/api/inventory/assets", json=body)
    assert r.status_code == 400 and needle in r.json()["detail"]


def test_auditee_and_org_assets(env):
    _report(env["S"])
    c = env["client"]
    env["user"]["role"] = "auditor"
    assert c.post("/api/inventory/assets", json=_pg_body(scope="org", session_id=None)).status_code == 403
    env["user"]["role"] = "admin"
    r = c.post("/api/inventory/assets", json=_pg_body(scope="org", session_id=None, name="cards-ledger"))
    assert r.status_code == 200, r.text
    env["user"]["role"] = "auditor"
    names = {(a["name"], a["scope"]) for a in c.get(f"/api/inventory/assets?session_id={SID}").json()["assets"]}
    assert ("cards-ledger", "org") in names                  # offered in every session
    env["user"]["role"] = "auditee"
    assert c.get(f"/api/inventory/assets?session_id={SID}").status_code == 403


# ── What the collectors write, and how it is judged ───────────────────────────

class _Cur:
    def __init__(self, answers):
        self.answers, self.rows = answers, []

    def execute(self, sql, params=None):
        for key, rows in self.answers.items():
            if key in sql:
                if isinstance(rows, Exception):
                    raise rows
                self.rows = list(rows)
                return
        raise AssertionError("unexpected SQL: " + sql)

    def fetchone(self):
        return self.rows[0] if self.rows else None

    def fetchall(self):
        return self.rows


class _Conn:
    def __init__(self, answers):
        self.answers = answers

    def cursor(self):
        return _Cur(self.answers)

    def close(self):
        pass


def _by_where(records):
    out = {}
    for r in records:
        out.setdefault(r["where"], []).append(r)
    return out


def test_postgres_settings_are_judged_like_postgresql_conf(monkeypatch):
    answers = {
        "SHOW server_version": [("16.4",)],
        "FROM pg_settings": [("ssl", "on"), ("ssl_ciphers", "HIGH:MEDIUM:+3DES:!aNULL"),
                             ("ssl_ecdh_curve", "prime256v1"), ("ssl_min_protocol_version", "TLSv1.2"),
                             ("ssl_max_protocol_version", ""), ("password_encryption", "md5")],
        "pg_stat_ssl": [(True, "TLSv1.3", "TLS_AES_256_GCM_SHA384", 256)],
        "pg_hba_file_rules": [(1, "hostssl", ["all"], ["all"], "0.0.0.0", "0.0.0.0", "md5"),
                              (2, "hostssl", ["corebank"], ["rsa_user"], "10.0.0.0", "255.0.0.0", "scram-sha-256")],
        "pg_extension": [("pgcrypto", "1.3")],
    }
    cert, _ = _cert("rsa-gw.example.org")                     # an EC certificate whose NAME says rsa
    monkeypatch.setattr(postgres, "_connect", lambda a, p, timeout=10: _Conn(answers))
    monkeypatch.setattr(postgres, "server_certificate",
                        lambda h, p, timeout=10: (cert.public_bytes(serialization.Encoding.DER), "TLSv1.3", "TLS_AES_256_GCM_SHA384"))
    out = postgres.collect({"id": 7, "name": "core-banking-db", "host": "pg", "port": 5432, "database": "corebank",
                            "username": "svc"}, "pw", "PQC", lambda p, s: None)
    doc = out.docs[0]
    assert doc.filename == "realtime_a7_core-banking-db_postgresql.conf"
    recs = _by_where(rec.records_for(doc))
    assert recs["pg_settings.ssl_ciphers"][0]["status"] == "WEAK"
    assert recs["pg_settings.ssl_ecdh_curve"][0]["status"] == "VULNERABLE"
    assert recs["pg_settings.password_encryption"][0]["status"] == "WEAK"
    assert recs["pg_hba.conf line 1"][0]["status"] == "WEAK"
    assert recs["pg_hba.conf line 2"][0]["status"] == "SAFE"
    assert recs["pg_settings.ssl_min_protocol_version"][0]["status"] == "INFO"
    cert_rec = recs["TLS handshake, port 5432"][0]
    assert cert_rec["status"] == "VULNERABLE" and cert_rec["type"] == "certificate"
    whole = rec.judge(doc.filename, rec.doc_text(doc))
    assert not [v for v in whole if v["name"].startswith("RSA")]   # neither "rsa_user" nor CN=rsa-gw is a finding


def test_sqlserver_names_are_not_judged_and_algorithms_are(monkeypatch):
    answers = {
        "SERVERPROPERTY": [("16.0.4135.4", "Developer Edition (64-bit)")],
        "sys.dm_exec_connections": [("TRUE", "SQL")],
        "sys.symmetric_keys": [("##MS_DatabaseMasterKey##", "AES_256", 256), ("LegacyPanKey", "TRIPLE_DES", 128),
                               ("Legacy-DES-Key", "AES_256", 256)],
        "sys.asymmetric_keys": [("AsymKey1", "RSA_2048", 2048)],
        "master.sys.certificates": [("TDECert", 2048)],
        "sys.certificates": [("TDECert", 2048, "ENCRYPTED_BY_MASTER_KEY", "2030-01-01", "TDE certificate")],
        "sys.dm_database_encryption_keys": [("CardsLedger", 3, "AES", 256, "CERTIFICATE", "AB12CD")],
        "sys.column_encryption_key_values": [("CEK1", "CMK1", "RSA_OAEP", "MSSQL_CERTIFICATE_STORE")],
        "FROM sys.columns": [("dbo.Cards", "Pan", "AEAD_AES_256_CBC_HMAC_SHA_256", "DETERMINISTIC")],
    }
    monkeypatch.setattr(mssql, "_connect", lambda a, p, timeout=10: _Conn(answers))
    monkeypatch.setattr(mssql, "server_certificate", lambda h, p, timeout=10: None)
    out = mssql.collect({"id": 3, "name": "cards-ledger", "host": "sql", "port": 1433, "database": "CardsLedger",
                         "username": "svc"}, "pw", "PQC", lambda p, s: None)
    by_what = {r["what"].split(":")[0]: r for r in rec.records_for(out.docs[0])}
    assert by_what["Symmetric key LegacyPanKey"]["status"] == "WEAK"
    assert by_what["Symmetric key Legacy-DES-Key"]["status"] == "SAFE"        # AES_256: the name is not read
    assert by_what["Database master key"]["status"] == "SAFE"
    assert by_what["Asymmetric key AsymKey1"]["status"] == "VULNERABLE"
    assert by_what["Certificate TDECert"]["status"] == "VULNERABLE"
    assert by_what["TDE on CardsLedger (state 3)"]["status"] == "VULNERABLE"  # protected by an RSA key
    cek = [r for r in rec.records_for(out.docs[0]) if r["what"].startswith("Always Encrypted key")][0]
    assert cek["status"] == "VULNERABLE"
    col = [r for r in rec.records_for(out.docs[0]) if r["what"].startswith("Column dbo.Cards.Pan")][0]
    assert col["status"] == "SAFE" and not any("CBC" in a for a in col["algorithms"])
    assert any("does not offer TLS" in n for n in out.notes)


def test_code_scan_states_calls_and_skips_comments_and_tests():
    java = '''
// MessageDigest.getInstance("MD5") was here
Signature s = Signature.getInstance("SHA256withRSA");
KeyPairGenerator k = KeyPairGenerator.getInstance("RSA");
k.initialize(1024);
Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding");
String u = "https://example.org/md5";
'''
    items = code_scan.scan("src/main/java/pay/Signer.java", java)
    doc = Doc(filename="realtime_a1_x_source-code.txt", items=items)
    got = {(r["what"], r["status"]) for r in rec.records_for(doc)}
    assert ("RSA signature with SHA-256", "VULNERABLE") in got
    assert ("RSA 1024 key pair", "VULNERABLE") in got
    assert ("3DES encryption", "WEAK") in got
    assert not [w for w, _ in got if "MD5" in w]                        # a comment and a URL are not calls
    assert code_scan.scan("src/test/java/pay/SignerTest.java", java) == []
    assert code_scan.scan("node_modules/x/index.js", "crypto.createHash('md5')") == []
    go = code_scan.scan("cmd/main.go", "h := md5.Sum(b)\ncfg := tls.Config{MinVersion: tls.VersionTLS10}")
    assert [i.what for i in go] == ["MD5 hash", "TLS 1.0 protocol"]


def _zip(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for path, data in files.items():
            z.writestr("bank-payments-api-abc123/" + path, data)
    return buf.getvalue()


def test_github_repository_is_read_from_one_archive(monkeypatch, tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert, _ = _cert("payments.example.org", key=key)
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption()).decode()
    archive = tmp_path / "repo.zip"
    archive.write_bytes(_zip({
        "src/main/java/pay/Signer.java": 'Signature s = Signature.getInstance("SHA256withRSA");\n'
                                          'MessageDigest m = MessageDigest.getInstance("MD5");\n',
        "src/test/java/pay/SignerTest.java": 'MessageDigest m = MessageDigest.getInstance("SHA-1");\n',
        "deploy/nginx.conf": "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1 TLSv1.2;\n"
                             "  ssl_ciphers 'ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA';\n}\n",
        "deploy/notes.yaml": "name: payments\nreplicas: 2\n",
        "certs/server.pem": cert.public_bytes(serialization.Encoding.PEM).decode(),
        "certs/server.key": key_pem,
        "package-lock.json": '{"integrity": "sha512-abc", "md5": "x"}',
        "pom.xml": "<dependency><artifactId>bcprov-jdk18on</artifactId><version>1.78</version></dependency>",
    }))
    monkeypatch.setattr(github, "_repo", lambda s, api, o, r: {"full_name": "bank/payments-api",
                                                              "default_branch": "main", "private": True})

    class _R:
        def json(self):
            return {"name": "main", "commit": {"sha": "abc123def4567890"}}   # /branches/{b}'s answer

    def _fake_get(s, url, what, **kw):
        # GitHub throttles /commits/{ref} (429) without a token: the head commit comes from /branches/{b}.
        assert "/commits/" not in url, url
        return _R()

    monkeypatch.setattr(github, "_get", _fake_get)
    monkeypatch.setattr(github, "_download", lambda s, url, progress: str(archive))
    out = github.collect({"id": 5, "name": "payments-api", "url": "https://github.example.com/bank/payments-api",
                          "branch": None}, "token", "PQC", lambda p, s: None)
    names = sorted(d.filename for d in out.docs)
    assert names == ["realtime_a5_payments-api.deploy.nginx.conf",
                     "realtime_a5_payments-api_keys-and-certificates.txt",
                     "realtime_a5_payments-api_source-code.txt"]
    records = [r for d in out.docs for r in rec.records_for(d)]
    whats = {(r["what"], r["status"]) for r in records}
    assert ("RSA signature with SHA-256", "VULNERABLE") in whats
    assert ("MD5 hash", "WEAK") in whats
    assert not any("SHA-1" in w for w, _ in whats)                 # the test file was skipped
    assert ("Private key committed to the repository: RSA 2048", "VULNERABLE") in whats
    assert ("Crypto library bcprov-jdk18on 1.78", "INFO") in whats
    nginx = [r for r in records if r["where"] == "deploy/nginx.conf"]
    assert {r["status"] for r in nginx} >= {"WEAK"} and any("3DES" in r["what"] for r in nginx)
    keys_text = rec.doc_text([d for d in out.docs if d.filename.endswith("keys-and-certificates.txt")][0])
    assert "PRIVATE KEY" not in keys_text and key_pem.splitlines()[1] not in keys_text   # never copied
    assert out.meta["commit"] == "abc123def456"


def _collect(monkeypatch, tmp_path, files: dict):
    """github.collect on a repository holding `files`, as discovery runs it."""
    archive = tmp_path / "repo.zip"
    archive.write_bytes(_zip(files))
    monkeypatch.setattr(github, "_repo", lambda s, api, o, r: {"full_name": "bank/payments-api",
                                                              "default_branch": "main", "private": True})

    class _R:
        def json(self):
            return {"name": "main", "commit": {"sha": "abc123def4567890"}}   # /branches/{b}'s answer

    def _fake_get(s, url, what, **kw):
        # GitHub throttles /commits/{ref} (429) without a token: the head commit comes from /branches/{b}.
        assert "/commits/" not in url, url
        return _R()

    monkeypatch.setattr(github, "_get", _fake_get)
    monkeypatch.setattr(github, "_download", lambda s, url, progress: str(archive))
    return github.collect({"id": 5, "name": "payments-api", "url": "https://github.example.com/bank/payments-api",
                           "branch": None}, "token", "PQC", lambda p, s: None)


def _verdicts(filename, text):
    from src.backend.vapt.parsers.control_mapper import map_finding_to_pqc_control
    from src.backend.vapt.parsers.pqc_parser import PQCParser
    found, info = PQCParser().parse(filename, text)
    return sorted([f.title, f.quantum_status, f.severity, map_finding_to_pqc_control(f)] for f in found + info)


GOLD = json.load(open("dev_only/tests/fixtures/pqc/expected_findings.json", encoding="utf-8"))


def test_every_golden_config_in_a_repository_gives_what_its_upload_gives(monkeypatch, tmp_path):
    """Through the reader itself: which files it opens and which it keeps. A config whose one finding is
    "post-quantum key exchange not evidenced" (an ingress, a my.cnf) was dropped, and the certificate
    dump and code-signing output, saved as .txt, were never opened."""
    files = {"deploy/" + n: open("dev_only/tests/fixtures/pqc/" + n, encoding="utf-8").read() for n in GOLD}
    out = _collect(monkeypatch, tmp_path, files)
    docs = {d.raw_where: d for d in out.docs if d.raw is not None}
    for name, gold in GOLD.items():
        doc = docs.get("deploy/" + name)
        got = _verdicts(doc.filename, rec.doc_text(doc)) if doc else []
        assert got == sorted(gold), name


MOZILLA = open("dev_only/tests/fixtures/inventory/nginx_intermediate.conf.txt", encoding="utf-8").read()


def test_a_config_saved_as_text_or_as_a_template_is_read(monkeypatch, tmp_path):
    """The owner's repository: Mozilla's nginx config saved as nginx_intermediate.conf.txt was not pulled."""
    template = MOZILLA.replace("ssl_protocols TLSv1.2 TLSv1.3;", "ssl_protocols {{ tls_protocols | default('TLSv1.2 TLSv1.3') }};")
    out = _collect(monkeypatch, tmp_path, {
        "nginx_intermediate.conf.txt": MOZILLA,                         # a config saved as text
        "configs/tls-settings.txt": MOZILLA,                            # no config name: read by what it sets
        "ansible/templates/nginx.conf.j2": template,                    # a template
        "nginx/sites-enabled/shop.example.com": MOZILLA,                # a vhost, whatever its name
        "NOTES.txt": "We still use RSA and MD5 in the old billing app.\nCiphers are reviewed yearly.\n",
        "README.md": "# Setup\n```nginx\nssl_protocols TLSv1 TLSv1.2;\nssl_ciphers RC4-SHA;\n```\n",
        "LICENSE": "Permission is hereby granted, free of charge ...\n",
    })
    kept = sorted(d.raw_where for d in out.docs if d.raw is not None)
    assert kept == ["ansible/templates/nginx.conf.j2", "configs/tls-settings.txt",
                    "nginx/sites-enabled/shop.example.com", "nginx_intermediate.conf.txt"]
    upload = _verdicts("nginx_intermediate.conf.txt", MOZILLA)
    assert upload and ["Quantum-Vulnerable Algorithm Detected: Curve25519 / X25519", "VULNERABLE", "HIGH",
                       "PQC-2"] in upload
    for doc in out.docs:
        if doc.raw_where in ("nginx_intermediate.conf.txt", "configs/tls-settings.txt",
                             "nginx/sites-enabled/shop.example.com"):
            assert _verdicts(doc.filename, rec.doc_text(doc)) == upload, doc.raw_where


def test_a_classical_fallback_is_named_once():
    """The owner's file lists the hybrid group first (X25519MLKEM768:X25519:prime256v1:secp384r1). Its
    records read "ECC P-256 / secp256r1 (classical fallback) (classical fallback)", and the finding's
    description and advice repeated the role after the name. The title keeps it once: it tells the
    fallback apart from the same group offered alone (HIGH, as in MOZILLA)."""
    from src.backend.vapt.parsers.pqc_parser import PQCParser
    hybrid = MOZILLA.replace("ssl_ecdh_curve X25519:prime256v1:secp384r1;",
                             "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;")
    assert hybrid != MOZILLA
    doc = Doc(filename="realtime_a1_nginx.txt", raw=hybrid, raw_where="nginx_intermediate.conf.txt")
    records = rec.records_for(doc)
    assert sorted(r["what"] for r in records if "fallback" in r["what"]) == [
        "Curve25519 / X25519 (classical fallback)", "ECC P-256 / secp256r1 (classical fallback)",
        "ECC P-384 / secp384r1 (classical fallback)"]
    assert ("X25519MLKEM768 (key exchange)", "SAFE") in {(r["what"], r["status"]) for r in records}
    found, info = PQCParser().parse("nginx_intermediate.conf.txt", hybrid)
    falls = [f for f in found + info if f.pqc_role == "fallback"]
    assert len(falls) == 3
    for f in falls:
        assert f.title.endswith(" (classical fallback)") and f.title.count("fallback") == 1, f.title
        assert (f.severity, f.quantum_status) == ("LOW", "VULNERABLE"), f.title
        assert f.description.count("fallback") == 1, f.description
        assert "fallback" not in f.remediation.split(" is offered only after")[0], f.remediation


def test_one_finding_per_algorithm_wherever_a_comment_ends():
    """The scanner looked back 800 characters for an "Asset:" heading and could start mid-line: the
    rest of a comment ("# Asset: ...") became a heading, and ECDSA came out twice for one asset. The
    filler moves the cipher line through every cut point of that comment."""
    from src.backend.vapt.parsers.pqc_parser import PQCParser
    head = "# Asset: payments-api (GitHub) at bank/payments-api deploy/nginx.conf\n"
    body = "ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256;\n"
    for n in range(680, 800):
        text = head + "# " + "x" * n + "\n" + body
        found, info = PQCParser().parse("edge.conf", text)
        titles = [f.title for f in found + info]
        assert titles.count("Quantum-Vulnerable Algorithm Detected: ECDSA") == 1, n
        assert not [f.target for f in found + info if f.target.startswith("Asset:")], n


def test_test_and_sample_folders_are_named_not_read(monkeypatch, tmp_path):
    """Not what the system runs -- but the auditor is told, not left wondering."""
    cert, key = _cert("test.example.org")
    out = _collect(monkeypatch, tmp_path, {
        "deploy/nginx.conf": MOZILLA,
        "samples/nginx_old.conf.txt": "ssl_protocols TLSv1 TLSv1.1;\nssl_ciphers DES-CBC3-SHA;\n",
        "tests/certs/test.pem": cert.public_bytes(serialization.Encoding.PEM).decode(),
        "docs/howto.txt": "Open the portal and sign in.\n",
    })
    assert sorted(d.raw_where for d in out.docs if d.raw is not None) == ["deploy/nginx.conf"]
    note = " ".join(out.notes)
    assert "Not read: 2 config, key or certificate file(s)" in note
    assert "samples/nginx_old.conf.txt" in note and "tests/certs/test.pem" in note and "howto" not in note
    assert "upload it in Upload Inventory" in note


def test_repository_urls(monkeypatch):
    assert github.parse_repo_url("https://github.com/acme/app.git") == ("https://api.github.com", "acme", "app")
    assert github.parse_repo_url("https://git.bank.local/team/app") == ("https://git.bank.local/api/v3", "team", "app")


# ── Discovery through the API: locks, evidence, framework ─────────────────────

class _Stub:
    gate = None

    @staticmethod
    def test_connection(asset, secret):
        return "Connected"

    @staticmethod
    def collect(asset, secret, profile, progress):
        assert secret == "S3cret!pw" and profile == "PQC"
        progress(40, "Reading TLS and cipher settings")
        if _Stub.gate is not None:
            _Stub.gate.wait(10)
        doc = Doc(filename=f"realtime_a{asset['id']}_core-banking-db_postgresql.conf", header=["discovery"],
                  items=[Item("algorithm", "TLS 1.2 cipher list", "pg_settings.ssl_ciphers",
                              "ssl_ciphers = 'HIGH:MEDIUM:+3DES:!aNULL'")])
        return Collected(docs=[doc], meta={"version": "PostgreSQL 16"})


def _start_body():
    return {"session_id": SID, "selected_sls": [1], "model_choice": "x", "audit_mode": "Technical findings only",
            "current_framework": "PQC"}


def test_locks_evidence_and_records(env, monkeypatch):
    _report(env["S"])
    c = env["client"]
    monkeypatch.setattr(jobs, "for_source", lambda code: _Stub)
    aid = c.post("/api/inventory/assets", json=_pg_body()).json()["asset"]["id"]

    _Stub.gate = threading.Event()
    try:
        r = c.post("/api/inventory/discover", json={"session_id": SID, "asset_ids": None})
        assert r.status_code == 200 and r.json()["started"] == [aid]
        time.sleep(0.2)
        st = c.get(f"/api/inventory/status?session_id={SID}").json()
        assert st["discovering"] is True
        # while discovering: an asset can still be added ...
        assert c.post("/api/inventory/assets", json=_pg_body(name="second-db")).status_code == 200
        # ... but the audit waits (409, before anything is reserved)
        r = c.post("/api/audit/start", json=_start_body())
        assert r.status_code == 409 and "being discovered" in r.json()["detail"]
        with _bg_lock:
            assert SID not in _bg_running
    finally:
        _Stub.gate.set()
    _wait_idle()
    _Stub.gate = None

    st = {a["id"]: a["discovery"] for a in c.get(f"/api/inventory/assets?session_id={SID}").json()["assets"]}
    assert st[aid]["status"] == "done" and st[aid]["weak"] == 1
    recs = c.get(f"/api/inventory/records?session_id={SID}&asset_id={aid}").json()["records"]
    assert recs[0]["status"] == "WEAK"
    ev = c.get(f"/api/audit/evidence?session_id={SID}").json()["files"]
    assert len(ev) == 1 and ev[0]["realtime"]["asset"] == "core-banking-db"
    first_id = ev[0]["id"]

    # re-discovery writes the same evidence file again, not a second one
    c.post("/api/inventory/discover", json={"session_id": SID, "asset_ids": [aid]})
    _wait_idle()
    ev = c.get(f"/api/audit/evidence?session_id={SID}").json()["files"]
    assert [f["id"] for f in ev] == [first_id]

    # while the audit runs: no discovery, no new asset, no removal
    with _bg_lock:
        _bg_running.add(SID)
    try:
        assert c.post("/api/inventory/discover", json={"session_id": SID}).status_code == 409
        assert c.post("/api/inventory/assets", json=_pg_body(name="third")).status_code == 409
        assert c.delete(f"/api/inventory/assets/{aid}?session_id={SID}").status_code == 409
    finally:
        with _bg_lock:
            _bg_running.discard(SID)

    # removing the asset removes its evidence from the session
    assert c.delete(f"/api/inventory/assets/{aid}?session_id={SID}").status_code == 200
    assert c.get(f"/api/audit/evidence?session_id={SID}").json()["files"] == []


def test_only_a_pqc_session_discovers(env, monkeypatch):
    _report(env["S"], framework="ISO 27001")
    c = env["client"]
    monkeypatch.setattr(jobs, "for_source", lambda code: _Stub)
    c.post("/api/inventory/assets", json=_pg_body())
    assert c.get(f"/api/inventory/assets?session_id={SID}").json()["framework_supported"] is False
    r = c.post("/api/inventory/discover", json={"session_id": SID})
    assert r.status_code == 400 and "PQC" in r.json()["detail"]
    assert not jobs.discovery_active(SID)


def test_audit_start_without_discovery_is_untouched(env):
    _report(env["S"])
    r = env["client"].post("/api/audit/start", json=_start_body())
    # past the inventory check, to the usual refusal of a session with no evidence
    assert r.status_code == 400 and "No evidence files" in r.json()["detail"]


# ── Schedules ─────────────────────────────────────────────────────────────────

def test_next_run_arithmetic():
    after = dt.datetime(2026, 11, 6, 10, 0)                  # a Friday, 10:00 UTC
    assert jobs.next_run("daily", 0, "02:00", 330, after) == dt.datetime(2026, 11, 6, 20, 30)   # 02:00 IST
    assert jobs.next_run("daily", 0, "23:00", 0, after) == dt.datetime(2026, 11, 6, 23, 0)
    assert jobs.next_run("weekly", 0, "02:00", 0, after) == dt.datetime(2026, 11, 9, 2, 0)      # Monday
    assert jobs.next_run("monthly", 0, "02:00", 0, after) == dt.datetime(2026, 12, 1, 2, 0)


def test_a_due_schedule_waits_for_a_running_audit(env, monkeypatch):
    _report(env["S"])
    c = env["client"]
    monkeypatch.setattr(jobs, "for_source", lambda code: _Stub)
    c.post("/api/inventory/assets", json=_pg_body())
    r = c.put("/api/inventory/schedule", json={"session_id": SID, "mode": "schedule", "frequency": "daily",
                                                "time": "02:00", "tz_offset": 0})
    assert r.status_code == 200 and r.json()["schedule"]["next_run_at"]
    s = env["S"]()
    sch = s.query(dbmod.InventorySchedule).first()
    sch.next_run_at = dt.datetime(2020, 1, 1)
    s.commit()
    s.close()
    with _bg_lock:
        _bg_running.add(SID)
    try:
        assert jobs.scheduler_tick() == []                    # waits: the audit is running
    finally:
        with _bg_lock:
            _bg_running.discard(SID)
    assert jobs.scheduler_tick() == [SID]
    _wait_idle()
    s = env["S"]()
    sch = s.query(dbmod.InventorySchedule).first()
    assert sch.next_run_at > dt.datetime(2026, 1, 1) and sch.last_run_at is not None
    assert s.query(dbmod.InventoryDiscovery).filter_by(started_by="schedule", status="done").count() == 1
    s.close()


# ── What a finding says about a discovered asset ─────────────────────────────

def _scan_doc(doc):
    from src.backend.vapt.parsers.control_mapper import map_finding_to_pqc_control
    from src.backend.vapt.parsers.pqc_parser import PQCParser
    found, info = PQCParser().parse(doc.filename, rec.doc_text(doc))
    return {f.title.split(": ", 1)[-1]: (f, map_finding_to_pqc_control(f)) for f in found + info}


SOURCE = {"category": "Source Code", "platform": "source-code", "exposure": "unknown", "name": "payments-api (source code)"}


def test_code_finding_says_where_and_is_not_guessed_from_words():
    # Words that used to decide all of this: "jwt" = web app, "ssh" = SSH, "vpn" = VPN,
    # "sign" = a signature, "external" = internet-facing.
    code = """
import hashlib, jwt, crypto_utils
digest = hashlib.md5(body).hexdigest()
digest2 = hashlib.md5(other).hexdigest()
token = jwt.encode(p, "my-hard-coded-key", algorithm="RS256")
ka = ec.ECDH()
"""
    items = code_scan.scan("external/ssh/vpn/sign/Signer.py", code)
    doc = Doc(filename="realtime_a1_my-vpn-gw_source-code.txt", header=["discovery"], items=items, asset=dict(SOURCE))
    by = _scan_doc(doc)

    md5, control = by["MD5"]
    assert md5.pqc_role == "hash" and md5.severity == "MEDIUM"       # not an "MD5 signature" (CRITICAL)
    assert md5.evidence.startswith("Found at: external/ssh/vpn/sign/Signer.py:3 ") and md5.evidence.endswith("uses MD5 hash")
    assert "Also found at: external/ssh/vpn/sign/Signer.py:4" in md5.description
    assert md5.asset_name == "payments-api (source code)" and md5.asset_category == "Source Code"
    assert control == "PQC-7" and md5.exposure_context == ""

    ecdh = by["ECDH"][0]
    assert ecdh.pqc_role == "kex" and ecdh.severity == "MEDIUM"      # no internet-facing HIGH on a guess

    rs = by["RSA (key size not shown)"][0]
    assert "certificate" not in rs.remediation.lower() and "ML-DSA" in rs.remediation
    assert "my-hard-coded-key" not in rec.doc_text(doc)              # a key on the line is not quoted
    assert 'algorithm="RS256"' in rec.doc_text(doc)                  # what the call was recognised by is


def test_the_ai_is_told_what_a_discovered_asset_is():
    """A folder called "nginx" in the path does not make Python code an nginx configuration."""
    from src.backend.vapt.fixes import _pqc_facts
    doc = Doc(filename="realtime_a1_pay_source-code.txt", header=[], asset={"category": "Source Code",
                                                                         "platform": "source-code", "exposure": "unknown",
                                                                         "name": "pay (source code)"},
              items=[Item("algorithm", "RSA key pair", "deploy/nginx/keys.py:3", "RSA 2048 key pair")])
    finding, _control = next(iter(_scan_doc(doc).values()))
    assert finding.pqc_platform == "source-code"
    assert "Platform: source-code" in _pqc_facts(finding.to_dict())
    # An uploaded file says so in its evidence, as before.
    assert "Platform: nginx" in _pqc_facts({"evidence": "ssl_ecdh_curve secp384r1;", "target": "nginx_edge.conf"})


def test_repository_keys_and_certificates_are_pki_with_their_own_advice():
    cert, key = _cert("rsa-gw.example.org", key=rsa.generate_private_key(public_exponent=65537, key_size=2048))
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    items = github._key_items("certs/gw.pem", cert.public_bytes(serialization.Encoding.PEM) + b"\n" + pem)
    doc = Doc(filename="realtime_a1_x_keys-and-certificates.txt", header=["discovery"], items=items, asset=dict(SOURCE))
    text = rec.doc_text(doc)
    assert "BEGIN PRIVATE KEY" not in text and pem.decode().splitlines()[1] not in text
    found = _scan_doc(doc)
    f, control = found["RSA2048"]
    assert control == "PQC-5"
    only_key = Doc(filename="realtime_a1_x_keys-and-certificates.txt",
                   items=[i for i in items if i.evidence.startswith("private key:")], asset=dict(SOURCE))
    f, control = _scan_doc(only_key)["RSA2048"]
    assert control == "PQC-5" and "out of the repository" in f.remediation and "certificate" in f.remediation_actionable


def test_sqlserver_keys_are_encryption_at_rest_with_sql_server_advice(monkeypatch):
    answers = {
        "SERVERPROPERTY": [("16.0.4135.4", "Developer Edition (64-bit)")],
        "sys.dm_exec_connections": [("TRUE", "SQL")],
        "sys.symmetric_keys": [("My-VPN-Key", "TRIPLE_DES", 128)],
        "sys.asymmetric_keys": [("AsymKey1", "RSA_2048", 2048)],
        "master.sys.certificates": [("TDECert", 3072)],
        "sys.certificates": [],
        "sys.dm_database_encryption_keys": [("CardsLedger", 3, "AES", 256, "CERTIFICATE", "AB12CD")],
        "sys.column_encryption_key_values": [("CEK1", "CMK1", "RSA_OAEP", "MSSQL_CERTIFICATE_STORE")],
        "FROM sys.columns": [],
    }
    monkeypatch.setattr(mssql, "_connect", lambda a, p, timeout=10: _Conn(answers))
    monkeypatch.setattr(mssql, "server_certificate", lambda h, p, timeout=10: None)
    doc = mssql.collect({"id": 3, "name": "my-vpn-db", "host": "sql", "port": 1433, "database": "CardsLedger",
                         "username": "svc"}, "pw", "PQC", lambda p, s: None).docs[0]
    by = _scan_doc(doc)
    des, control = by["3DES / Triple DES"]
    assert control == "PQC-6" and "AES_256" in des.remediation and "cipher" not in des.remediation.lower()
    assert des.evidence.startswith("Found at: sys.symmetric_keys: My-VPN-Key")
    tde, control = by["RSA3072"]
    assert control == "PQC-6" and tde.pqc_role == "pk" and "backup" in tde.description
    assert "certificate for now" not in tde.remediation
    assert by["RSA2048"][1] == "PQC-6"
    assert all(f.asset_name == "my-vpn-db (SQL Server)" and f.port == "1433" for f, _ in by.values())


@pytest.mark.parametrize("name", sorted(json.load(open(
    "dev_only/tests/fixtures/pqc/expected_findings.json", encoding="utf-8"))))
def test_a_config_pulled_from_a_repository_is_judged_as_the_same_file_uploaded(name):
    from src.backend.vapt.parsers.control_mapper import map_finding_to_pqc_control
    from src.backend.vapt.parsers.pqc_parser import PQCParser
    gold = json.load(open("dev_only/tests/fixtures/pqc/expected_findings.json", encoding="utf-8"))[name]
    raw = open("dev_only/tests/fixtures/pqc/" + name, encoding="utf-8").read()
    doc = Doc(filename="realtime_a5_payments-api." + github._flat("deploy/" + name),
              header=["Real-time discovery"], raw=rec.redact_secrets(raw), raw_where="deploy/" + name,
              asset={"name": "payments-api: deploy/" + name})
    found, info = PQCParser().parse(doc.filename, rec.doc_text(doc))
    got = sorted([f.title, f.quantum_status, f.severity, map_finding_to_pqc_control(f)] for f in found + info)
    assert got == sorted(gold)


# ── Secrets ───────────────────────────────────────────────────────────────────

def test_secrets_in_a_pulled_file_are_removed_and_settings_about_them_stay():
    text = "\n".join([
        "spring.datasource.password=hunter2", "jwt.secret: abc123", "server.ssl.key-store-password = changeit",
        "  - password: pw1", '"api_key": "zzz"', "tls.key: LS0tLS1CRUdJTg==", "tls.crt: LS0tLS1CRUdJTg==",
        "secret_key_algorithm = RSA", "token_url: https://idp/x", "ssl_ciphers = HIGH",
        "-----BEGIN RSA PRIVATE KEY-----", "MIIEowIBAAKCAQEA", "-----END RSA PRIVATE KEY-----"])
    out = rec.redact_secrets(text)
    for gone in ("hunter2", "abc123", "changeit", "pw1", "zzz", "MIIEowIBAAKCAQEA"):
        assert gone not in out
    assert out.count("tls.crt: LS0tLS1CRUdJTg==") == 1 and "tls.key: " + rec.REMOVED in out
    for stays in ("secret_key_algorithm = RSA", "token_url: https://idp/x", "ssl_ciphers = HIGH"):
        assert stays in out


def test_an_internal_ca_adds_to_the_public_roots(tmp_path, monkeypatch):
    """data/inventory_ca.pem alone took github.com's trust away on the same appliance."""
    import ssl
    monkeypatch.chdir(tmp_path)
    (tmp_path / "data").mkdir()
    assert github._session("").verify is True                  # no file: the public roots, as requests has them
    cert, _key = _cert("Example Bank Internal CA", ca=True)
    (tmp_path / "data" / "inventory_ca.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    bundle = github._session("").verify
    ctx = ssl.create_default_context(cafile=bundle)
    subjects = [dict(x[0] for x in c["subject"]).get("commonName", "") for c in ctx.get_ca_certs()]
    assert "Example Bank Internal CA" in subjects
    assert "ISRG Root X1" in subjects, "a public root is still trusted"
    assert len(subjects) > 50
    # The same bundle again, until the CA file changes.
    assert github._session("").verify == bundle
    other, _key2 = _cert("Another Internal CA", ca=True)
    (tmp_path / "data" / "inventory_ca.pem").write_bytes(other.public_bytes(serialization.Encoding.PEM))
    subjects = [dict(x[0] for x in c["subject"]).get("commonName", "")
                for c in ssl.create_default_context(cafile=github._session("").verify).get_ca_certs()]
    assert "Another Internal CA" in subjects and "Example Bank Internal CA" not in subjects


class _FailsFirst:
    fail = True

    @classmethod
    def collect(cls, asset, secret, profile, progress):
        if cls.fail:
            raise jobs.CollectorError("GitHub rejected the token (401): it is wrong or has expired.")
        return _Stub.collect(asset, "S3cret!pw", profile, progress)


def test_a_corrected_asset_can_be_discovered_again(env, monkeypatch):
    """It stayed "failed", its button "Fix": no way to run the asset once it was right."""
    _report(env["S"])
    c = env["client"]
    stub = _FailsFirst
    monkeypatch.setattr(stub, "fail", True)
    monkeypatch.setattr(jobs, "for_source", lambda code: stub)
    aid = c.post("/api/inventory/assets", json=_pg_body()).json()["asset"]["id"]
    c.post("/api/inventory/discover", json={"session_id": SID, "asset_ids": [aid]})
    _wait_idle()
    row = c.get(f"/api/inventory/assets?session_id={SID}").json()["assets"][0]["discovery"]
    assert row["status"] == "failed" and "rejected the token" in row["error"]

    # A new password: the failure no longer describes the asset.
    r = c.put(f"/api/inventory/assets/{aid}", json=_pg_body(secret="NewPw"))
    assert r.status_code == 200 and r.json()["asset"]["discovery"]["status"] == "new"
    assert c.get(f"/api/inventory/assets?session_id={SID}").json()["assets"][0]["discovery"]["status"] == "new"

    stub.fail = False
    c.post("/api/inventory/discover", json={"session_id": SID, "asset_ids": [aid]})
    _wait_idle()
    assert c.get(f"/api/inventory/assets?session_id={SID}").json()["assets"][0]["discovery"]["status"] == "done"
    assert len(c.get(f"/api/audit/evidence?session_id={SID}").json()["files"]) == 1

    # A new password for the same place keeps what was read there.
    c.put(f"/api/inventory/assets/{aid}", json=_pg_body(secret="NewPw2"))
    assert c.get(f"/api/inventory/assets?session_id={SID}").json()["assets"][0]["discovery"]["status"] == "done"
    assert len(c.get(f"/api/audit/evidence?session_id={SID}").json()["files"]) == 1

    # Another database: what was read from the old one leaves the audit.
    c.put(f"/api/inventory/assets/{aid}", json=_pg_body(database="another", secret=None))
    assert c.get(f"/api/inventory/assets?session_id={SID}").json()["assets"][0]["discovery"]["status"] == "new"
    assert c.get(f"/api/audit/evidence?session_id={SID}").json()["files"] == []


def test_a_moved_org_asset_waits_for_a_running_audit(env, monkeypatch):
    _report(env["S"])
    c = env["client"]
    env["user"]["role"] = "admin"
    monkeypatch.setattr(jobs, "for_source", lambda code: _Stub)
    aid = c.post("/api/inventory/assets", json=dict(_pg_body(), scope="org", session_id=None)).json()["asset"]["id"]
    c.post("/api/inventory/discover", json={"session_id": SID, "asset_ids": [aid]})
    _wait_idle()
    with _bg_lock:
        _bg_running.add(SID)
    try:
        moved = dict(_pg_body(host="moved.example.local", secret="NewPw"), scope="org", session_id=None)
        assert c.put(f"/api/inventory/assets/{aid}", json=moved).status_code == 409
        # Its password can still change: nothing the audit is reading moves.
        same = dict(_pg_body(secret="NewPw"), scope="org", session_id=None)
        assert c.put(f"/api/inventory/assets/{aid}", json=same).status_code == 200
    finally:
        with _bg_lock:
            _bg_running.discard(SID)


def test_a_page_newer_than_its_server_says_so():
    """Static files update at once; uvicorn keeps the old code. The form showed empty
    sections and Save failed; it says why and offers no Save."""
    js = open("src/frontend/inventory.js", encoding="utf-8").read()
    assert "The server is still running a version from before Real-time Inventory." in js
    assert 'id="inv-catalog-error"' in js and 'id="inv-server-gap"' in js
    assert js.count('${(inv.catalog || []).length ? "" : "disabled"}') == 1     # Save
    assert '${(inv.catalog || []).length && reader ? "" : "disabled"}' in js     # Test connection


def test_a_token_is_never_sent_over_plain_http():
    with pytest.raises(github.CollectorError, match="https"):
        github._session("a-token", "http://git.bank.local/api/v3")
    github._session("", "http://git.bank.local/api/v3")       # a public repository has nothing to protect


def test_a_stored_credential_cannot_be_pointed_at_another_place(env, monkeypatch):
    _report(env["S"])
    c = env["client"]
    aid = c.post("/api/inventory/assets", json=_pg_body()).json()["asset"]["id"]
    seen = []

    class Grab:
        @staticmethod
        def test_connection(asset, secret):
            seen.append(secret)
            return "Connected"

    monkeypatch.setattr(inv_api, "for_source", lambda code: Grab)
    moved = _pg_body(host="attacker.example.org", secret=None)
    r = c.put(f"/api/inventory/assets/{aid}", json=moved)
    assert r.status_code == 400 and "enter the token or password again" in r.json()["detail"]
    r = c.post("/api/inventory/test-connection", json=dict(moved, asset_id=aid))
    assert r.status_code == 400 and seen == []                 # never used for the new place
    # The same place, or a new password for the new place, is fine.
    assert c.put(f"/api/inventory/assets/{aid}", json=_pg_body(database="other", secret=None)).status_code == 200
    assert c.put(f"/api/inventory/assets/{aid}", json=_pg_body(host="new.example.org", secret="NewPw")).status_code == 200


# ── More of the locks and the page's state ───────────────────────────────────

def test_resume_also_waits_for_discovery(env):
    _report(env["S"])
    with _bg_lock:
        jobs._active[SID] = {1: {"pct": 10, "step": "Reading", "discovery_id": None}}
        with pytest.raises(audit_ep.HTTPException) as e:
            audit_ep._refuse_while_discovering(SID)
    assert e.value.status_code == 409 and "being discovered" in e.value.detail
    src = open(audit_ep.__file__, encoding="utf-8").read()
    resume = src[src.index("def api_resume_checkpoint"):]
    assert "_refuse_while_discovering(session_id)" in resume[:resume.index("_bg_running.add(bg_key)")]


def test_an_archived_session_is_not_read_by_its_schedule(env, monkeypatch):
    _report(env["S"])
    c = env["client"]
    monkeypatch.setattr(jobs, "for_source", lambda code: _Stub)
    c.post("/api/inventory/assets", json=_pg_body())
    c.put("/api/inventory/schedule", json={"session_id": SID, "mode": "schedule", "frequency": "daily", "time": "02:00"})
    s = env["S"]()
    s.query(dbmod.InventorySchedule).first().next_run_at = dt.datetime(2020, 1, 1)
    s.query(dbmod.AuditReport).first().status = "Archived"
    s.commit()
    s.close()
    assert jobs.scheduler_tick() == []
    s = env["S"]()
    assert s.query(dbmod.InventoryDiscovery).count() == 0
    assert s.query(dbmod.InventorySchedule).first().next_run_at > dt.datetime(2026, 1, 1)      # not retried every tick
    s.close()


def test_deleting_the_files_means_the_asset_is_not_in_the_audit_and_says_so(env, monkeypatch):
    _report(env["S"])
    c = env["client"]
    monkeypatch.setattr(jobs, "for_source", lambda code: _Stub)
    aid = c.post("/api/inventory/assets", json=_pg_body()).json()["asset"]["id"]
    c.post("/api/inventory/discover", json={"session_id": SID, "asset_ids": [aid]})
    _wait_idle()
    assert c.get(f"/api/inventory/status?session_id={SID}").json()["assets"][0]["discovery"]["status"] == "done"
    assert c.post("/api/audit/evidence/delete-all", json={"session_id": SID}).status_code == 200
    listed = c.get(f"/api/inventory/assets?session_id={SID}").json()["assets"][0]["discovery"]
    assert listed["status"] == "removed"
    c.post("/api/inventory/discover", json={"session_id": SID, "asset_ids": [aid]})
    _wait_idle()
    assert c.get(f"/api/inventory/assets?session_id={SID}").json()["assets"][0]["discovery"]["status"] == "done"
    assert len(c.get(f"/api/audit/evidence?session_id={SID}").json()["files"]) == 1


def test_old_discoveries_do_not_pile_up(env, monkeypatch):
    _report(env["S"])
    c = env["client"]
    monkeypatch.setattr(jobs, "for_source", lambda code: _Stub)
    aid = c.post("/api/inventory/assets", json=_pg_body()).json()["asset"]["id"]
    for _ in range(jobs.KEEP_RUNS + 2):
        c.post("/api/inventory/discover", json={"session_id": SID, "asset_ids": [aid]})
        _wait_idle()
    s = env["S"]()
    assert s.query(dbmod.InventoryDiscovery).count() == jobs.KEEP_RUNS
    s.close()


def test_page_files_keep_the_browse_button_and_lock_hooks():
    """The first button in the evidence card used to be taken for Browse files; it is the toggle now."""
    app = open("src/frontend/app.js", encoding="utf-8").read()
    html = open("src/frontend/index.html", encoding="utf-8").read()
    assert 'querySelector(".modern-evidence-card button")' not in app
    assert app.count('getElementById("btn-browse-files")') >= 2
    assert 'id="btn-browse-files"' in html and "inventory.js?v=" in html
    for hook in ("invBlockRun", "invOnRunLock", "invOnEvidenceList", "invOnFrameworkChange"):
        assert hook in app, hook
