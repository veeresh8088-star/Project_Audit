"""The owner's asset list, the migration status and the crypto inventory (CBOM), 2026-12-21.

"add these": 14 categories (HSM / KMS / PKI and IoT / OT their own), the types under them,
every asset's algorithm, key size, key exchange or signature, TLS version, certificate,
crypto library, key management, quantum vulnerability and migration status; "also i need
cbom": the same rows as a CycloneDX 1.6 file another tool reads.
"""
import json

import pytest

import src.database.db as dbmod
from src.backend.inventory import asset_types, catalog
from src.backend.vapt import pqc_cbom, pqc_evidence
from src.backend.vapt.parsers.pqc_parser import PQCParser

from test_inventory_import import SID, env  # noqa: F401  (fixture)


# ── The asset list ───────────────────────────────────────────────────────────

def test_the_owners_fourteen_categories_in_the_owners_order():
    assert [c[1] for c in asset_types.CATEGORIES] == [
        "Source Code", "Application / API", "Database", "Web / TLS Server", "Network & Security Device",
        "Key & Certificate Store", "HSM / KMS / PKI Infrastructure", "Server / Operating System",
        "Endpoint / Client Device", "Container / Orchestration", "Storage / Backup", "Cloud Account",
        "IoT / OT / Embedded Devices", "Other"]


@pytest.mark.parametrize("code,category", [
    ("hsm", "hsm_pki"), ("kms", "hsm_pki"), ("pki_ca", "hsm_pki"), ("aws_kms", "hsm_pki"),
    ("azure_key_vault", "hsm_pki"), ("gcp_kms", "hsm_pki"), ("other_hsm_pki", "hsm_pki"),
    ("secrets_vault", "crypto"), ("microservice", "application"), ("crypto_library", "application"),
    ("mobile_device", "endpoint"), ("vpn_client", "endpoint"), ("managed_kubernetes", "container"),
    ("service_mesh", "container"), ("container_image", "container"), ("private_cloud", "cloud"),
    ("hybrid_cloud", "cloud"), ("on_premises", "cloud"), ("saas", "application"), ("iot_device", "iot"),
    ("ot_scada", "iot"), ("embedded_firmware", "iot"), ("other_iot", "iot"),
])
def test_each_type_is_under_its_category(code, category):
    assert asset_types.spec(code)["category"] == category


def test_every_asset_has_a_migration_status_and_only_addressed_ones_an_exposure():
    for _c, code, _l, _p, _lg, fields, _n in asset_types.TYPES:
        keys = [f["key"] for f in fields]
        assert keys[-1] == "migration", code
        assert fields[-1]["options"] == ["Not started", "In progress", "Migrated"]
    keys_of = lambda code: [f["key"] for f in asset_types.spec(code)["fields"]]   # noqa: E731
    assert "exposure" not in keys_of("crypto_library") and "exposure" not in keys_of("azure_key_vault")
    assert "exposure" in keys_of("ot_scada") and "exposure" in keys_of("hsm")


@pytest.mark.parametrize("said,word", [("", ""), ("not started", "Not started"), ("In-Progress", "In progress"),
                                       ("ongoing", "In progress"), ("done", "Migrated"), ("MIGRATED", "Migrated"),
                                       ("maybe", None)])
def test_migration_words(said, word):
    assert asset_types.migration_word(said) == word


def test_cloud_key_services_are_read_by_their_clouds_api_and_others_by_the_network():
    from src.backend.inventory.collectors import for_source, LOGIN_ONLY
    for code, provider in (("aws_kms", "aws"), ("azure_key_vault", "azure"), ("gcp_kms", "gcp")):
        assert LOGIN_ONLY[code] == "cloud" and asset_types.reads_network(code) is False
        from src.backend.inventory.collectors import cloud
        assert cloud._as_provider({"type": code})["type"] == provider
    for code in ("ot_scada", "iot_device", "vpn_client", "microservice", "managed_kubernetes", "private_cloud"):
        assert asset_types.reads_network(code), code
    for code in ("crypto_library", "mobile_device", "hybrid_cloud"):
        assert for_source(code) is None, code


def test_a_cloud_key_service_without_its_keys_says_which_keys(env):
    from src.backend.inventory.collectors import cloud, CollectorError
    with pytest.raises(CollectorError) as e:
        cloud.test_connection({"type": "azure_key_vault", "username": "", "details": {}}, "")
    assert "client ID and client secret" in str(e.value)


def test_an_older_install_moves_its_hsm_and_renames_categories(env):
    """An install from before: HSMs under "Key & Certificate Store", the old category names."""
    s = env["S"]()
    old = dbmod.InventoryCategory(code="crypto", label="Key & Certificate Store", cbom_field="x", sort_order=5)
    app = dbmod.InventoryCategory(code="application", label="Application / Digital Channel", cbom_field="x", sort_order=8)
    s.add_all([old, app])
    s.flush()
    hsm = dbmod.InventorySource(category_id=old.id, code="hsm", label="Hardware security module (HSM)", enabled=True)
    ep = dbmod.InventorySource(category_id=old.id, code="other_endpoint", label="Other endpoint (ATM, POS, kiosk, IoT)",
                               enabled=True)
    s.add_all([hsm, ep])
    s.flush()
    s.add(dbmod.InventoryAsset(scope="session", session_id=SID, name="pay-hsm", category_id=old.id, source_id=hsm.id,
                               host="10.1.1.9"))
    s.commit()
    catalog.ensure_catalog(s)
    cats = {c.code: c for c in s.query(dbmod.InventoryCategory).all()}
    assert cats["application"].label == "Application / API"
    a = s.query(dbmod.InventoryAsset).filter_by(name="pay-hsm").one()
    assert a.category_id == cats["hsm_pki"].id
    assert s.query(dbmod.InventorySource).filter_by(code="hsm").one().category_id == cats["hsm_pki"].id
    src = s.query(dbmod.InventorySource).filter_by(code="other_endpoint").one()
    assert src.label == "Other endpoint (ATM, POS, kiosk)" and src.category_id == cats["endpoint"].id
    s.close()


def test_an_asset_keeps_its_migration_status(env):
    c = env["client"]
    r = c.post("/api/inventory/assets", json={"session_id": SID, "name": "pay-hsm", "source": "hsm",
                                              "host": "10.1.1.9", "details": {"vendor": "Thales", "migration": "in progress"}})
    assert r.status_code == 200, r.text
    a = r.json()["asset"]
    assert a["category"] == "hsm_pki" and a["details"]["migration"] == "In progress"
    bad = c.post("/api/inventory/assets", json={"session_id": SID, "name": "plc-7", "source": "ot_scada",
                                                "host": "10.30.0.7", "details": {"migration": "soon"}})
    assert bad.status_code == 400 and "Not started, In progress or Migrated" in bad.json()["detail"]


# ── The crypto inventory ─────────────────────────────────────────────────────

def _f(**kw):
    base = {"quantum_status": "VULNERABLE", "severity": "HIGH", "asset_category": "Server", "status": "Open"}
    base.update(kw)
    return base


FINDINGS = [
    _f(asset_name="pay-hsm", ca_algorithm="RSA-2048", control_name="Quantum-Vulnerable Algorithm Detected: RSA-2048",
       source_files="realtime_a1_pay-hsm_tls_443.conf",
       evidence_snippet="Target Host: x\nPlugin ID: PQC-rsa\nFound at: TLS handshake, port 443: certificate, subject "
                        "CN=hsm.bank.local, issuer CN=Bank Issuing CA, O=Bank, serial 1A2B3C, expires 2027-03-31\n"
                        "Public Key Algorithm: rsaEncryption"),
    _f(asset_name="pay-hsm", key_algorithm="X25519", control_name="Quantum-Vulnerable Algorithm Detected: X25519",
       protocol_version="TLSv1.3 / TLSv1.2", source_files="realtime_a1_pay-hsm_tls_443.conf",
       evidence_snippet="Found at: TLS handshake, port 443 (OpenSSL 3.0.13)\nTLS groups: x25519"),
    _f(asset_name="app01", control_name="Quantum-Safe Algorithm Confirmed: mlkem768x25519-sha256",
       quantum_status="SAFE", key_algorithm="mlkem768x25519-sha256", source_files="realtime_a2_app01_ssh_22.conf",
       evidence_snippet="Found at: SSH handshake, port 22: what OpenSSH_9.6 offers\nKexAlgorithms mlkem768x25519-sha256"),
    _f(asset_name="app01", control_name="Classically Weak / Deprecated Algorithm Detected: SHA-1", quantum_status="WEAK",
       source_files="upload.conf", evidence_snippet="Found at: /etc/ssh/ssh_host_rsa_key.pub\nMACs hmac-sha1"),
    _f(asset_name="app01", control_name="PQC Readiness Gap: app01 TLS - post-quantum key exchange not evidenced"),
    _f(asset_name="web-up", control_name="Classically Weak / Deprecated Algorithm Detected: TLS 1.0", quantum_status="WEAK",
       source_files="testssl.json", evidence_snippet="Found at: TLS handshake, port 443\ntls_versions = TLSv1.0"),
]
ASSETS = {1: {"id": 1, "name": "pay-hsm", "type": "hsm", "category_label": "HSM / KMS / PKI Infrastructure",
              "migration": "In progress"},
          2: {"id": 2, "name": "app01", "type": "linux_server", "category_label": "Server / Operating System",
              "migration": "Migrated"}}


def _rows():
    return {(r["asset"], r["algorithm"]): r for r in pqc_cbom.rows(FINDINGS, ASSETS)}


def test_a_row_per_algorithm_per_asset_and_no_readiness_gap():
    rs = _rows()
    assert len(rs) == 5 and not any("Readiness Gap" in a for _n, a in rs)


def test_the_fields_the_owner_asked_for():
    rs = _rows()
    rsa = rs[("pay-hsm", "RSA-2048")]
    assert rsa["key_size"] == "2048-bit" and rsa["used_for"] == "Signature / certificate key"
    assert rsa["certificate"] == "CN=hsm.bank.local; issuer CN=Bank Issuing CA, O=Bank; expires 2027-03-31; serial 1A2B3C"
    assert rsa["key_store"] == "HSM" and rsa["quantum"] == "Vulnerable" and rsa["migration"] == "In progress"
    assert rsa["category"] == "HSM / KMS / PKI Infrastructure" and rsa["library"] == "OpenSSL 3.0.13"
    x = rs[("pay-hsm", "X25519")]
    assert x["used_for"] == "Key exchange" and x["key_size"] == "256-bit" and x["tls"] == "TLSv1.3 / TLSv1.2"
    kem = rs[("app01", "mlkem768x25519-sha256")]
    assert kem["quantum"] == "Not vulnerable" and kem["key_size"] == "768 (parameter set)"
    assert kem["tls"] == "Not applicable (SSH)" and kem["library"] == "OpenSSH 9.6" and kem["migration"] == "Migrated"
    sha1 = rs[("app01", "SHA-1")]
    assert sha1["quantum"] == "Weak (classically broken)" and sha1["key_store"] == "Local file on the asset"
    up = rs[("web-up", "TLS 1.0")]
    assert up["migration"] == "Not recorded" and up["used_for"] == "Protocol" and up["key_size"] == "Not applicable"
    assert up["library"] == "Not stated" and up["certificate"] == "-"


def test_a_signature_key_is_not_given_its_hashs_size():
    f = _f(asset_name="a", ca_algorithm="ECDSA", control_name="Quantum-Vulnerable Algorithm Detected: ECDSA",
           evidence_snippet="Found at: /etc/ssl/api.crt: certificate\nSignature Algorithm: ecdsa-with-SHA256")
    assert pqc_cbom.key_size(f) == "Not stated"


def test_csv_has_the_columns_and_cannot_run_a_formula():
    rs = pqc_cbom.rows(FINDINGS + [_f(asset_name="=cmd|' /C calc'!A0", ca_algorithm="RSA-1024",
                                     control_name="Quantum-Vulnerable Algorithm Detected: RSA-1024")], ASSETS)
    text = pqc_cbom.csv_text(rs)
    head = text.splitlines()[0]
    assert head == ("Asset,Asset category,Algorithm,Key size,Used for,TLS version,Certificate,Crypto library,"
                    "Key management,Quantum vulnerability,Migration status,Found at")
    assert "\n'=cmd" in text


def test_the_cbom_is_cyclonedx_and_reads_back_with_the_same_verdicts():
    rs = pqc_cbom.rows(FINDINGS, ASSETS)
    bom = pqc_cbom.cyclonedx(rs, "PQC", SID)
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6"
    kinds = {c["cryptoProperties"]["assetType"] for c in bom["components"] if c["type"] == "cryptographic-asset"}
    assert kinds == {"algorithm", "certificate", "protocol", "related-crypto-material"}
    cert = next(c for c in bom["components"] if c.get("cryptoProperties", {}).get("assetType") == "certificate")
    cp = cert["cryptoProperties"]["certificateProperties"]
    assert cp["issuerName"] == "CN=Bank Issuing CA, O=Bank" and cp["notValidAfter"] == "2027-03-31T00:00:00Z"
    refs = {c["bom-ref"] for c in bom["components"]}
    assert all(set(d["dependsOn"]) <= refs for d in bom["dependencies"])
    kem = next(c for c in bom["components"] if c["name"] == "mlkem768x25519-sha256"
               and c["cryptoProperties"]["assetType"] == "algorithm")
    assert kem["cryptoProperties"]["algorithmProperties"]["primitive"] == "kem"
    # The app's own CBOM reader reads it back, and the scanner judges the same algorithms the same way.
    text = pqc_evidence.to_evidence("roundtrip.cdx.json", json.dumps(bom).encode())
    found, info = PQCParser().parse("roundtrip.cdx.json", text)
    statuses = {f.quantum_status for f in found + info}
    assert {"VULNERABLE", "WEAK", "SAFE"} <= statuses


def test_the_cbom_passes_the_official_cyclonedx_schema():
    validation = pytest.importorskip("cyclonedx.validation.json")
    from cyclonedx.schema import SchemaVersion
    bom = pqc_cbom.cyclonedx(pqc_cbom.rows(FINDINGS, ASSETS), "PQC", SID)
    assert validation.JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(bom)) is None


# ── Through the API, and in the reports ──────────────────────────────────────

def _seed_findings(env, asset_id):
    s = env["S"]()
    rep = s.query(dbmod.AuditReport).filter_by(session_id=SID).one()
    for i, f in enumerate(FINDINGS):
        row = {k: v for k, v in f.items() if hasattr(dbmod.Finding, k)}
        row["source_files"] = (row.get("source_files") or "").replace("realtime_a1_", f"realtime_a{asset_id}_")
        s.add(dbmod.Finding(report_id=rep.id, control_id=f"PQC-{i}", **row))
    s.add(dbmod.Finding(report_id=rep.id, control_id="PQC-x", control_name="Quantum-Vulnerable Algorithm Detected: DSA",
                        ca_algorithm="DSA", quantum_status="VULNERABLE", status="Rejected", asset_name="gone"))
    s.commit()
    s.close()


def test_the_cbom_endpoint_gives_table_csv_and_cyclonedx(env):
    c = env["client"]
    empty = c.get(f"/api/inventory/cbom?session_id={SID}").json()
    assert empty["rows"] == [] and empty["columns"][0] == {"key": "asset", "label": "Asset"}
    aid = c.post("/api/inventory/assets", json={"session_id": SID, "name": "pay-hsm", "source": "hsm", "host": "10.1.1.9",
                                                "details": {"migration": "In progress"}}).json()["asset"]["id"]
    _seed_findings(env, aid)
    t = c.get(f"/api/inventory/cbom?session_id={SID}&format=table").json()
    by = {(r["asset"], r["algorithm"]): r for r in t["rows"]}
    assert ("gone", "DSA") not in by                                   # a rejected finding is no inventory
    assert by[("pay-hsm", "RSA-2048")]["migration"] == "In progress" and by[("pay-hsm", "RSA-2048")]["key_store"] == "HSM"
    csv = c.get(f"/api/inventory/cbom?session_id={SID}&format=csv")
    assert csv.status_code == 200 and "attachment" in csv.headers["content-disposition"]
    assert csv.headers["content-disposition"].endswith('.csv"') and "Migration status" in csv.text
    cdx = c.get(f"/api/inventory/cbom?session_id={SID}&format=cyclonedx")
    assert cdx.headers["content-type"].startswith("application/vnd.cyclonedx+json")
    assert cdx.json()["specVersion"] == "1.6" and '.cdx.json"' in cdx.headers["content-disposition"]
    assert c.get(f"/api/inventory/cbom?session_id={SID}&format=xml").status_code == 400
    assert c.get("/api/inventory/cbom?session_id=nope").status_code == 404


def test_the_reports_readiness_table_shows_the_migration_status(env):
    from src.backend.reports import export
    aid = env["client"].post("/api/inventory/assets", json={
        "session_id": SID, "name": "pay-hsm", "source": "hsm", "host": "10.1.1.9",
        "details": {"migration": "Migrated"}}).json()["asset"]["id"]
    fs = [dict(f, source_files=str(f.get("source_files") or "").replace("realtime_a1_", f"realtime_a{aid}_"))
          for f in FINDINGS]
    rows = {r[0]: r for r in export._pqc_readiness_rows(fs)}
    assert rows["pay-hsm"][4] == "Migrated" and rows["web-up"][4] == "Not recorded"
    assert export._PQC_READY_HEADERS[3] == "Migration Status"


@pytest.mark.parametrize("name,line,size", [
    # a cipher suite's AES size is not the key exchange's
    ("ECDHE", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "Not stated"),
    ("Static RSA key exchange (no forward secrecy)", "TLS_RSA_WITH_AES_256_CBC_SHA", "Not stated"),
    # a neighbour in an SSH list lends no size
    ("Diffie-Hellman group exchange (SSH; server-chosen group)",
     "KexAlgorithms curve25519-sha256,diffie-hellman-group-exchange-sha256", "Not stated"),
    ("CBC-mode cipher (non-AEAD)", "TLS_RSA_WITH_AES_256_CBC_SHA", "Not stated"),
    # the algorithm's own size, on its line, counts
    ("RSA", "Public Key Algorithm: rsaEncryption Public-Key: (2048 bit)", "2048-bit"),
    ("Diffie-Hellman", "Diffie-Hellman MODP size (bits) : 1024", "1024-bit"),
    ("ECDSA", "Public Key Algorithm: id-ecPublicKey (ECDSA P-384, 384 bit)", "384-bit"),
    ("ChaCha20-Poly1305", "TLS_CHACHA20_POLY1305_SHA256", "256-bit"),
])
def test_a_size_belongs_to_its_own_algorithm(name, line, size):
    f = _f(asset_name="a", control_name=f"Quantum-Vulnerable Algorithm Detected: {name}",
           evidence_snippet=f"Found at: somewhere\n{line}")
    assert pqc_cbom.key_size(f) == size


def test_chacha20_poly1305_is_a_cipher_and_hmac_a_mac():
    assert pqc_cbom.used_for(_f(control_name="Quantum-Safe Algorithm Confirmed: ChaCha20-Poly1305")) == "Cipher"
    assert pqc_cbom.used_for(_f(control_name="Classically Weak / Deprecated Algorithm Detected: HMAC-SHA1")) == "MAC"
