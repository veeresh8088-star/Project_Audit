"""Each asset's PQC readiness (src/backend/vapt/pqc_readiness.py): Ready, Partly ready,
Not ready, Not enough evidence. The owner (2026-12-20): "i need tool to give pqc
readiness of any assets"."""
import json

from src.backend.inventory import jobs
from src.backend.reports import export
from src.backend.vapt.pqc_readiness import readiness


def _r(status, name, severity=""):
    return {"status": status, "algorithms": [name], "severity": severity}


def test_a_hybrid_server_with_classical_fallbacks_is_partly_ready():
    r = readiness([_r("SAFE", "X25519MLKEM768 (hybrid key exchange)"), _r("VULNERABLE", "X25519 (classical fallback)", "LOW"),
                   _r("SAFE", "AES-256-GCM")])
    assert r["level"] == "Partly ready" and r["post_quantum"] == ["X25519MLKEM768 (hybrid key exchange)"]
    assert "1 vulnerable" in r["line"] and "worst LOW" in r["line"]


def test_classical_only_is_not_ready_and_says_what_to_fix():
    r = readiness([_r("VULNERABLE", "RSA-2048", "HIGH"), _r("WEAK", "TLS 1.0", "MEDIUM"), _r("SAFE", "AES-256-GCM")])
    assert r["level"] == "Not ready" and "1 vulnerable, 1 weak" in r["line"] and "worst HIGH" in r["line"]


def test_only_safe_algorithms_is_ready():
    assert readiness([_r("SAFE", "ML-KEM-768"), _r("SAFE", "AES-256-GCM")])["level"] == "Ready"


def test_nothing_judged_is_not_enough_evidence():
    assert readiness([])["level"] == "Not enough evidence"
    assert readiness([_r("INFO", "hmac-sha2-256")])["level"] == "Not enough evidence"


def test_findings_read_the_same_way():
    """A report's findings carry quantum_status, not status."""
    r = readiness([{"quantum_status": "SAFE", "name": "ML-DSA-65"}, {"quantum_status": "WEAK", "name": "SHA-1"}])
    assert r["level"] == "Partly ready"


class _D:
    status, progress, error, finished_at, id = "done", 100, None, None, 7
    evidence_ids = "[]"
    summary_json = json.dumps({"records": 2})
    records_json = json.dumps([_r("VULNERABLE", "RSA-2048", "HIGH"), _r("SAFE", "AES-256-GCM")])


def test_a_discovery_from_before_readiness_gets_it_from_its_records():
    assert jobs.discovery_view(_D(), None)["readiness"]["level"] == "Not ready"


def test_the_reports_list_every_asset_least_ready_first():
    findings = [
        {"asset_name": "web", "asset_category": "Web / App", "quantum_status": "SAFE", "title": "PQC: X25519MLKEM768",
         "severity": "INFO"},
        {"asset_name": "web", "asset_category": "Web / App", "quantum_status": "VULNERABLE", "title": "PQC: X25519",
         "severity": "LOW"},
        {"asset_name": "db", "asset_category": "Database", "quantum_status": "VULNERABLE", "title": "PQC: RSA-2048",
         "severity": "HIGH"},
    ]
    rows = export._pqc_readiness_rows(findings)
    assert [(a, lvl) for a, _c, lvl, _l, _m in rows] == [("db", "Not ready"), ("web", "Partly ready")]
    assert {m for *_x, m in rows} == {"Not recorded"}         # uploaded, not from the inventory
    assert rows[0][1] == "Database"
