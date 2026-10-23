# -*- coding: utf-8 -*-
"""The AI Compliance Assistant is told each finding's real verdict, and its
thinking text never reaches the auditor.

Seen on a real session while writing the user manual: asked "Which controls are
non-compliant?", the assistant answered that there were none -- "both findings
are marked as Compliant" -- while 8.13 was NON_COMPLIANT. It had been sent
`status`, which after Accept is "Accepted", next to Policy=Compliant and
Evidence=Compliant; the verdict itself (final_result) was never in the prompt.
Every reply also began with Gemma's "<|channel>thought <channel|>" header.
"""
from types import SimpleNamespace

from src.backend.api.audit import _chat_finding_line, _finding_label, _strip_model_thought


def _iso(**kw):
    base = dict(control_id="8.13 Information Backup — Backup logs, restore test reports.",
                control_name="8.13 Information Backup — Backup logs, restore test reports.",
                status="Accepted", final_result="NON_COMPLIANT", severity="P3 Medium",
                policy_present="Compliant", evidence_present="Compliant",
                policy_validity="REVIEW_OVERDUE", policy_review_date="05 March 2026",
                policy_expiry_date="", evidence_freshness="UNKNOWN",
                description="Restore tests are recorded.", reasoning="", is_saved_to_shakthi=True,
                target=None)
    base.update(kw)
    return SimpleNamespace(**base)


def test_the_verdict_not_the_review_action_is_sent():
    line = _chat_finding_line(_iso(), is_scan=False)
    assert "Verdict=NON_COMPLIANT" in line
    assert "Auditor review=Accepted" in line
    assert "policy review overdue (date stated: 05 March 2026)" in line


def test_a_compliant_control_carries_no_reason():
    line = _chat_finding_line(_iso(final_result="COMPLIANT", policy_validity="UNKNOWN"), is_scan=False)
    assert "Verdict=COMPLIANT," in line
    assert "because" not in line


def test_the_control_is_named_once():
    assert _finding_label(_iso()).count("8.13 Information Backup") == 1
    assert _finding_label(SimpleNamespace(control_id="VAPT-14", control_name="SWEET32", status="Open")) == "VAPT-14 - SWEET32"


def test_a_scan_finding_is_described_as_a_vulnerability():
    f = _iso(control_id="VAPT-14", control_name="SSL Medium Strength Cipher Suites Supported (SWEET32)",
             final_result="NON_COMPLIANT", severity="HIGH", target="10.20.30.40:443/tcp (www)")
    line = _chat_finding_line(f, is_scan=True)
    assert "Open vulnerability, Severity=HIGH" in line
    assert "10.20.30.40:443" in line
    assert "Verdict=" not in line


def test_the_thinking_channel_is_removed():
    assert _strip_model_thought("<|channel>thought\n<channel|>There are no gaps.") == "There are no gaps."
    assert _strip_model_thought("<|channel>thought\nlet me check 8.13\n<channel|>8.13 is non-compliant.") == \
        "8.13 is non-compliant."
    assert _strip_model_thought("A plain answer.") == "A plain answer."
    assert _strip_model_thought("") == ""


def test_a_pqc_finding_is_graded_not_called_open():
    f = _iso(control_id="PQC-3", control_name="RSA-2048 key exchange", final_result="NON_COMPLIANT",
             severity="HIGH", target="10.20.30.40:443", quantum_status="VULNERABLE")
    line = _chat_finding_line(f, is_scan=True)
    assert "Quantum-vulnerable algorithm" in line
    assert "Open vulnerability" not in line
    safe = _chat_finding_line(_iso(control_id="PQC-4", control_name="ML-KEM-768", quantum_status="SAFE",
                                   final_result="COMPLIANT", target="10.20.30.40:443"), is_scan=True)
    assert "Quantum-safe algorithm" in safe


# ── where a finding came from, and how the appliance is used ────────────────
# Asked which vulnerabilities came from the auditor's own report, it could only
# say it did not know; asked how to import that report, it invented "the
# Evidence Upload feature ... link the document to specific findings" (e2e v22).

def test_a_scan_finding_says_where_it_came_from():
    base = dict(control_id="VAPT-4", final_result="NON_COMPLIANT", severity="CRITICAL", target="https://a.test/login")
    imported = _chat_finding_line(_iso(control_name="SQL Injection", source_tool="Manual entry",
                                       source_files="Manual entry (pentest report.docx)", **base), is_scan=True)
    assert "Found by=Manual entry (imported from the auditor's report pentest report.docx)" in imported
    by_hand = _chat_finding_line(_iso(control_name="IDOR", source_tool="Manual entry", source_files="Manual entry",
                                      **base), is_scan=True)
    assert "Found by=Manual entry (added by hand)" in by_hand
    tool = _chat_finding_line(_iso(control_name="SWEET32", source_tool="Nessus", source_files="scan.nessus", **base),
                              is_scan=True)
    assert "Found by=Nessus (scan.nessus)" in tool


def test_the_assistant_is_given_the_apps_own_screens():
    import io
    import os
    from src.backend.api import audit as audit_ep
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    page = (io.open(os.path.join(root, "src", "frontend", "index.html"), encoding="utf-8").read()
            + io.open(os.path.join(root, "src", "frontend", "app.js"), encoding="utf-8").read())
    for label in ("+ New Audit Session", "Scan Workspace", "Run Audit Scan", "Audit Records & Findings",
                  "Save to Shakthi DB", "Import manual findings", "Merge into this session", "Template (.xlsx)",
                  "Add vulnerability", "Report Exporter", "Export Formal PDF Report", "Export Editable Word Report",
                  "Download Raw CSV Dataset", "Quick Audit", "Deep Audit", "Retest as v"):
        assert label in audit_ep._APP_GUIDE.replace("vN", "v"), label
        assert label in page.replace("&amp;", "&"), label          # a name the page really shows
    assert "Step 3: Run RAG Scan" not in io.open(os.path.join(root, "src", "backend", "api", "audit.py"),
                                                 encoding="utf-8").read()


def test_the_assistant_is_given_the_sessions_counts_and_lists():
    # Asked which vulnerabilities came from the auditor's report, the model
    # named three of the five in its context (e2e v22): the counts and lists
    # are worked out for it.
    from src.backend.api.audit import _chat_session_summary
    scan = [
        _iso(control_id="VAPT-14", control_name="SWEET32", severity="HIGH", final_result=None, status="Non-Compliant",
             source_tool="Nessus", source_files="scan.nessus"),
        _iso(control_id="VAPT-4", control_name="SQL Injection", severity="CRITICAL", final_result=None,
             status="Non-Compliant", source_tool="Manual entry", source_files="Manual entry (pt.docx)"),
        _iso(control_id="VAPT-4", control_name="Verbose banner", severity="LOW", final_result="CLOSED", status="Closed",
             source_tool="Manual entry", source_files="Manual entry (pt.docx)"),
        _iso(control_id="VAPT-14", control_name="Self-signed", severity="MEDIUM", final_result=None,
             status="Rejected", source_tool="Nessus", source_files="scan.nessus"),
    ]
    text = _chat_session_summary(scan, is_scan=True)
    assert "Open vulnerabilities: 2 (Critical 1, High 1); closed: 1; rejected by the auditor: 1." in text
    assert "Added by the auditor (Found by=Manual entry), 2: VAPT-4 - SQL Injection; VAPT-4 - Verbose banner." in text
    assert "Found by Nessus, 2: VAPT-14 - SWEET32; VAPT-14 - Self-signed." in text
    iso = _chat_session_summary([_iso(), _iso(control_id="5.1", control_name="5.1 Policies", final_result="COMPLIANT")],
                                is_scan=False)
    assert "Non-compliant, 1: 8.13 Information Backup" in iso and "COMPLIANT 1" in iso
