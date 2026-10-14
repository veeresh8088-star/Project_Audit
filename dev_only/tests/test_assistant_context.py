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
