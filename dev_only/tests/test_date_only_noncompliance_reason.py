# -*- coding: utf-8 -*-
"""A control that fails only on a date says so, and keeps its verdict.

Found on a real run of the sample pack (8.13 Information Backup, Control scope):
the backup policy's "Review due" was 05 March 2026, so the control was
NON_COMPLIANT -- correctly -- while its card read "Yes -- backup logs and restore
test reports are maintained and verified" and the recommendation told the
auditor to confirm the evidence and "reclassify this finding as Compliant".
Nothing on the card or in the report said the policy review was overdue.
"""
import copy

from src.backend.iso.checker import post_process

POLICY = """BACKUP AND RESTORE POLICY -- DEMO LTD
3.2  Restore testing SHALL be quarterly.
3.3  Each restore test SHALL be recorded with the achieved recovery time (RTO).
Document ID POL-BAK-003 Version 1.4 Effective 05 March 2025 Review due 05 March 2026
"""
EVIDENCE = """RESTORE TEST REPORT -- EVIDENCE RECORD
Test executed 18 March 2025.
Achieved RTO of 3 hours 12 minutes against a 4 hour objective.
"""
DOC = POLICY + "\n" + EVIDENCE

FINDING = {
    "control_id": "8.13 Information Backup",
    "control_name": "8.13 Information Backup",
    "policy_status": "FOUND",
    "policy_assessment": "COMPLIANT",
    "policy_name": "BACKUP AND RESTORE POLICY -- DEMO LTD",
    "policy_version": "1.4",
    "policy_effective_date": "05 March 2025",
    "policy_review_date": "05 March 2026",
    "policy_clause": "3.3 Each restore test SHALL be recorded with the achieved recovery time (RTO).",
    "policy_finding": "Each restore test SHALL be recorded with the achieved recovery time (RTO). Review due 05 March 2026",
    "policy_gap": "No policy gap identified.",
    "evidence_status": "FOUND",
    "evidence_assessment": "COMPLIANT",
    "evidence_relevance": "DIRECT",
    "evidence_date": "18 March 2025",
    "evidence_quote": "Achieved RTO of 3 hours 12 minutes against a 4 hour objective.",
    "evidence_gap": "No evidence gap identified.",
    "description": "Yes -- backup logs and restore test reports are maintained and verified. No gaps identified.",
    "status": "COMPLIANT",
    "final_result": "COMPLIANT",
}
EXPECTED = {"8.13": ["Backup logs, restore test reports, or equivalent verification."]}


def _run(**changes):
    f = copy.deepcopy(FINDING)
    f.update(changes)
    return post_process(f, DOC, EXPECTED)


def test_an_overdue_review_is_named_and_the_verdict_kept():
    res = _run()
    assert res["final_result"] == "NON_COMPLIANT"
    assert res["policy_validity"] == "REVIEW_OVERDUE"
    assert res["description"].startswith(
        'Not compliant: the policy "BACKUP AND RESTORE POLICY -- DEMO LTD" (version 1.4) '
        'was due for review on 05 March 2026'), res["description"]
    assert "maintained and verified" in res["description"]        # the model's finding is kept after it
    assert "no gaps identified" not in res["description"].lower()  # but not a "no gaps" under NON_COMPLIANT
    assert res["recommendation"].startswith("Review and re-approve")
    assert "reclassify" not in res["recommendation"].lower()
    assert "due for review" in res["final_reason"]


def test_a_policy_still_in_date_is_untouched():
    res = _run(policy_review_date="05 March 2099",
               policy_finding="Each restore test SHALL be recorded. Review due 05 March 2099")
    assert res["final_result"] == "COMPLIANT"
    assert not res["description"].startswith("Not compliant")


def test_a_missing_evidence_gap_is_not_called_a_date_problem():
    res = _run(evidence_status="NOT_FOUND", evidence_assessment="NON_COMPLIANT", evidence_quote="",
               evidence_gap="No operational evidence was provided.")
    assert res["final_result"] == "NON_COMPLIANT"
    assert not str(res.get("description") or "").startswith("Not compliant")
    assert "re-approve" not in str(res.get("recommendation") or "")


def test_checklist_mode_is_untouched():
    # Checklist (CUSTOMIZE) is document Q&A and leaves post_process before the
    # verdict rule; nothing here may reach it.
    res = _run(rag_mode=True, customize_mode=True, scoping_mode="CUSTOMIZE")
    assert not str(res.get("description") or "").startswith("Not compliant")
    assert "re-approve" not in str(res.get("recommendation") or "")
