"""Statement of Applicability for an ISO/IEC 42001 audit (clause 6.1.3).

One row per Annex A control (38): assessed in this audit (with its result), left
out by the auditor with a reason, or not assessed. Built from the session's
findings and the reasons the auditor typed (AuditReport.soa_json); the page,
the Word report and the PDF all print these same rows.
"""
import json
from typing import Dict, Iterable, List, Optional

from src.backend.iso.controls_iso42001 import ISO42001_USE_CASES

ANNEX_A = [(uc["use_case"].split(" ", 1)[0], uc["use_case"].split(" ", 1)[1])
           for uc in ISO42001_USE_CASES if uc["use_case"].startswith("A.")]
_IDS = {cid for cid, _ in ANNEX_A}

TITLE = "Statement of Applicability (ISO/IEC 42001 Annex A)"
INTRO = ("Each Annex A control of ISO/IEC 42001, with whether this audit assessed it. Controls not assessed "
         "carry the auditor's reason for leaving them out, where one was recorded.")
HEADERS = ["Control", "Title", "Applicable", "Result in this audit", "Justification"]
NOT_RECORDED = "Not in this audit's scope; no reason recorded."
MAX_REASON = 500


def is_iso42001(framework) -> bool:
    return "42001" in str(framework or "")


def load_exclusions(raw) -> Dict[str, str]:
    """The auditor's reasons from AuditReport.soa_json; {} for anything unreadable."""
    try:
        data = json.loads(raw) if isinstance(raw, str) else (raw or {})
        exc = data.get("exclusions") or {}
        return {str(k).strip(): str(v).strip() for k, v in exc.items() if str(k).strip() in _IDS and str(v).strip()}
    except (ValueError, TypeError, AttributeError):
        return {}


def clean_exclusions(exclusions) -> Dict[str, str]:
    """Reasons as stored: Annex A ids only, trimmed, empty reasons dropped."""
    out = {}
    for k, v in (exclusions or {}).items():
        cid, reason = str(k or "").strip(), " ".join(str(v or "").split())[:MAX_REASON]
        if cid in _IDS and reason:
            out[cid] = reason
    return out


def _control_of(f) -> str:
    get = f.get if isinstance(f, dict) else (lambda k, d=None: getattr(f, k, d))
    for key in ("control_id", "control"):
        token = str(get(key) or "").strip().split(" ")[0]
        if token in _IDS:
            return token
    return ""


def _compliant(f) -> bool:
    get = f.get if isinstance(f, dict) else (lambda k, d=None: getattr(f, k, d))
    return str(get("final_result") or get("status") or "").strip().upper() == "COMPLIANT"


def assessed_results(findings: Iterable) -> Dict[str, str]:
    """Annex A id -> "Compliant" or "Not compliant" (any finding of a control not
    compliant makes the control not compliant)."""
    from src.backend.shared.finding_status import WORKFLOW_ONLY_STATUSES, normalise_status
    results: Dict[str, str] = {}
    for f in findings or []:
        cid = _control_of(f)
        if not cid:
            continue
        status = f.get("status") if isinstance(f, dict) else getattr(f, "status", None)
        if normalise_status(status) in WORKFLOW_ONLY_STATUSES:
            continue            # left out of the report too (export._excluded_from_report)
        if not _compliant(f):
            results[cid] = "Not compliant"
        else:
            results.setdefault(cid, "Compliant")
    return results


def rows(findings: Iterable, exclusions: Optional[Dict[str, str]] = None) -> List[dict]:
    exclusions = exclusions or {}
    results = assessed_results(findings)
    out = []
    for cid, title in ANNEX_A:
        if cid in results:
            out.append({"id": cid, "title": title, "applicable": "Yes", "result": results[cid],
                        "justification": "Assessed in this audit.", "assessed": True, "reason": ""})
        elif cid in exclusions:
            out.append({"id": cid, "title": title, "applicable": "No", "result": "-",
                        "justification": exclusions[cid], "assessed": False, "reason": exclusions[cid]})
        else:
            out.append({"id": cid, "title": title, "applicable": "Not assessed", "result": "-",
                        "justification": NOT_RECORDED, "assessed": False, "reason": ""})
    return out


def table_rows(soa_rows: List[dict]) -> List[List[str]]:
    return [[r["id"], r["title"], r["applicable"], r["result"], r["justification"]] for r in soa_rows]
