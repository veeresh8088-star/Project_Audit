# -*- coding: utf-8 -*-
"""A VAPT finding's OWASP Top 10:2025 category, and OWASP's own sentence
describing it: the "generic description" its report (the Vulnerability Name
cell) and its card on Audit Records show (the owner, 2026-11-04).

The category, the most certain first:
  1. a CWE the finding states, in OWASP's 2025 "List of Mapped CWEs";
  2. its OWASP 2021 class -- from a CWE it states (control_mapper.CWE_TO_OWASP_MAP)
     or its name (control_mapper._OWASP_KEYWORD_RULES), as the report's
     References row gives it -- carried to 2025;
  3. the CWE its name denotes (control_mapper._TITLE_TO_CWE: names of one
     weakness only), in OWASP's 2025 list.
Nothing else. The 2021 mapper's last resort -- Security Misconfiguration for
anything it does not recognise -- is a guess, and OWASP's sentence under a
wrong category would be a false statement in the customer's report: such a
finding has no generic description.

2021 to 2025, as OWASP's 2025 introduction moves them: Server-Side Request
Forgery (A10:2021) is rolled into Broken Access Control; Vulnerable and Outdated
Components (A06:2021) is expanded into Software Supply Chain Failures; every
other class keeps its name under its 2025 number.

The text is OWASP's (src/backend/knowledge/owasp_top10_2025.json, built by
dev_only/scripts/knowledge/build_owasp_top10_2025.py), CC BY-SA 4.0: a report
that prints it says once where it comes from (credit()).
"""
import json
import os
import re

_FROM_2021 = {"A01": "A01", "A02": "A04", "A03": "A05", "A04": "A06", "A05": "A02",
              "A06": "A03", "A07": "A07", "A08": "A08", "A09": "A09", "A10": "A01"}
_DATA = None


def _data():
    global _DATA
    if _DATA is None:
        from src.backend.shared import paths
        try:
            with open(os.path.join(paths.KNOWLEDGE_DIR, "owasp_top10_2025.json"), encoding="utf-8") as fh:
                _DATA = json.load(fh)
        except (OSError, ValueError):
            _DATA = {}
    return _DATA


def _cwe(c):
    """"CWE-89" for "CWE-89" / "cwe 89"; "" for anything else (a CVE id too)."""
    m = re.match(r"\s*CWE[-_ ]?(\d+)\s*$", str(c or ""), re.I)
    return f"CWE-{int(m.group(1))}" if m else ""


def _entry(code):
    cat = (_data().get("categories") or {}).get(code)
    if not cat or not cat.get("definition"):
        return None
    return {"code": code, "label": f"{cat['id']} {cat['title']}", "definition": cat["definition"]}


def _class_2021(cwes, title):
    """The finding's OWASP 2021 code when something names it -- never the
    2021 mapper's default."""
    from src.backend.vapt.parsers.control_mapper import CWE_TO_OWASP_MAP, _OWASP_KEYWORD_RULES
    for c in cwes:
        label = CWE_TO_OWASP_MAP.get(_cwe(c))
        if label:
            return label[:3]
    low = (title or "").lower()
    for label, words in _OWASP_KEYWORD_RULES:
        if any(w in low for w in words):
            return label[:3]
    return None


def classify(cwes, title):
    """{"code": "A05", "label": "A05:2025 Injection", "definition": OWASP's
    sentence} for a finding with these CWEs and this name, or None."""
    data = _data()
    by_cwe = data.get("cwe") or {}
    cwes = [_cwe(c) for c in (cwes or []) if _cwe(c)]
    for c in cwes:
        if by_cwe.get(c):
            return _entry(by_cwe[c])
    old = _class_2021(cwes, title)
    if old and _FROM_2021.get(old):
        return _entry(_FROM_2021[old])
    from src.backend.vapt.parsers.control_mapper import _TITLE_TO_CWE
    low = (title or "").lower()
    for pattern, c in _TITLE_TO_CWE:
        if re.search(pattern, low) and by_cwe.get(c):
            return _entry(by_cwe[c])
    return None


def credit():
    """The one line a report quoting OWASP's sentences carries (CC BY-SA 4.0)."""
    return _data().get("credit") or ("The generic vulnerability descriptions are quoted from the OWASP "
                                     "Top 10:2025, © The OWASP Foundation, licensed under CC BY-SA 4.0.")
