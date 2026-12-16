"""
Deterministic per-control keyword weights for retrieval scoring (src/backend/iso/search.py).

Generated once at import time from each control's own id/label/expected-evidence text via
src/backend/iso/keywords.py::generate_keywords() (regex + synonym expansion, no LLM call) --
the same mechanism already used for custom controls, applied here to all USE_CASES entries
(the 93 standard ISO 27001 controls, plus the VAPT-* entries sharing that same list).

Weighting mirrors the fallback scheme retrieval.py already uses when no keywords are supplied
(control-id words at 2.0, label words at 1.0), then layers the curated/synonym-expanded terms
from generate_keywords() on top at 1.5 -- a pure superset, so this can only add retrieval
signal, never remove any that already existed.
"""
import re
from src.backend.iso.controls import USE_CASES
from src.backend.iso.keywords import generate_keywords


def _weighted_keywords(control_id: str, label: str, expected: str) -> dict:
    weights = {}
    for w in re.findall(r'\b[a-zA-Z0-9_\-]{3,}\b', (control_id or "").lower()):
        weights[w] = max(weights.get(w, 0), 2.0)
    for w in re.findall(r'\b[a-zA-Z0-9_\-]{3,}\b', (label or "").lower()):
        weights[w] = max(weights.get(w, 0), 1.0)
    for kw in generate_keywords(label or "", expected or ""):
        weights[kw] = max(weights.get(kw, 0), 1.5)
    return weights


# Keyed by uc["use_case"] -- the same identity string _build_controls_for_audit() uses as
# "control" for standard controls (src/backend/jobs/runner.py).
CONTROL_KEYWORDS = {
    uc["use_case"]: _weighted_keywords(uc["use_case"], uc.get("label", ""), uc.get("expected", ""))
    for uc in USE_CASES
}


# DPDP: the same weights for its id and title words, with its curated evidence words
# (controls_dpdp.DPDP_KEYWORDS) at 1.5 in place of generate_keywords(), whose ISO
# synonyms turn DPDP's text into noise. Every other framework's keywords are unchanged.
def _dpdp_weights(uc, curated):
    weights = {}
    for w in re.findall(r'\b[a-zA-Z0-9_\-]{3,}\b', uc["use_case"].lower()):     # as _weighted_keywords: the whole id string
        weights[w] = 2.0
    for w in re.findall(r'\b[a-zA-Z0-9_\-]{3,}\b', uc.get("label", "").lower()):
        weights[w] = max(weights.get(w, 0), 1.0)
    for kw in curated:
        weights[kw] = max(weights.get(kw, 0), 1.5)
    return weights


from src.backend.iso.controls_dpdp import DPDP_KEYWORDS  # noqa: E402

for _uc in USE_CASES:
    if _uc.get("standard") == "DPDP":
        CONTROL_KEYWORDS[_uc["use_case"]] = _dpdp_weights(_uc, DPDP_KEYWORDS.get(_uc["use_case"].split(" ")[0], []))
