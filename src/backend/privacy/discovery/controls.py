# -*- coding: utf-8 -*-
"""The DPDP controls a data discovery answers, from what it found and the settings it read.

    DPDP-10  Reasonable security safeguards (Section 8(4)-(5), Rule 6)
             personal data in clear, connections without TLS, storage without encryption at rest,
             reads not logged, data readable by everyone
    DPDP-12  Erasure and retention (Section 8(7)-(8), Rule 8)
             how old the oldest records holding personal data are, against the retention period set
             (a fact to check against the retention schedule, never a verdict on its own: the law
             may require keeping them)
    DPDP-15  Children's personal data (Section 9, Rule 10)
             dates of birth of people under 18
    DPDP-7   Accountability (Section 8(1))
             the inventory itself: what personal data is held, where -- evidence for the record of
             processing

A state is one of: Not met, Partly met, Met, Needs review, Not checked. Nothing here is decided by
the AI: every state comes from a rule written below, on facts the discovery read.
"""
from datetime import date
from typing import Dict, List

STATE_ORDER = ["Not met", "Partly met", "Needs review", "Met", "Not checked"]


def _n(x) -> str:
    return f"{x:,}" if isinstance(x, int) else str(x or "?")


def _where(f: dict) -> str:
    return f"{f['source_name']}: {f['container']}" + (f" / {f['field']}" if f.get("field") else "")


def evaluate(findings: List[dict], facts: List[dict], retention_years: int = 5, today: date = None) -> List[dict]:
    """findings / facts: of the latest scan of each source, each carrying source_name."""
    today = today or date.today()
    out = []

    # DPDP-10 ------------------------------------------------------------------
    bad, good, unknown = [], [], []
    clear_high = [f for f in findings if f.get("high") and f.get("protection") == "Plain text"]
    clear_other = [f for f in findings if not f.get("high") and f.get("protection") == "Plain text"]
    protected = [f for f in findings if f.get("protection") not in ("Plain text", "", None)]
    for f in clear_high[:25]:
        bad.append(f"{f['label']} stored in clear text at {_where(f)} (about {_n(f.get('estimated') or f.get('matched'))} "
                   f"records).")
    if len(clear_high) > 25:
        bad.append(f"... and {len(clear_high) - 25} more places with sensitive data in clear text.")
    for f in protected[:10]:
        good.append(f"{f['label']} at {_where(f)}: {f['protection']}.")
    for f in findings:
        if f.get("public"):
            bad.append(f"{_where(f)} is readable by everyone (PUBLIC / all users).")
    for x in facts:
        line = f"{x['source_name']}: {x['label']}: {x['value']}" + (f". {x['detail']}" if x.get("detail") else "")
        {"bad": bad, "good": good}.get(x["state"], unknown).append(line)
    if not findings:
        state = "Not checked"
        summary = "No personal data was found by the discovery, so its protection was not judged."
    elif bad:
        state = "Not met" if clear_high or any(x["state"] == "bad" and x["key"] in ("tls", "at_rest") for x in facts) \
            else "Partly met"
        summary = (f"{len(clear_high)} places hold sensitive personal data (Aadhaar, PAN, card, bank, health ...) in "
                   f"clear text" if clear_high else "Personal data is held without some of the safeguards") + "."
    elif unknown:
        state, summary = "Needs review", "No gap was seen, but some safeguards could not be read (see below)."
    else:
        state, summary = "Met", "Personal data found is protected, and the settings read protect it."
    if clear_other and state != "Not checked":
        unknown.append(f"{len(clear_other)} places hold contact or identity data (names, mobiles, emails) in clear "
                       f"text: usual for working data, but check it is masked where it is shown.")
    out.append({"control": "DPDP-10", "title": "Reasonable security safeguards", "section": "Section 8(4)-(5), Rule 6",
                "state": state, "summary": summary, "gaps": bad, "in_place": good, "to_check": unknown})

    # DPDP-12 ------------------------------------------------------------------
    old, dated = [], 0
    seen = set()
    for f in findings:
        if not f.get("oldest"):
            continue
        key = (f["source_name"], f["container"])
        if key in seen:
            continue
        seen.add(key)
        dated += 1
        try:
            y, m, d = (int(p) for p in f["oldest"][:10].split("-"))
            years = (today - date(y, m, d)).days / 365.25
        except ValueError:
            continue
        if years > retention_years:
            old.append(f"{f['source_name']}: {f['container']} holds records since {f['oldest']} ({years:.0f} years, from "
                       f"{f.get('oldest_from') or 'its dates'}).")
    if not findings:
        st12, sm12 = "Not checked", "No personal data was found."
    elif not dated:
        st12, sm12 = "Not checked", "No record dates were found next to the personal data (no created / opened date column)."
    elif old:
        st12, sm12 = "Needs review", (f"{len(old)} places keep personal data older than {retention_years} years: check "
                                      f"each against the retention schedule (a law may require keeping it).")
    else:
        st12, sm12 = "Met", f"No personal data older than {retention_years} years was found."
    out.append({"control": "DPDP-12", "title": "Erasure and retention", "section": "Section 8(7)-(8), Rule 8",
                "state": st12, "summary": sm12, "gaps": [], "in_place": [], "to_check": old})

    # DPDP-15 ------------------------------------------------------------------
    minors = [f for f in findings if f.get("minors")]
    if minors:
        pts = [f"{_where(f)}: {f['minors']} of {f['sampled']} sampled dates of birth are of people under 18." for f in minors]
        out.append({"control": "DPDP-15", "title": "Children's personal data", "section": "Section 9, Rule 10",
                    "state": "Needs review", "summary": "Children's personal data is held: verifiable consent of a "
                    "parent or guardian is needed, and no tracking or targeted advertising of them.",
                    "gaps": [], "in_place": [], "to_check": pts})
    elif any(f.get("type") == "dob" for f in findings):
        out.append({"control": "DPDP-15", "title": "Children's personal data", "section": "Section 9, Rule 10",
                    "state": "Met", "summary": "Dates of birth were found; none sampled is of a person under 18.",
                    "gaps": [], "in_place": [], "to_check": []})
    else:
        out.append({"control": "DPDP-15", "title": "Children's personal data", "section": "Section 9, Rule 10",
                    "state": "Not checked", "summary": "No date of birth was found to tell children's data apart.",
                    "gaps": [], "in_place": [], "to_check": []})

    # DPDP-7 -------------------------------------------------------------------
    places = {(f["source_name"], f["container"]) for f in findings}
    kinds: Dict[str, int] = {}
    for f in findings:
        kinds[f["label"]] = kinds.get(f["label"], 0) + 1
    out.append({"control": "DPDP-7", "title": "Accountability for processing", "section": "Section 8(1)",
                "state": "Needs review" if findings else "Not checked",
                "summary": (f"Evidence for the record of processing: {len(places)} places hold personal data ("
                            + ", ".join(f"{k} in {v}" for k, v in sorted(kinds.items(), key=lambda x: -x[1])[:8])
                            + "). Check each is in the register with its purpose.") if findings else
                "No personal data was found.", "gaps": [], "in_place": [], "to_check": []})
    return out
