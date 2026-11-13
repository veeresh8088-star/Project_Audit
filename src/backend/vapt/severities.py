# -*- coding: utf-8 -*-
"""A VAPT scan run severity by severity, and where each finding's severity came from.

WHY THIS EXISTS

An auditor reviewing a large scan works through it a few severities at a time:
Critical and High first, then Medium, then the rest. Every run replaced the
findings that were not saved yet with a fresh scan of every file, so the
first batch was thrown away by the second. Each run now names the severities
it covers (the ticks shown when Run is clicked, all ticked by default) and a
run can be added to the version being reviewed. A version records which
severities of which file it holds ("covered"); an added run brings in only
the ones it does not hold yet, so nothing comes in twice and a finding the
auditor deleted from the draft does not come back.

A finding's severity is the report's own when the scanner or the tester gave
one (Nessus, Burp, ZAP, a written report with a Severity column ...). Some
reports give none: nmap, Nikto, sqlmap and the other console tools rate
nothing, a screenshot is read by OCR, a row of a written report may have only
a CVSS score. The tool sets the severity for those, and the auditor wants to
see which they are (Audit Records' "Others"). Findings.severity_source says
why: empty for the report's own severity, otherwise the reason. The reports
never show it -- the finding is listed under its severity as before.

Pure functions only; the worker, the API and the page use them.
"""

# The severities a finding can have, in report order.
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
# What a VAPT run can be limited to: those, and "Others" -- the findings whose
# severity the tool set (severity_source), whatever level it gave them. A
# finding is one or the other (category), never both: unticking Others leaves
# out an nmap finding the tool rated High although High is ticked.
OTHERS = "OTHERS"
TICKS = SEVERITIES + (OTHERS,)
LABELS = {"CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low", "INFO": "Informational",
          OTHERS: "Others"}
# A PQC session runs the same way with two differences (the owner's rule,
# 2026-11-06): no Others, since its scanner rates every finding itself, and INFO
# is a quantum-safe finding: PQC-ready, so Compliant.
PQC_LABELS = dict(LABELS, INFO="Compliant")


def names(sevs, pqc=False):
    """The ticks of a choice in words, for a message (None: all of them)."""
    labels = PQC_LABELS if pqc else LABELS
    return ", ".join(labels[s] for s in (sevs or TICKS) if not (pqc and s == OTHERS))


def normalise(value):
    """CRITICAL, HIGH, MEDIUM, LOW or INFO for a severity however it is
    written ("High", "Informational", "P1 Critical", "info"), OTHERS for the
    Others tick, else None."""
    t = str(value or "").strip().upper()
    if not t:
        return None
    if t.startswith("OTHER"):
        return OTHERS
    if "CRIT" in t or t.startswith("P1"):
        return "CRITICAL"
    if "HIGH" in t or t.startswith("P2"):
        return "HIGH"
    if "MED" in t or t.startswith("P3"):
        return "MEDIUM"
    if "LOW" in t or t.startswith("P4"):
        return "LOW"
    if "INFO" in t:
        return "INFO"
    return None


def chosen(values, pqc=False):
    """The severities a run is limited to, in report order -- None for every
    one, which is how a run behaved before (and what an old page sends).

    Raises ValueError when nothing usable is ticked: a scan for no severity
    would replace the draft with nothing.

    A PQC session offers no Others tick and nothing of its falls under it, so
    every limited run also holds Others: it never reads as a tick still to add.
    """
    if values is None:
        return None
    wanted = {normalise(v) for v in values}
    if pqc:
        out = tuple(s for s in SEVERITIES if s in wanted)
        if not out:
            raise ValueError("Tick at least one severity (Critical, High, Medium, Low or Compliant) to run the scan.")
        return None if len(out) == len(SEVERITIES) else out + (OTHERS,)
    out = tuple(s for s in TICKS if s in wanted)
    if not out:
        raise ValueError("Tick at least one severity (Critical, High, Medium, Low, Informational or Others) "
                         "to run the scan.")
    return None if len(out) == len(TICKS) else out


def as_set(sevs):
    """The ticks of a choice (None: all of them)."""
    return set(TICKS) if sevs is None else set(sevs)


def category(severity, severity_source=""):
    """The tick a finding comes in under: OTHERS when the tool set its
    severity, else its severity."""
    if str(severity_source or "").strip():
        return OTHERS
    return normalise(severity) or "INFO"


def file_key(evidence_id=None, name=""):
    """A scanned file in a version's record: its evidence id, else its name."""
    if evidence_id is not None and str(evidence_id).isdigit():
        return str(int(evidence_id))
    return "name:" + str(name or "")


def covered_of(entry):
    """{file key: set of severities} a version holds.

    A version recorded before runs could be limited (no "covered") scanned
    every severity of its files. One recorded before the Others tick
    (retest.round_entry's "others_tick") brought a tool-rated finding in
    under its level: a file holding all five levels holds Others too.
    """
    if not isinstance(entry, dict):
        return {}
    raw = entry.get("covered")
    if isinstance(raw, dict):
        out = {str(k): {s for s in (v or []) if s in TICKS} for k, v in raw.items()}
        if not entry.get("others_tick"):
            for v in out.values():
                if set(SEVERITIES) <= v:
                    v.add(OTHERS)
        return out
    ids = [x for x in (entry.get("file_ids") or []) if str(x).isdigit()]
    keys = [file_key(i) for i in ids] or [file_key(None, n) for n in (entry.get("files") or []) if n]
    return {k: set(TICKS) for k in keys}


def merge_covered(before, keys, sevs):
    """`before` with every severity in `sevs` held for every file in `keys`."""
    out = {k: set(v) for k, v in (before or {}).items()}
    for k in keys:
        out.setdefault(k, set()).update(as_set(sevs))
    return out


def covered_json(covered):
    """The record's form: each file's ticks, in report order."""
    return {k: [s for s in TICKS if s in v] for k, v in sorted((covered or {}).items())}


def round_severities(entry):
    """Every tick some file of the version holds, in report order."""
    held = set()
    for v in covered_of(entry).values():
        held |= v
    return [s for s in TICKS if s in held]


def with_ids(covered, files):
    """`covered` with a file recorded by its name (a version from before
    evidence ids were recorded) also under its evidence id. `files`: (id, name)."""
    out = {k: set(v) for k, v in (covered or {}).items()}
    for fid, name in files or []:
        nk = file_key(None, name)
        if nk in out and fid is not None and str(fid).isdigit():
            out.setdefault(file_key(fid), set()).update(out[nk])
    return out


def held_by_all(covered, keys):
    """The ticks every one of the files `keys` holds."""
    keys = list(keys or [])
    if not keys:
        return []
    return [s for s in TICKS if all(s in (covered or {}).get(k, set()) for k in keys)]


def anything_to_add(covered, keys, sevs):
    """Whether a run of `sevs` over the files `keys` would bring in a severity
    of a file the version does not hold yet."""
    want = as_set(sevs)
    return any(want - covered.get(k, set()) for k in keys)


def keep(severity, key, sevs, covered, severity_source=""):
    """Whether a finding of this severity (and source), read from the file
    `key`, comes into the version: under one of the run's ticks, not held
    already."""
    s = category(severity, severity_source)
    return s in as_set(sevs) and s not in (covered or {}).get(key, set())


# ── Where a finding's severity came from (Finding.severity_source) ───────────
# Empty: the report's own (the scanner's, the tester's, or the auditor's).
NO_SEVERITY = "The report gives no severity, so it is Informational by default."
OCR = "Read by OCR from a screenshot."
FOR_REVIEW = "A screenshot no parser recognised, recorded for the auditor to classify."


def from_cvss(score):
    try:
        return f"The report gives no severity; it is set from its CVSS score of {float(score):.1f}."
    except (TypeError, ValueError):
        return "The report gives no severity; it is set from its CVSS score."


# A severity the report writes as a word for none: "None", "Nil" (the
# owner's rule: listed under Others, Informational). Nessus's "None" is not
# one -- it is the name of Nessus's Info level, which its parser reads as such.
NONE_WORDS = ("none", "nil", "null")


def none_given(value):
    return f'The report gives no severity ("{str(value).strip()}"), so it is Informational by default.'


def unknown_scale(value, score=None):
    """A severity the report states on a scale the tool cannot read ("5" of
    what?), set from the CVSS score when the report gives one."""
    said = f'The report rates it "{str(value).strip()}", a scale the tool does not know'
    try:
        return f"{said}; it is set from its CVSS score of {float(score):.1f}."
    except (TypeError, ValueError):
        return f"{said}, so it is Informational by default."


def tool_rated(tool):
    tool = str(tool or "").strip() or "The tool"
    return f"{tool} gives no severity; the tool set it from what was found."


def set_by_tool(findings, reason=None):
    """Mark parsed findings whose severity the tool set (a parser of a tool
    that rates nothing). `reason` defaults to the finding's own tool. A reason
    a parser gave already stands."""
    for f in findings or []:
        if f is not None and not getattr(f, "severity_source", ""):
            f.severity_source = reason or tool_rated(getattr(f, "source_tool", ""))
    return findings


# Tools that publish no severity of their own. A finding saved before
# severity_source existed is read by its tool (the owner chose this for older
# sessions); one read from a screenshot by the OCR words kept with it.
_TOOL_RATED = frozenset((
    "nmap", "nikto", "sqlmap", "wpscan", "enum4linux", "masscan", "sslscan", "gobuster", "dirb",
    "ffuf", "feroxbuster", "hydra", "medusa",
))


def severity_source_of(stored, source_tool="", screenshot_text=""):
    """Why the tool set a saved finding's severity, or "" for the report's own."""
    if stored is not None:
        return str(stored)
    tool = str(source_tool or "").strip()
    low = tool.lower()
    if "visual ocr" in low or (screenshot_text and str(screenshot_text).strip()):
        return OCR
    if low in _TOOL_RATED:
        return tool_rated(tool)
    return ""
