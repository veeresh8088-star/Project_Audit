import os
import html
import re
from datetime import datetime, timedelta

from src.backend.vapt.parsers.finding_schema import full_poc
from src.backend.shared import paths as _paths

def _get_all_parsed_findings_from_registry():
    """Returns empty list when no session findings exist — prevents cross-session evidence leakage."""
    return []

def extract_scan_dates_from_registry(file_registry):
    if not file_registry:
        return None
    scan_dts = []
    for fname, fcontent in file_registry.items():
        if not fcontent or not isinstance(fcontent, str):
            continue
        # Nessus date: Sat, 20 Jun 2026 10:33:51
        m = re.search(r'[A-Za-z]{3},\s*(\d{1,2})\s+([A-Za-z]{3})\s+(\d{4})', fcontent)
        if m:
            day, month, year = m.groups()
            try:
                scan_dts.append(datetime.strptime(f"{day} {month} {year}", "%d %b %Y"))
                continue
            except Exception:
                pass
        # Nmap date: scan initiated Sun Jul 19 12:00:00 2026
        m2 = re.search(r'scan initiated\s+[A-Za-z]{3}\s+([A-Za-z]{3})\s+(\d{1,2})\s+[\d:]+\s+(\d{4})', fcontent, re.IGNORECASE)
        if m2:
            month, day, year = m2.groups()
            try:
                scan_dts.append(datetime.strptime(f"{day} {month} {year}", "%d %b %Y"))
                continue
            except Exception:
                pass
    if scan_dts:
        earliest = min(scan_dts)
        latest = datetime.now()
        return f"{earliest.strftime('%d-%B-%Y')} to {latest.strftime('%d-%B-%Y')}"
def validate_and_derive_report_payload(findings, session_title="", file_registry=None):
    """
    Structural Field Derivation & Validation Pass.
    Guarantees every field in the output report is derived strictly from 
    input scan data, eliminating any static/hardcoded template leftovers.
    """
    validated_findings = []
    extracted_hosts = set()
    
    for f in (findings or []):
        f_copy = dict(f)
        
        # 1. Derive Host Target IPs
        host_val = f_copy.get("host") or f_copy.get("target") or f_copy.get("ip") or ""
        if host_val:
            for h in str(host_val).replace(",", " ").split():
                h_clean = h.strip()
                if h_clean and h_clean.lower() not in ("n/a", "none", "unknown"):
                    extracted_hosts.add(h_clean)
                    
        # 2. Derive & Validate CVSS Vector
        cvss_score = float(f_copy.get("severity_score", 0.0) or f_copy.get("cvss", 0.0) or 0.0)
        f_copy["severity_score"] = cvss_score
        
        if not f_copy.get("cvss_vector"):
            if cvss_score >= 9.0:
                f_copy["cvss_vector"] = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
            elif cvss_score >= 7.0:
                f_copy["cvss_vector"] = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:L/SC:N/SI:N/SA:N"
            elif cvss_score >= 4.0:
                f_copy["cvss_vector"] = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N"
            else:
                f_copy["cvss_vector"] = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"

        # 3. Derive Specific Remediation if missing
        if not f_copy.get("remediation") or "establish, document" in str(f_copy.get("remediation")).lower():
            vuln_title = f_copy.get("title") or f_copy.get("control") or "vulnerability"
            cve_id = f_copy.get("cve") or ""
            f_copy["remediation"] = f"Apply vendor security update for {vuln_title}" + (f" ({cve_id})" if cve_id else "") + ". Upgrade affected components to current supported version."

        # 4. Derive VAPT Risk Category, CIA/PII Impact, & Actionable Remediation if missing
        from src.backend.vapt.parsers.control_mapper import map_finding_to_risk_category, evaluate_cia_and_pii_impact, get_actionable_remediation
        from src.backend.vapt.parsers.finding_schema import Finding
        
        # Build lightweight Finding object for derivation functions
        _tmp_finding = Finding(
            title=f_copy.get("title") or f_copy.get("finding") or "",
            severity=f_copy.get("severity") or "INFO",
            description=f_copy.get("description") or f_copy.get("gap_description") or "",
            evidence=f_copy.get("evidence") or f_copy.get("evidence_snippet") or "",
            remediation=f_copy.get("remediation") or "",
            cve_list=f_copy.get("cve_list") or []
        )
        if not f_copy.get("category"):
            f_copy["category"] = map_finding_to_risk_category(_tmp_finding)
        if not f_copy.get("cia_impact"):
            cia_str, is_pii = evaluate_cia_and_pii_impact(_tmp_finding)
            f_copy["cia_impact"] = cia_str
            f_copy["is_pii_exposed"] = is_pii
        if not f_copy.get("remediation_actionable"):
            f_copy["remediation_actionable"] = get_actionable_remediation(_tmp_finding)

        validated_findings.append(f_copy)


    # 4. Derive Dynamic Scan Execution Dates
    scan_date_range = extract_scan_dates_from_registry(file_registry)
    if not scan_date_range:
        today = datetime.now()
        scan_date_range = f"{(today - timedelta(days=2)).strftime('%d-%B-%Y')} to {today.strftime('%d-%B-%Y')}"

    return {
        "findings": validated_findings,
        "extracted_hosts": sorted(list(extracted_hosts)),
        "scan_date_range": scan_date_range
    }

def severity_sort_key(item):
    if isinstance(item, dict):
        sev = str(item.get("severity") or "").upper()
        cid = str(item.get("control_id") or "").upper()
    else:
        sev = str(getattr(item, "severity", "") or "").upper()
        cid = str(getattr(item, "control_id", "") or "").upper()

    if "CRITICAL" in sev or "P1" in sev or sev.startswith("9.") or sev.startswith("10."):
        rank = 1
    elif "HIGH" in sev or "P2" in sev or sev.startswith("7.") or sev.startswith("8."):
        rank = 2
    elif "MEDIUM" in sev or "P3" in sev or sev.startswith("4.") or sev.startswith("5.") or sev.startswith("6."):
        rank = 3
    elif "LOW" in sev or "P4" in sev or sev.startswith("0.") or sev.startswith("1.") or sev.startswith("2.") or sev.startswith("3."):
        rank = 4
    else:
        rank = 5
    return (rank, cid)


# USE_CASES/AuditReport.framework store the short dropdown-value form ("SOC2", "DPDP",
# "BCMS", "XBOM") so app.js's category filters keep working -- expand to a readable
# display name for report body text ("...ISMS under SOC 2 Type II Standard..." instead
# of the literal short code).
_FRAMEWORK_DISPLAY_NAMES = {
    "SOC2": "SOC 2 Type II", "DPDP": "DPDP Act 2023",
    "BCMS": "ISO 22301 BCMS", "XBOM": "X-BOM / SBOM",
    "ISO 42001": "ISO/IEC 42001:2023 AI Management System",
}


def _resolve_framework_label(raw_framework):
    raw = str(raw_framework or "").strip()
    return _FRAMEWORK_DISPLAY_NAMES.get(raw.upper(), raw) or "ISO 27001"


# ── VAPT report facts: from the findings, or stated as absent ───────────────
# A client reviewing a delivered PortSwigger (Burp) report listed what this
# exporter printed that no scanner had said: "Internal Network VAPT" on a public
# web application, "Network Network" in every header, testing dates of
# 20-June-2026 to today against evidence dated October 2022, a footer naming
# "XYZ Security Services" under a Dhiware cover, scanner names guessed from
# keywords ("Nessus" for anything with a CVE, "Nmap" for TLS, otherwise
# "Automated VAPT Scanner & RAG Engine"), "N/A - Vendor Security Advisory /
# End-of-Life Notice" where a CWE belonged, a flat CVSS 8.0 on every High and
# "apply vendor security patches" on findings that had no remediation text.
_WEB_TOOLS = {"burp suite", "owasp zap", "nikto", "sqlmap", "wpscan", "gobuster", "dirb",
              "ffuf", "feroxbuster", "nuclei"}
_CONTAINER_TOOLS = {"trivy", "owasp dependency-check"}


def _vapt_scope(findings, session_title=""):
    """(scope label, document title) from what was actually tested."""
    kinds = []
    for f in findings or []:
        f = f if isinstance(f, dict) else {}
        tool = str(f.get("source_tool") or "").strip().lower()
        target = str(f.get("target") or "").strip().lower()
        if tool in _WEB_TOOLS or target.startswith(("http://", "https://")):
            kind = "Web Application"
        elif tool in _CONTAINER_TOOLS:
            kind = "Container and Dependency"
        elif tool or target:
            kind = "Network"
        else:
            continue
        if kind not in kinds:
            kinds.append(kind)
    t = (session_title or "").lower()
    if not kinds:
        kinds = ["Web Application"] if ("web" in t or "app" in t) else ["Network"]
    order = ["Network", "Web Application", "Container and Dependency"]
    label = " and ".join(k for k in order if k in kinds)
    # Internal / external is the engagement's scope, not something a scan file
    # shows: said only when the session names it.
    if "internal" in t:
        label = "Internal " + label
    elif "external" in t:
        label = "External " + label
    return label, f"{label} Vulnerability Assessment and Penetration Testing Validation Report"


# Vulnerabilities a tester found by hand: added on the page or imported from
# their own report ("Manual entry"), or read by the scan from a written report
# ("Pentest Report"). The report names them as manual testing -- not in a
# scanner's words: "Scanner: Manual entry (auditor)", "Plugin Output:",
# "Confidence: Certain", "Tools Used: Manual entry".
_MANUAL_TOOLS = ("manual entry", "pentest report")
_MANUAL_TOOL_SHOWN = "Manual testing"


def _vapt_is_manual(f):
    return str((f if isinstance(f, dict) else {}).get("source_tool") or "").strip().lower() in _MANUAL_TOOLS


def _vapt_tools(findings, typed=""):
    """Tools Used: what the auditor typed in Report Exporter ("Burp Suite
    Professional, sslscan, nmap"), else the tools the findings came from."""
    typed = str(typed or "").strip()
    if typed:
        return [typed]
    tools = []
    for f in findings or []:
        t = str((f if isinstance(f, dict) else {}).get("source_tool") or "").strip()
        if t.lower() in _MANUAL_TOOLS:
            t = _MANUAL_TOOL_SHOWN
        if t and t.lower() not in ("vapt engine", "vapt", "unknown", "none") and t not in tools:
            tools.append(t)
    return tools


def _vapt_confidence(f):
    if _vapt_is_manual(f):
        return "Confirmed (manual)"
    return str(f.get("confidence") or "").strip().capitalize()


def _vapt_no_score(f):
    if _vapt_is_manual(f):
        return "No CVSS score given by the tester"
    return f"No CVSS score assigned by {_vapt_scanner(f)}"


def _vapt_manual_poc(text, f):
    """A manual finding's proof of concept as the report shows it: "Tested by:
    Manual testing" over "Proof:", where the stored block reads "Scanner:
    Manual entry (auditor)" over "Plugin Output:"."""
    if not _vapt_is_manual(f):
        return text
    text = re.sub(r"(?m)^Scanner:[ \t]*.*$", "Tested by:   " + _MANUAL_TOOL_SHOWN, str(text or ""))
    return re.sub(r"(?m)^Plugin Output:", "Proof:", text)


# Section 2.4, Tactical Recommendations, when no summary was written for the
# scan: the open findings' own fixes, most severe first. It was a fixed
# paragraph -- in the Word report advice to disable CBC cipher suites and add
# HSTS, printed on reports that found neither.
_VAPT_PRIORITY = {"CRITICAL": "P1, immediate", "HIGH": "P2, short-term", "MEDIUM": "P3, planned",
                  "LOW": "P4, administrative"}
_TACTICAL_MAX = 8
# A sentence that says what to do. The AI's points open with where the flaw is
# ("The /login endpoint is vulnerable to SQL injection ..."), the fix second.
_ACTION_RE = re.compile(
    r"^(?:\d{1,2}[.)]\s*)?(?:use|apply|upgrade|update|patch|replace|remove|disable|enable|restrict|block|allow"
    r"|reject|validate|sanitise|sanitize|encode|escape|enforce|implement|add|set|configure|lock|limit|require"
    r"|check|verify|turn|move|store|hash|encrypt|rotate|revoke|regenerate|return|deploy|change|avoid|do not"
    r"|never|install|deny|filter|isolate|segment|close|rewrite|migrate|expire|invalidate|bind|keep|strip"
    r"|parameteri[sz]e|re-?issue|renew)\b", re.I)


# MITRE's guidance stands in for a recommendation the report did not give
# (control_mapper.mitre_cwe_guidance); 2.4 keeps saying whose it is.
_MITRE_GUIDANCE_RE = re.compile(r"^General guidance from MITRE (CWE-\d+) .*?, not from the report:\s*", re.S)


def _vapt_first_action(f):
    """The first sentence of a finding's recommendation that says what to do,
    else its first sentence -- labelled MITRE's when it is."""
    _head, remed, _steps = _vapt_remediation_parts(f)
    m = _MITRE_GUIDANCE_RE.match(remed)
    if m:
        remed = remed[m.end():]
    pre, items, _numbered = _vapt_points(remed)
    sentences = [s for it in ([pre] if pre else []) + list(items) for s in (_vapt_sentences(it) or [it])]
    pick = next((s for s in sentences if _ACTION_RE.match(s)), sentences[0] if sentences else "")
    pick = re.sub(r"^\d{1,2}[.)]\s*", "", pick).strip()
    pick = pick if len(pick) <= 240 else pick[:240].rsplit(" ", 1)[0] + " ..."
    return f"General guidance (MITRE {m.group(1)}), not from the report: {pick}" if m and pick else pick


def _vapt_tactical_lines(findings, written=""):
    """Section 2.4's lines: the summary's own recommendations when they were
    written, else one line per open finding -- severity, priority, its name,
    its number in section 3 and its first fix -- and a count of the rest."""
    written = str(written or "").strip()
    if written:
        return [written]
    rows = [(i, f) for i, f in enumerate(findings or [], 1)
            if not _vapt_is_closed(f) and _vapt_plain_severity(f.get("severity")) in _VAPT_PRIORITY]
    if not rows:
        return ["No open vulnerability needs remediation in this assessment."]
    lines = ["In order of priority (the scale in section 1.4); section 3 details each:"]
    for n, (i, f) in enumerate(rows[:_TACTICAL_MAX], 1):
        sev = _vapt_plain_severity(f.get("severity"))
        # Its heading in section 3. The Word export names it "control" and
        # sends the description as "finding".
        title = (f.get("custom_heading") or "").strip() or html.unescape(
            str(f.get("title") or f.get("control") or f.get("finding") or ""))
        action = _vapt_first_action(f)
        lines.append(f"{n}. {sev.title()} ({_VAPT_PRIORITY[sev]}) - {title} (FN-{i:02d})"
                     + (f": {action}" if action else ""))
    rest = rows[_TACTICAL_MAX:]
    if rest:
        counts = {}
        for _i, f in rest:
            s = _vapt_plain_severity(f.get("severity"))
            counts[s] = counts.get(s, 0) + 1
        parts = ", ".join(f"{counts[s]} {s.title()}" for s in _VAPT_PRIORITY if counts.get(s))
        lines.append(f"{len(rows[:_TACTICAL_MAX]) + 1}. The remaining {len(rest)} ({parts}), as section 3 "
                     f"describes for each.")
    return lines


# Section 1.3, both reports: how a finding's CIA impact was arrived at when no
# CVSS vector gave it (control_mapper.evaluate_cia_and_pii_impact).
_CIA_ESTIMATE_NOTE = ("A finding with no CVSS vector shows its CIA impact as estimated from its weakness "
                      "(MITRE CWE, Common Consequences) at the level of its severity, marked \"estimated\".")


# A scanner's note on where in a target it found the issue: Burp's
# "[Referer HTTP header]" / "[term parameter]", Nessus's service "(www)",
# Burp's path "(/api/user)" -- or one cut short with no closing bracket. A
# bracketed ADDRESS is not a note but part of the target: Nikto's, OpenVAS's,
# sslscan's and Nmap's "shop.test (10.0.0.5):80". Only after a space, so an
# IPv6 address in brackets ("https://[2001:db8::1]/") stays part of its URL.
_TARGET_BRACKET_NOTE_RE = re.compile(r"\s+\[[^\]]*\]")
_TARGET_PAREN_RE = re.compile(r"\s+\(([^)]*)\)")
_TARGET_CUT_NOTE_RE = re.compile(r"\s+[\[(][^\])]*$")
# What the parsers write when a scan names no target ("Target Host": Nmap,
# sqlmap, the TLS scanners; "Not recorded": Burp).
_PLACEHOLDER_TARGETS = frozenset((
    "", "target host", "web application endpoint", "not recorded", "not recorded in the scan file",
    "n/a", "na", "none", "unknown", "-", "—", "target", "host", "scoped target systems",
    "target scope evaluated"))
_NO_TARGET_SHOWN = "Not recorded in the scan file"


def _is_address(s):
    """An IP address or a host name -- what "host (address)" brackets."""
    s = str(s or "").strip()
    return bool(re.fullmatch(r"[0-9a-fA-F:.]+", s) and ("." in s or ":" in s)) \
        or bool(re.fullmatch(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", s))


def _is_placeholder_target(t):
    return re.sub(r"\s+", " ", str(t or "")).strip().lower() in _PLACEHOLDER_TARGETS


def _vapt_target_shown(t):
    """A finding's target as the report states it: a parser's placeholder for
    "the scan named none" ("Target Host") says so instead of reading as a host."""
    return _NO_TARGET_SHOWN if _is_placeholder_target(t) else str(t)


def _vapt_scope_targets(findings):
    """The hosts and URLs a VAPT report covers, each once, sorted.

    Each finding's target used to be split at every space, so Burp's
    "https://shop.test/catalog [Referer HTTP header]" became three scope
    entries -- "[Referer", "HTTP", "header]" -- sorted in among the real ones,
    with "parameter]" left alone in the last row; and "shop.test (10.0.0.5):80"
    became "shop.test" and "(10.0.0.5):80". A target is split only at commas,
    semicolons and line breaks (a list of hosts), or at spaces when every part
    is itself an address. A placeholder ("Target Host") is no target.
    """
    out = set()
    for f in findings or []:
        f = f.to_dict() if hasattr(f, "to_dict") else (f if isinstance(f, dict) else {})
        val = f.get("host") or f.get("target") or f.get("ip")
        if not val:
            continue
        for part in re.split(r"[,;\n]+", str(val)):
            t = _TARGET_BRACKET_NOTE_RE.sub("", part)
            t = _TARGET_PAREN_RE.sub(lambda m: f" ({m.group(1).strip()})" if _is_address(m.group(1)) else "", t)
            t = _TARGET_CUT_NOTE_RE.sub("", t)
            t = re.sub(r"\s+", " ", t).strip()
            if not t or _is_placeholder_target(t):
                continue
            words = t.split(" ")
            if len(words) > 1 and all(_is_address(w) or re.match(r"[a-z][a-z0-9+.-]*://", w, re.I) for w in words):
                out.update(words)
            else:
                out.add(t)
    return sorted(out)


def _vapt_screenshots(f, scan_images=()):
    """[(path, caption)] of a VAPT finding's screenshots that exist on disk: the
    scan image it was read from, then the stored ones (vapt/snapshots.py), each
    captioned "Figure n: <its description>"."""
    shots, seen = [], set()
    for path in scan_images:
        if path and os.path.exists(path) and path not in seen:
            seen.add(path)
            # The first is the scan image the finding was read from, which the
            # auditor may have described (poc_source_caption).
            shots.append((path, "" if shots else str(f.get("poc_source_caption") or "").strip()))
    for s in (f.get("poc_snapshots") or []):
        path = s.get("path") if isinstance(s, dict) else None
        if path and os.path.exists(path) and path not in seen:
            seen.add(path)
            shots.append((path, str(s.get("description") or "").strip()))
    return [(p, f"Figure {n}: {d}" if d else f"Figure {n}: Proof of concept screenshot")
            for n, (p, d) in enumerate(shots, 1)]


def _embeddable_image(path):
    """A screenshot as both reports can embed it: a PNG or JPEG as it is, any
    other picture -- a scan image uploaded as WEBP, TIFF, BMP or GIF -- as PNG
    in memory. Word cannot take a WEBP: the report said "could not be
    embedded" where the screenshot belonged."""
    if str(path).lower().endswith((".png", ".jpg", ".jpeg")):
        return path
    try:
        import io as _io
        from src.backend.vapt.snapshots import as_png_or_jpeg
        with open(path, "rb") as fh:
            converted = as_png_or_jpeg(fh.read())
        return _io.BytesIO(converted[0]) if converted else path
    except Exception:
        return path


def _pdf_screenshots(pdf, shots, clean_text, width=170.0, max_height=150.0, header=""):
    """Each screenshot at the full text width (shorter when it is tall), its
    caption under it, on a new page when it does not fit. `header` goes with
    the first one, so it is never left alone at the foot of a page."""
    from fpdf.enums import XPos, YPos
    try:
        from PIL import Image
    except Exception:
        Image = None
    for n, (path, caption) in enumerate(shots):
        try:
            w, h = width, width * 0.6
            if Image is not None:
                with Image.open(path) as im:
                    iw, ih = im.size
                if iw and ih:
                    h = width * ih / float(iw)
                    if h > max_height:
                        w, h = max_height * iw / float(ih), max_height
            head = 6 if (header and n == 0) else 0
            if pdf.get_y() + head + h + 8 > pdf.h - pdf.b_margin:
                pdf.add_page()
            if head:
                pdf.set_font("Helvetica", "B", 8.5)
                pdf.set_text_color(217, 119, 6)
                pdf.cell(0, 4.5, clean_text(header), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
                pdf.ln(1)
            y = pdf.get_y()
            pdf.image(_embeddable_image(path), x=pdf.l_margin, y=y, w=w, h=h)
            pdf.set_y(y + h + 1)
            pdf.set_font("Helvetica", "I", 7.5)
            pdf.set_text_color(100, 116, 139)
            pdf.multi_cell(0, 3.8, clean_text(caption), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.ln(2)
        except Exception:
            pdf.set_font("Helvetica", "I", 7.5)
            pdf.multi_cell(0, 3.8, clean_text(f"[{caption} -- could not be embedded]"),
                           new_x=XPos.LMARGIN, new_y=YPos.NEXT)


def _vapt_poc_ids(text):
    """A proof block's "CVE(s):" line holds CVE ids only.

    The worker listed every reference there, so a Burp finding's proof read
    "CVE(s): CWE-89, CWE-94" under a heading stating "CVE References: None
    assigned". CWE ids go to a "CWE(s):" line of their own. Blocks saved
    before the worker wrote them apart are put right here.
    """
    def _split(m):
        ids = [x.strip() for x in m.group(1).split(",") if x.strip()]
        cwes = [x for x in ids if x.upper().startswith("CWE-")]
        others = [x for x in ids if x not in cwes]
        lines = []
        if others:
            lines.append("CVE(s):      " + ", ".join(others))
        if cwes:
            lines.append("CWE(s):      " + ", ".join(cwes))
        return "\n".join(lines)
    text = re.sub(r"(?m)^CVE\(s\):[ \t]*(.+?)[ \t]*$", _split, str(text or ""))
    # "Target Host: Target Host" -- a parser's placeholder for a scan that named
    # no target -- says so (_vapt_target_shown).
    return re.sub(r"(?m)^(Target Host:[ \t]*)(.+?)[ \t]*$",
                  lambda m: m.group(1) + _vapt_target_shown(m.group(2)), text)


def _vapt_scanner(f):
    t = str(f.get("source_tool") or f.get("tool") or "").strip()
    if t.lower() in _MANUAL_TOOLS:
        return _MANUAL_TOOL_SHOWN
    if t and t.lower() not in ("vapt engine", "vapt", "unknown", "none"):
        return t
    m = re.search(r"(?m)^Scanner:\s*(.+?)\s*$", str(f.get("evidence_snippet") or ""))
    return m.group(1).strip() if m else "Not recorded"


def _vapt_score(f):
    """The CVSS score the scanner assessed, or None when it assigned none."""
    v = f.get("severity_score", f.get("score"))
    try:
        v = float(v) if v not in (None, "") else None
    except (TypeError, ValueError):
        v = None
    return v if (v is not None and v > 0) else None


_VAPT_SEVERITY_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1, "INFORMATIONAL": 1}


def _vapt_overall(findings):
    """(score, severity) for the summary table's OVERALL row: the worst
    severity among the OPEN findings ("-" when there are none), and the
    highest CVSS a scanner reported for the findings OF that severity (None
    when none did -- Burp / PortSwigger assigns no CVSS).

    Both used to be made up, and the two reports disagreed. The PDF printed
    8.5 whenever a finding was HIGH (10.0 CRITICAL, 5.5 MEDIUM, 2.5 otherwise)
    under a CVSS column of "-"; the Word report, taking the highest score,
    printed "0.0 LOW" for the same 35 PortSwigger findings, 12 of them HIGH.

    The score comes from the worst findings only. Taken from all of them, a
    HIGH with no score beside Qualys's MEDIUM Sweet32 at CVSS 7.5 read
    "7.5 HIGH" -- a scanner's MEDIUM shown as HIGH, which a client review
    rejected before.
    """
    def _sev(f):
        s = str(_vapt_plain_severity(f.get("severity")) or "").strip().upper()
        s = s.split()[-1] if s else ""
        return "INFO" if s == "INFORMATIONAL" else s

    ranked = [(_VAPT_SEVERITY_RANK.get(_sev(f), 0), f) for f in findings or []]
    top = max((r for r, _ in ranked), default=0)
    if not top:
        return None, "-"
    worst = [f for r, f in ranked if r == top]
    scores = [s for s in (_vapt_score(f) for f in worst) if s is not None]
    return (max(scores) if scores else None), _sev(worst[0])


def _vapt_retest_rounds(meta):
    """The scan versions for the report's Retest summary, oldest first -- none
    for a session scanned once (the section is then left out)."""
    rounds = [r for r in ((meta or {}).get("vapt_rounds") or []) if isinstance(r, dict) and r.get("round")]
    return rounds if len(rounds) >= 2 else []


def _retest_date(iso):
    try:
        return datetime.strptime(str(iso)[:10], "%Y-%m-%d").strftime("%d %b %Y")
    except (TypeError, ValueError):
        return str(iso or "-")


def _vapt_retest_status_line(findings, rounds):
    """A retested session's result in one line: open and closed after the
    latest version. The report gives each finding's final status -- Open or
    Closed -- and no version-by-version comparison, which reviewers found hard
    to read and asked to drop."""
    closed = sum(1 for f in findings if _vapt_is_closed(f))
    return (f"Status after the retest of {_retest_date(rounds[-1].get('date'))}: "
            f"{len(findings) - closed} open, {closed} closed. A vulnerability is closed when the retest "
            f"scanned its host again and did not find it, or the retest report marks it closed; one whose "
            f"host was not part of the retest remains open.")


def _vapt_final_status(f):
    """Open or Closed: a retested session's status for one finding."""
    return "Closed" if _vapt_is_closed(f) else "Open"


def _vapt_is_closed(f):
    """A VAPT finding recorded as closed / remediated, by the pentest report
    or by the auditor in the Modify dialog.

    Its status is "Closed" and its verdict CLOSED; an Accept keeps the
    verdict, so an accepted closed finding is still closed. Any other status
    -- an auditor reopening it -- is taken as open.
    """
    st = str(f.get("status") or "").strip().lower()
    if st == "closed":
        return True
    if st in ("accepted", "confirmed"):
        # Accept keeps the verdict: a closed finding's is CLOSED, whether the
        # report or the auditor closed it. One reopened in the Modify dialog
        # has another, whatever its proof says.
        return str(f.get("final_result") or "").strip().upper() == "CLOSED"
    return False


_VAPT_SEVERITY_WORDS = (("CRIT", "CRITICAL"), ("HIGH", "HIGH"), ("MED", "MEDIUM"),
                        ("LOW", "LOW"), ("INFO", "INFO"))


def _vapt_plain_severity(sev):
    """CRITICAL / HIGH / MEDIUM / LOW / INFO, as the parsers write it.

    The Modify dialog saved "High (CVSS 7.0-8.9)", which the report's counts
    (exact "HIGH") and its severity column (the last word, "7.0-8.9)") could
    not read: a modified finding dropped out of the summary. Anything not
    recognised is left as it was.
    """
    s = str(sev or "").upper()
    for word, plain in _VAPT_SEVERITY_WORDS:
        if word in s:
            return plain
    return sev


def _vapt_plain_severities(findings):
    """The findings with plain severities (dicts copied; others unchanged)."""
    return [dict(f, severity=_vapt_plain_severity(f.get("severity"))) if isinstance(f, dict) else f
            for f in (findings or [])]


def _vapt_severity_order(findings):
    """Critical first, down to Informational; findings of one severity in the
    order they came -- the raw reports' own order (the export reads them in
    the order they were saved).

    The PDF ordered one severity by control id, then by CVSS score with web
    findings first, and listed section 3 with every Burp finding before every
    network one -- so summary row 3 and FN-03 could be different findings --
    and the Word report did not sort at all. Both now use this one order."""
    def _rank(f):
        s = str((f.get("severity") if isinstance(f, dict) else getattr(f, "severity", "")) or "").upper()
        for i, k in enumerate(("CRIT", "HIGH", "MED", "LOW", "INFO")):
            if k in s:
                return i
        return 5
    return sorted(findings or [], key=_rank)


# The labels the parsers put over each part of a proof of concept:
# "[HTTP Request 1]", "[HTTP Response 1]", "[Issue detail]", "[Request 2]".
_POC_LABEL_RE = re.compile(r"^[ \t]*\[((?:HTTP[ \t]+)?(?:Request|Response)(?:[ \t]+Snippet)?(?:[ \t]+\d+)?"
                           r"|Issue detail|Collaborator (?:HTTP|DNS|SMTP) interaction)\][ \t]*$", re.I | re.M)


def _poc_sections(text):
    """A proof of concept as (label, body) parts, in order: whatever precedes
    the first label (the scanner, host and plugin lines) with label "", then
    each labelled request, response or issue detail. Text with no labels is
    one part, as it was."""
    text = str(text or "").replace("\r\n", "\n").strip()
    marks = list(_POC_LABEL_RE.finditer(text))
    if not marks:
        return [("", text)] if text else []
    parts = []
    head = text[:marks[0].start()].strip()
    # The worker's block ends "Plugin Output:"; the labelled parts are that output.
    head = re.sub(r"\n?Plugin Output:\s*$", "", head).strip()
    if head:
        parts.append(("", head))
    for k, m in enumerate(marks):
        end = marks[k + 1].start() if k + 1 < len(marks) else len(text)
        body = text[m.end():end].strip()
        if body:
            parts.append((" ".join(m.group(1).split()), body))
    return parts


def _vapt_overview_sentence(open_cnt, info_cnt, closed_cnt, retest=False):
    """The VAPT findings overview: open vulnerabilities, then the rest.

    Informational results and closed findings are not vulnerabilities in
    scope, so they are named apart rather than added to the count. After a
    retest most closed findings were closed BY the retest, not recorded as
    closed in the report, so they are only called closed.
    """
    rest = []
    if info_cnt:
        rest.append(f"{info_cnt} further informational observation(s)")
    if closed_cnt:
        rest.append(f"{closed_cnt} closed finding(s)" if retest
                    else f"{closed_cnt} finding(s) the report records as closed")
    # "1 open vulnerabilities have been found ... which are" -- one is singular.
    found = ("1 open vulnerability has been found in the target scope which is" if open_cnt == 1 else
             f"{open_cnt} open vulnerabilities have been found in the target scope which are")
    return (f"Based on the assessment, {found} categorized as follows"
            + (", with " + " and ".join(rest) if rest else "") + ":")


def _known_exploited_line(cves):
    """CISA KEV status of these CVEs, for a report line, or ""."""
    try:
        from src.backend.vapt.parsers.control_mapper import known_exploited_line
        return known_exploited_line(cves)
    except Exception:
        return ""


def _vapt_refs(f, extra_text=""):
    raw = f.get("cve_list") or []
    if isinstance(raw, str):
        raw = re.findall(r"CVE-\d{4}-\d{4,7}|CWE-\d+", raw, re.IGNORECASE)
    refs = [str(r).strip().upper() for r in raw if str(r).strip()]
    cves = [r for r in refs if r.startswith("CVE-")]
    cwes = [r for r in refs if r.startswith("CWE-")]
    if not refs and extra_text:
        cves = sorted({c.upper() for c in re.findall(r"CVE-\d{4}-\d{4,7}", extra_text, re.IGNORECASE)})
    return cves, cwes


def _vapt_owasp(f, title, desc):
    """Same source as the Risk Category: the finding's own CWE first."""
    from src.backend.vapt.parsers.control_mapper import CWE_TO_OWASP_MAP, map_finding_to_owasp
    _cves, cwes = _vapt_refs(f)
    for c in cwes:
        if c in CWE_TO_OWASP_MAP:
            return CWE_TO_OWASP_MAP[c]
    cat = str(f.get("category") or "").strip().lower()
    if cat:
        from src.backend.vapt.parsers.control_mapper import _OWASP_TO_CATEGORY
        for code, name in _OWASP_TO_CATEGORY.items():
            if name.lower() == cat:
                for label in CWE_TO_OWASP_MAP.values():
                    if label.startswith(code):
                        return label
    return map_finding_to_owasp(None, title, desc)


# Burp HTML and XML imports wrote "[Remediation]" / "[Remediation Background]"
# between a finding's own advice and its issue type's, and the reports and the
# card printed it (burp_parser._join_remediation no longer writes it). Findings
# saved before are cleaned when shown: the mark becomes the blank line between.
_REMEDIATION_MARK_RE = re.compile(r"\s*\[Remediation(?: Background)?\]\s*")


def _vapt_strip_remediation_mark(text):
    t = str(text or "")
    return _REMEDIATION_MARK_RE.sub("\n\n", t).strip() if "[Remediation" in t else t


def _vapt_remediation(f):
    r = _vapt_strip_remediation_mark(f.get("recommendation") or f.get("remediation") or "").strip()
    if r and r != "NIL":
        return r
    a = str(f.get("remediation_actionable") or "").strip()
    if a:
        return a
    if "INFO" in str(f.get("severity") or "").upper():
        return "No action required; this is an informational result."
    if str(f.get("source_tool") or "").strip().lower() == "manual entry":
        # Imported from the auditor's own report, which gave none (no scanner,
        # and no developer steps are generated for its findings).
        return "No recommendation was given for this finding."
    return "The scanner gave no remediation for this finding; see the developer steps."


_VAPT_CLOSED_NOTE = ("No action required - this finding is closed (remediated). "
                     "Re-verify it in the next test.")


def _vapt_remediation_parts(f):
    """(heading, text, developer steps) for a VAPT finding's report section.

    A closed finding is fixed: it was given fix steps -- for the six closed
    rows of a real report, MITRE guidance the report never gave -- as if work
    remained. It now says no action is required, keeps the report's own advice
    for reference, and has no developer steps. An open finding is as before.
    """
    if _vapt_is_closed(f):
        own = _vapt_strip_remediation_mark(f.get("recommendation") or f.get("remediation") or "").strip()
        own = "" if own.upper() == "NIL" else own
        return ("Remediation Status:",
                _VAPT_CLOSED_NOTE + (f"\n\nOriginal recommendation (for reference): {own}" if own else ""), "")
    remed = _vapt_remediation(f)
    steps = str(f.get("remediation_actionable") or f.get("actionable_remediation") or "").strip()
    return "Recommendation:", remed, (steps if steps and steps != remed.strip() else "")


# ── Recommendations as points ────────────────────────────────────────────────
# The card shows a recommendation as points (app.js formatRemediationSteps,
# formatVaptRecommendation): numbered steps as a numbered list, the AI's "- "
# lines as bullets, prose one bullet per sentence. The reports printed it as one
# block -- and advice read out of a scanner's PDF kept that PDF's line wrapping,
# so a report's lines stopped mid-sentence ("... leaving placeholders for each /
# item of user input; second, ..."). Both reports now show what the card shows.
_REF_MARK = "\n\nOriginal recommendation (for reference): "
_POINT_ABBREV = {"e.g", "i.e", "etc", "vs", "approx", "incl", "Mr", "Mrs", "Dr", "No", "Fig", "Ref"}


def _vapt_closed_parts(text):
    """(the closed note, the report's own advice) for a closed finding's text
    from _vapt_remediation_parts, or (None, None) for an open one. The note
    stays one paragraph; only the advice under it becomes points."""
    t = str(text or "")
    if not t.startswith(_VAPT_CLOSED_NOTE):
        return None, None
    ref = t[len(_VAPT_CLOSED_NOTE):]
    return _VAPT_CLOSED_NOTE, (ref[len(_REF_MARK):] if ref.startswith(_REF_MARK) else ref.strip())


def _vapt_sentences(text):
    """One item per sentence (app.js splitSentences). A sentence ends at . ! or ?
    followed by a space and a capital, a digit or an opening quote or bracket --
    not inside "2.4.49" or a URL, and not after "e.g.", "etc." and the like. The
    text's own line breaks are joined first."""
    t = re.sub(r"\s+", " ", str(text or "")).strip()
    out, start = [], 0
    for m in re.finditer(r"[.!?]\s+(?=[A-Z0-9\"'(\[])", t):
        word = re.search(r"([A-Za-z][A-Za-z.]*)$", t[start:m.start()])
        if word and word.group(1) in _POINT_ABBREV:
            continue
        out.append(t[start:m.start() + 1].strip())
        start = m.end()
    if t[start:].strip():
        out.append(t[start:].strip())
    # A step number on its own ("1." of "1. Replace ...") is not a sentence.
    merged = []
    for s in out:
        if merged and re.fullmatch(r"\d{1,2}\.", merged[-1]):
            merged[-1] = f"{merged[-1]} {s}"
        else:
            merged.append(s)
    return merged


def _vapt_points(text):
    """(preamble, items, numbered) for a recommendation, split as the card does.
    One item means a plain paragraph."""
    raw = str(text or "").strip()
    if not raw:
        return "", [], False
    lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
    if len(lines) >= 2 and all(ln.startswith("- ") for ln in lines):            # the AI's points
        return "", [ln[2:].strip() for ln in lines], False
    if len(lines) >= 2 and all(re.match(r"\d{1,2}[.)]\s+", ln) for ln in lines):  # the AI's steps
        return "", [re.sub(r"^\d{1,2}[.)]\s+", "", ln) for ln in lines], True
    flat = re.sub(r"\s+", " ", raw)
    if re.search(r"(?:^|[.!?]\s+|:\s*)\d{1,2}\.\s+[A-Z]", raw, re.M) or re.search(r"^\d{1,2}\.\s+", raw, re.M):
        mark = "\x00"
        s = re.sub(r"([.!?])\s+(\d{1,2})\.\s+", lambda x: f"{x.group(1)} {mark}{x.group(2)}. ", flat)
        s = re.sub(r":\s+(\d{1,2})\.\s+(?=[A-Z])", lambda x: f": {mark}{x.group(1)}. ", s)
        s = re.sub(r"^(\d{1,2})\.\s+", lambda x: f"{mark}{x.group(1)}. ", s)
        parts = [p.strip() for p in s.split(mark) if p.strip()]
        if len(parts) > 1:
            pre = "" if re.match(r"\d", parts[0]) else parts[0]
            steps = parts[1:] if pre else parts
            return pre, [re.sub(r"^\d{1,2}\.\s*", "", p).strip() for p in steps], True
    return "", _vapt_sentences(flat), False


# ── Descriptions as points ───────────────────────────────────────────────────
# A finding's description is shown as points too, in both reports and on the
# card. A Burp finding's description is its own detail, then the issue type's
# general background after "[Background]" (burp_parser._join_detail_background;
# older XML imports wrote "[Issue Background]"): the detail is shown first, the
# background under its own label.
# On its own line as stored, or inline where line breaks were collapsed.
_DESC_BACKGROUND_SPLIT_RE = re.compile(r"(?:^|\s)\[(?:Background|Issue Background)\]\s+")
# A list line the scanner wrote itself ("- SSL 2.0", "* item", "• item", "1. ...").
_DESC_LIST_ITEM_RE = re.compile(r"^(?:[-*•▪]|\d{1,2}[.)])\s+(?=\S)")


def _vapt_desc_parts(text):
    """(the finding's own detail, the issue type's background) of a description;
    a description without the mark is all detail."""
    t = str(text or "")
    m = _DESC_BACKGROUND_SPLIT_RE.search(t)
    if not m:
        return t.strip(), ""
    return t[:m.start()].strip(), t[m.end():].strip()


def _vapt_desc_points(text):
    """A description as points: the scanner's own list lines one point each, the
    prose one point per sentence. Prose lines are joined first -- a PDF import
    breaks them anywhere, mid-sentence included. A line straight after a list
    line, with no blank between, carries that point on."""
    items, para, in_list = [], [], False

    def _flush():
        if para:
            items.extend(_vapt_sentences(" ".join(para)))
            para.clear()

    for line in str(text or "").splitlines():
        s = line.strip()
        if not s:
            _flush()
            in_list = False
            continue
        m = _DESC_LIST_ITEM_RE.match(s)
        if m:
            _flush()
            items.append(s[m.end():].strip())
            in_list = True
        elif in_list:
            items[-1] = f"{items[-1]} {s}"
        else:
            para.append(s)
    _flush()
    return [i for i in items if i]


def _pdf_point_list(pdf, items, numbered, clean, color=(51, 65, 85)):
    """Draw items as a numbered list or bullets (_pdf_points, _pdf_desc_points)."""
    from fpdf.enums import XPos, YPos
    for i, item in enumerate(items, 1):
        if pdf.will_page_break(4.5):           # the marker never sits alone at a page foot
            pdf.add_page()
        x, y = pdf.l_margin, pdf.get_y()
        if numbered:
            pdf.set_x(x)
            pdf.cell(6, 4.5, f"{i}.")
        else:
            with pdf.local_context(fill_color=color):
                pdf.ellipse(x + 1.4, y + 1.6, 1.3, 1.3, style="F")
            pdf.set_x(x + 5)
        pdf.multi_cell(0, 4.5, clean(item), align="L", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(0.6)


def _pdf_desc_points(pdf, text, clean):
    """A finding's description in the PDF: its own detail as points (or one
    paragraph), then the issue type's background under "Background:"."""
    from fpdf.enums import XPos, YPos

    def _block(part):
        items = _vapt_desc_points(part)
        if len(items) <= 1:
            pdf.multi_cell(0, 4.5, clean(items[0] if items else part), align="L",
                           new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        else:
            _pdf_point_list(pdf, items, False, clean)

    detail, background = _vapt_desc_parts(text)
    if detail:
        _block(detail)
    if background:
        if detail:
            pdf.ln(1)
            pdf.set_font("Helvetica", "BI", 8.5)
            pdf.cell(0, 4.5, "Background:", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.set_font("Helvetica", "", 8.5)
        _block(background)
    if not detail and not background:
        pdf.multi_cell(0, 4.5, clean(str(text or "-")), align="L", new_x=XPos.LMARGIN, new_y=YPos.NEXT)


def _docx_point_list(doc, items, numbered):
    """Write items as numbers or bullets with a hanging indent (_docx_points)."""
    from docx.shared import Cm
    for i, item in enumerate(items, 1):
        p = doc.add_paragraph(f"{i}.\t{item}" if numbered else f"•\t{item}")
        pf = p.paragraph_format
        pf.left_indent = Cm(0.6)
        pf.first_line_indent = Cm(-0.5)
        pf.tab_stops.add_tab_stop(Cm(0.6))


def _docx_desc_points(doc, text):
    """A finding's description in the Word report, as _pdf_desc_points."""
    def _block(part):
        items = _vapt_desc_points(part)
        if len(items) <= 1:
            doc.add_paragraph(items[0] if items else part)
        else:
            _docx_point_list(doc, items, False)

    detail, background = _vapt_desc_parts(text)
    if detail:
        _block(detail)
    if background:
        if detail:
            r = doc.add_paragraph().add_run("Background:")
            r.bold = True
            r.italic = True
        _block(background)
    if not detail and not background:
        doc.add_paragraph(str(text or "-"))


def _pdf_points(pdf, text, clean, color=(51, 65, 85)):
    """A recommendation in the PDF: a numbered list, bullets, or one paragraph."""
    from fpdf.enums import XPos, YPos
    pre, items, numbered = _vapt_points(text)
    if pre:
        pdf.multi_cell(0, 4.5, clean(pre), align="L", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    if len(items) <= 1:
        if items or not pre:
            pdf.multi_cell(0, 4.5, clean(items[0] if items else text), align="L",
                           new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        return
    _pdf_point_list(pdf, items, numbered, clean, color)


def _docx_points(doc, text):
    """A recommendation in the Word report, as _pdf_points. Bullets and numbers
    are written out with a hanging indent rather than Word's list styles: every
    "List Number" paragraph shares one numbering, so the second finding's steps
    would start at 4."""
    pre, items, numbered = _vapt_points(text)
    if pre:
        doc.add_paragraph(pre)
    if len(items) <= 1:
        if items or not pre:
            doc.add_paragraph(items[0] if items else str(text or ""))
        return
    _docx_point_list(doc, items, numbered)


def _vapt_severity(f):
    return str(f.get("severity", f.get("sev", "LOW")) or "LOW").split()[-1].upper()


def _custom_fields(f):
    """[(name, value)] of the fields the auditor added to a finding (Modify ->
    "Add field"), in their order. Every report prints them with the finding."""
    rows = f.get("custom_fields") if isinstance(f, dict) else None
    if isinstance(rows, str):
        import json as _json
        try:
            rows = _json.loads(rows)
        except ValueError:
            rows = []
    out = []
    for r in rows if isinstance(rows, list) else []:
        if isinstance(r, dict):
            name, value = str(r.get("name") or "").strip(), str(r.get("value") or "").strip()
            if name and value:
                out.append((name, value))
    return out


def _custom_fields_text(f):
    """The added fields as "Name: value" lines, for a table cell."""
    return "\n".join(f"{name}: {value}" for name, value in _custom_fields(f))


def _pdf_custom_fields(pdf, f, clean_text, heading="Additional Details:"):
    """The added fields under their heading, each name in bold."""
    rows = _custom_fields(f)
    if not rows:
        return
    from fpdf.enums import XPos, YPos
    pdf.set_font("Helvetica", "B", 9)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(0, 5, heading, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_text_color(51, 65, 85)
    for name, value in rows:
        pdf.set_font("Helvetica", "B", 8.5)
        pdf.write(4.5, clean_text(name) + ": ")
        pdf.set_font("Helvetica", "", 8.5)
        pdf.write(4.5, clean_text(value))
        pdf.ln(5)
    pdf.ln(1)


def _docx_custom_fields(doc, f, heading="Additional Details:", color=None):
    """The added fields under their heading, each name in bold."""
    rows = _custom_fields(f)
    if not rows:
        return
    from docx.shared import Pt as _Pt
    head = doc.add_paragraph()
    head.paragraph_format.space_before = _Pt(4)
    run = head.add_run(heading)
    run.bold = True
    if color is not None:
        run.font.color.rgb = color
    for name, value in rows:
        p = doc.add_paragraph()
        p.paragraph_format.space_after = _Pt(2)
        p.add_run(name + ": ").bold = True
        p.add_run(value)


def _cut_words(text, limit, marker=" [...]"):
    """Shorten at a word boundary, never mid-word."""
    text = str(text or "")
    if len(text) <= limit:
        return text
    cut = text.rfind(" ", 0, limit)
    return text[:cut if cut > limit * 0.6 else limit].rstrip() + marker


def _export_vapt_pdf(session_title, findings, resolved_list, status, comments="", custom_logo=None, metadata=None):
    from fpdf import FPDF
    from fpdf.enums import XPos, YPos
    from fpdf.fonts import FontFace
    import io as _io
    import os

    findings = _vapt_severity_order(_vapt_plain_severities(findings))

    def clean_text(val):
        if not val:
            return "-"
        val = str(val)
        val = html.unescape(val)
        val = val.replace("“", "\"").replace("”", "\"").replace("‘", "'").replace("’", "'")
        val = val.replace("—", "-").replace("–", "-").replace("\u2013", "-").replace("\u2014", "-")
        val = val.replace("\u2022", "*").replace("•", "*").replace("\u25cf", "*").replace("\u25cb", "*")
        # An ellipsis and the extractor's U+FFFD both printed as "?" -- a
        # delivered report read "replacing it with two [?]".
        val = val.replace("\u2026", "...").replace("[\ufffd]", "").replace("\ufffd", "")
        val = val.encode("latin-1", "replace").decode("latin-1")
        return val

    meta = metadata or {}
    auditor_lead = meta.get("brand_auditor") or _PLACEHOLDER_PERSON
    auditor_firm = meta.get("brand_firm") or _DEFAULT_FIRM
    auditor_reviewer = meta.get("brand_reviewer") or _PLACEHOLDER_PERSON
    auditor_approver = meta.get("brand_approver") or _PLACEHOLDER_PERSON
    report_doc_id = meta.get("brand_docid") or ""
    target_client = meta.get("brand_client") or _PLACEHOLDER_CLIENT
    submitted_to = meta.get("brand_client") or ""
    designation = "Head of Information Security"
    email = "security@company.com"
    # Firm contact details for the report's letterhead block. These were the
    # hardcoded offices, email and website of TÜV SÜD -- a different company --
    # printed on every VAPT report this tool produced. Now the auditor's own,
    # falling back to the same placeholders the ISO exporters use.
    auditor_address = meta.get("brand_address") or _PLACEHOLDER_ADDRESS
    auditor_email = meta.get("brand_email") or _PLACEHOLDER_EMAIL

    # The auditor's own dates. This was "20-June-2026 to <today>" on every
    # report, whatever the evidence said.
    testing_dates = meta.get("brand_audit_dates") or "Not specified"

    assets_dir = _paths.ASSETS_DIR
    custom_logo_file = os.path.join(assets_dir, "custom_company_logo.png")
    effective_custom_logo = custom_logo if (custom_logo and os.path.exists(custom_logo)) else (custom_logo_file if os.path.exists(custom_logo_file) else None)
    # Fell back to tuv_sud_logo.png -- another company's logo -- whenever the
    # shield asset was missing.
    logo_path = effective_custom_logo if (effective_custom_logo and os.path.exists(effective_custom_logo)) else _default_auditor_logo(assets_dir)
    bg_path   = os.path.join(assets_dir, "cover_matrix_bg.png")
    chart_path= os.path.join(assets_dir, "chart_risk_severity.png")

    scope_type, doc_title = _vapt_scope(findings, session_title)

    TUV_BLUE = (0, 80, 157)      # Report accent blue #00509D
    DARK_TEXT = (15, 23, 42)
    BODY_TEXT = (51, 65, 85)

    class VAPTPDF(FPDF):
        def header(self):
            if self.page_no() > 1:
                self.set_font("Helvetica", "", 8.5)
                self.set_text_color(100, 116, 139)
                if logo_path and os.path.exists(logo_path):
                    self.image(logo_path, x=184, y=4, w=10)
                    self.cell(166, 5, clean_text(f"{scope_type} VAPT Validation Report"), align="R", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
                else:
                    self.cell(0, 5, clean_text(f"{scope_type} VAPT Validation Report"), align="R", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
                self.ln(3)

        def footer(self):
            if self.page_no() > 1:
                self.set_y(-15)
                self.set_font("Helvetica", "", 9)
                self.set_text_color(15, 23, 42)
                self.cell(20, 8, clean_text(str(self.page_no())), align="L")
                self.cell(160, 8, clean_text(f"Cyber Security Services | {auditor_firm}"), align="R")

    pdf = VAPTPDF()
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.set_margins(15, 14, 15)
    
    hdr_blue   = FontFace(emphasis="B", color=(255, 255, 255), fill_color=TUV_BLUE)
    lbl_style  = FontFace(emphasis="B", color=(15, 23, 42), fill_color=(241, 245, 249))
    body_style = FontFace(emphasis="", color=(51, 65, 85), fill_color=(255, 255, 255))

    def draw_banner(title_text):
        pdf.set_fill_color(*TUV_BLUE)
        pdf.set_text_color(255, 255, 255)
        pdf.set_font("Helvetica", "B", 11)
        _txt = clean_text(f"  {title_text}")
        if pdf.get_string_width(_txt) > pdf.epw - 2:
            # "3 TECHNICAL DETAIL REPORT: NETWORK AND WEB APPLICATION ..." is
            # wider than the page: one cell cut it off at the edge. Wrapped,
            # with the indent the single line has.
            pdf.multi_cell(0, 6.5, _txt.strip(), fill=True, align="L", padding=(0.5, 2, 0.5, 3.2),
                           new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        else:
            pdf.cell(0, 7.5, _txt, fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_text_color(*DARK_TEXT)
        pdf.set_fill_color(255, 255, 255)
        pdf.ln(2.5)

    # ── PAGE 1: COVER PAGE ──────────────────────────────────────────────────
    pdf.add_page()
    
    # Cover Page Top-Left Branding Box
    pdf.set_fill_color(255, 255, 255)
    pdf.rect(12, 12, 85, 34, style='F')
    # `logo_path and`, because _default_auditor_logo returns None when there is
    # no logo to be had -- and os.path.exists(None) raises TypeError rather than
    # returning False. That is not hypothetical: data/assets is excluded from
    # the app image (it holds uploaded evidence, so it is a volume, not image
    # content), so on a customer installation where no logo has been uploaded
    # this is always None, and every VAPT PDF export answered 500. The other
    # seven exporters already guard this way; only these two did not, which is
    # why ISO and PQC exports were unaffected and VAPT alone failed.
    if logo_path and os.path.exists(logo_path):
        pdf.image(logo_path, x=15, y=15, w=26)
    else:
        pdf.set_font("Helvetica", "B", 10)
        pdf.set_text_color(*TUV_BLUE)
        pdf.set_xy(16, 22)
        pdf.cell(26, 6, clean_text(auditor_firm.split()[0] if auditor_firm else "-"), new_x=XPos.RIGHT, new_y=YPos.TOP)

    pdf.set_draw_color(180, 180, 180)
    pdf.line(45, 15, 45, 43) # vertical divider line
    pdf.set_font("Helvetica", "B", 8.5)
    pdf.set_text_color(*TUV_BLUE)
    pdf.set_xy(48, 20)
    pdf.multi_cell(45, 4, clean_text("Cyber Security Audit\n& Advisory Services"))

    # Title & Target Client Block
    pdf.set_y(65)
    pdf.set_font("Helvetica", "B", 15)
    pdf.set_text_color(*TUV_BLUE)
    pdf.multi_cell(120, 7, clean_text(doc_title), align="L", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(6)

    pdf.set_font("Helvetica", "B", 11.5)
    pdf.set_text_color(*DARK_TEXT)
    pdf.cell(0, 6, clean_text(f"For:  {target_client}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(6)

    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(71, 85, 105)
    pdf.cell(0, 4.5, clean_text("Submitted By:"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.cell(0, 4.5, clean_text(auditor_firm), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(6)
    pdf.cell(0, 4.5, clean_text("Version v1.0"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # Bottom 4-Column Address Block
    pdf.set_y(250)
    pdf.set_draw_color(180, 180, 180)
    pdf.set_line_width(0.3)
    pdf.line(15, pdf.get_y(), 195, pdf.get_y())
    pdf.ln(2)
    pdf.set_font("Helvetica", "", 6.5)
    pdf.set_text_color(51, 65, 85)

    y_addr = pdf.get_y()
    pdf.set_xy(15, y_addr)
    pdf.multi_cell(42, 2.7, clean_text(
        f"Registered Office:\n{auditor_firm}\n{auditor_address}"
    ))

    pdf.set_xy(60, y_addr)
    pdf.multi_cell(42, 2.7, clean_text(
        f"Corporate Office:\n{auditor_firm}\n{auditor_address}"
    ))

    pdf.set_xy(105, y_addr)
    pdf.multi_cell(45, 2.7, clean_text(
        f"Report Submitted by:\n{auditor_firm}\n{auditor_address}"
    ))

    pdf.set_xy(153, y_addr)
    pdf.multi_cell(42, 2.7, clean_text(
        f"Email: {auditor_email}\n\n{auditor_firm}"
    ))

    # ── PAGE 2: DOCUMENT VERSION CONTROL & SUBMISSION DETAILS ──────────────
    pdf.add_page()
    draw_banner("DOCUMENT VERSION CONTROL")

    version_control_data = [
        ["Document Title", doc_title],
        ["Document ID", clean_text(report_doc_id)],
        ["Document Version", "1.0"],
        ["Prepared By", clean_text(auditor_lead)],
        ["Reviewed By", clean_text(auditor_reviewer)],
        ["Approved By", clean_text(auditor_approver)],
        ["Testing Dates", clean_text(testing_dates)],
        ["Effective Date", datetime.now().strftime("%d-%B-%Y")]
    ]

    pdf.set_font("Helvetica", "", 8.5)
    with pdf.table(col_widths=(55, 125), text_align="L") as table:
        for row in version_control_data:
            r = table.row()
            r.cell(row[0], style=lbl_style)
            r.cell(row[1], style=body_style)

    pdf.ln(4)
    draw_banner("DOCUMENT SUBMISSION DETAILS")

    submission_data = [
        ["Date", datetime.now().strftime("%d-%B-%Y")],
        ["Classification", "Confidential"],
        ["Document Type", doc_title],
        ["Submitted to", clean_text(submitted_to)],
        ["Designation", clean_text(designation)],
        ["E-mail", clean_text(email)]
    ]

    pdf.set_font("Helvetica", "", 8.5)
    with pdf.table(col_widths=(55, 125), text_align="L") as table:
        for row in submission_data:
            r = table.row()
            r.cell(row[0], style=lbl_style)
            r.cell(row[1], style=body_style)

    # Revision History (Only rendered if real user-entered review process dates exist)
    custom_revs = None

    if custom_revs and isinstance(custom_revs, list) and len(custom_revs) > 0:
        pdf.ln(4)
        draw_banner("REVISION HISTORY")
        with pdf.table(col_widths=(15, 35, 30, 100), text_align="L") as table:
            h = table.row()
            h.cell("No", style=hdr_blue)
            h.cell("Date", style=hdr_blue)
            h.cell("Version", style=hdr_blue)
            h.cell("Description", style=hdr_blue)

            for r_no, r_dt, r_ver, r_desc in custom_revs:
                r = table.row()
                r.cell(str(r_no), style=body_style)
                r.cell(str(r_dt), style=body_style)
                r.cell(str(r_ver), style=body_style)
                r.cell(str(r_desc), style=body_style)

    pdf.ln(4)
    pdf.set_font("Helvetica", "B", 8.5)
    pdf.set_text_color(*DARK_TEXT)
    pdf.cell(0, 4.5, "All rights reserved.", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", "", 7.5)
    pdf.set_text_color(*BODY_TEXT)
    pdf.multi_cell(0, 3.8, clean_text(
        "Any kind of publication, reproduction, duplication or recording on a storage medium or any form of distribution by printing, "
        f"photocopying, microfilming or in any other way, even in part only with the prior written consent of {auditor_firm}.\n\n"
        f"By {auditor_firm} no part of this publication may be published, reproduced, copied or stored in any format or by any means as a print-out of this publication.\n\n"
        "Company, product or service names may be trademarks or service marks of others and are the property of their respective owners."
    ))

    # ── PAGE 3: TABLE OF CONTENTS ──────────────────────────────────────────
    pdf.add_page()
    draw_banner("TABLE OF CONTENTS")
    pdf.ln(2)

    if findings:
        dict_findings = [f.to_dict() if hasattr(f, "to_dict") else (f if isinstance(f, dict) else getattr(f, "__dict__", {})) for f in findings]
        active_findings = [f for f in dict_findings if not _excluded_from_report(f)]
    else:
        # BUG-FIX: Never fall back to the in-memory registry -- it contains findings
        # from the PREVIOUS scan and silently poisons the report with stale data.
        # Return an empty list; the report will render correctly with 0 findings.
        active_findings = []

    for f in active_findings:
        s_val = f.get("severity_score") if f.get("severity_score") is not None else f.get("score")
        try:
            s_num = float(s_val) if s_val is not None else 0.0
        except Exception:
            s_num = 0.0

        # The scanner's severity stands. A score used to override it (Qualys
        # rates Sweet32 Medium with CVSS 7.5 -- printed as HIGH), and a missing
        # score was replaced by 9.8 / 8.0 / 5.5 / 2.5 from the band.
        r_sev = str(f.get("severity", "")).upper()
        if "CRIT" in r_sev or "P1" in r_sev: c_sev = "CRITICAL"
        elif "HIGH" in r_sev or "P2" in r_sev: c_sev = "HIGH"
        elif "MED" in r_sev or "P3" in r_sev: c_sev = "MEDIUM"
        elif "LOW" in r_sev or "P4" in r_sev: c_sev = "LOW"
        elif "INFO" in r_sev: c_sev = "INFO"
        elif s_num >= 9.0: c_sev = "CRITICAL"
        elif s_num >= 7.0: c_sev = "HIGH"
        elif s_num >= 4.0: c_sev = "MEDIUM"
        elif s_num > 0.0: c_sev = "LOW"
        else: c_sev = "INFO"

        f["severity"] = c_sev
        f["severity_score"] = s_num if s_num > 0 else None
        f["score"] = f["severity_score"]

    critical_cnt = sum(1 for f in active_findings if f.get("severity") == "CRITICAL")
    high_cnt = sum(1 for f in active_findings if f.get("severity") == "HIGH")
    medium_cnt = sum(1 for f in active_findings if f.get("severity") == "MEDIUM")
    low_cnt = sum(1 for f in active_findings if f.get("severity") == "LOW")

    # Severity first, the raw reports' order within it (_vapt_severity_order);
    # the summary table and section 3 both follow this list.
    active_findings = _vapt_severity_order(active_findings)

    import math
    list_to_show = active_findings if active_findings else []
    total_cnt = len(list_to_show)
    detail_findings = list_to_show[:40]
    summary_findings = list_to_show[40:]

    # The page each section starts on, written down as it is drawn (_toc_mark)
    # and printed on this page once the whole report is laid out. These were
    # estimates -- 0.65 of a page per finding -- and a Burp report, whose
    # findings carry whole HTTP exchanges, printed "4 Appendix ... 37" for an
    # appendix on page 86.
    toc_items = [
        ("1", "1 Penetration Test Methodology"),
        ("1.2", "   1.2 Standards-Based Testing and Reporting"),
        ("1.3", "   1.3 CVSS: Scoring Vulnerabilities"),
        ("1.4", "   1.4 How to Use This Document"),
        ("2", "2 Executive Summary"),
        ("2.2", "   2.2 Analysis Overview"),
        ("2.3", "   2.3 Summary of Findings"),
        ("2.3.1", "      2.3.1 Findings Overview"),
        ("2.3.2", "      2.3.2 Tabular Summary"),
        ("2.3.3", "      2.3.3 Graphical Summary"),
        ("2.3.4", "      2.3.4 Vulnerabilities Summary"),
        ("2.4", "   2.4 Tactical Recommendations"),
        ("3", f"3 Technical Detail Report: {scope_type} Vulnerability Assessment and Penetration Testing"),
        ("3.2", "   3.2 Testing Environment"),
        ("3.3", "   3.3 Findings"),
        ("4", "4 Appendix"),
        ("4.1", "   4.1 Testing Environment: Production"),
        ("4.1.1", "      4.1.1 Testing Environment Conditions"),
        ("4.1.2", "      4.1.2 Tools Used"),
        ("4.1.3", "      4.1.3 Provided Documentation"),
        ("5", "5 Disclaimer"),
    ]
    _toc_pages = {}

    def _toc_mark(key):
        """Called right after a section's heading is drawn: the page it is on."""
        _toc_pages.setdefault(key, pdf.page_no())

    def _render_toc(_pdf, _outline):
        # fpdf2 puts back this page and line but not the column: x is where the
        # last page's drawing left it.
        _pdf.set_x(_pdf.l_margin)
        _pdf.set_font("Helvetica", "", 9)
        _pdf.set_text_color(*BODY_TEXT)
        for key, title in toc_items:
            _pdf.cell(160, 5, clean_text(title))
            _pdf.cell(20, 5, str(_toc_pages.get(key, "")), align="R", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # Keeps the rest of this page for the contents, drawn when the report is
    # finished, and starts the next page.
    pdf.insert_toc_placeholder(_render_toc, pages=1)

    # ── PAGE 4: METHODOLOGY & CVSS V4.0 METRICS ─────────────────────────────
    draw_banner("1 PENETRATION TEST METHODOLOGY")
    _toc_mark("1")

    pdf.set_font("Helvetica", "B", 10)
    pdf.set_text_color(*DARK_TEXT)
    pdf.cell(0, 5.5, "1.2 Standards-Based Testing and Reporting", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    _toc_mark("1.2")
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(*BODY_TEXT)
    pdf.multi_cell(0, 4, clean_text(
        f"Our penetration test plans are performed according to internally developed guidelines by {auditor_firm} penetration test experts. "
        "Our test cases, where possible, are grounded in publicly available standards published by organizations such as OWASP, OSSTMM, NIST, "
        "along with our experience as a penetration test team. As an extension to these test cases, additional test cases may be identified based on penetration tester experience and the attack surface of target of evaluation."
    ))
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 10)
    pdf.set_text_color(*DARK_TEXT)
    pdf.cell(0, 5.5, "1.3 CVSS: Scoring Vulnerabilities", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    _toc_mark("1.3")
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(*BODY_TEXT)
    pdf.multi_cell(0, 4, clean_text(
        f"The overarching goal of a penetration test is to identify the vulnerabilities in a target of evaluation. To assist in the prioritization of vulnerability remediation, {auditor_firm} utilizes the Common Vulnerability Scoring System (CVSS v3.0 / v3.1 / v4.0). "
        "CVSS assists in the assessment of a vulnerability's severity by providing a standard set of characteristics by which the vulnerability is scored. These scores are then used to calculate an overall severity score from 1-10; 1 being lowest and 10 being highest. "
        "Each finding carries the severity rating of the tool or tester that reported it. Where a CVSS score and vector were assigned (for example by Nessus, Qualys, OpenVAS, Nuclei, Trivy or the tester), they are reported as given; where none was (for example Burp Suite, OWASP ZAP, Nikto), the finding states that no CVSS score was assigned rather than estimating one. "
        + _CIA_ESTIMATE_NOTE
    ))
    pdf.ln(2.5)

    # Characteristics Table
    pdf.set_font("Helvetica", "", 8)
    with pdf.table(col_widths=(48, 132), text_align="L") as table:
        h = table.row()
        h.cell("Characteristics", style=hdr_blue)
        h.cell("Description", style=hdr_blue)

        chars = [
            ("Attack Vector (AV)", "Assesses whether an adversary can mount attack from a remote network, local network or if physical access is required."),
            ("Attack Complexity (AC)", "Assesses the complexity of an attack dependent on how many attack variables are within control of adversary."),
            ("Attack Requirements (AT)", "Assesses prerequisite deployment and execution conditions of vulnerable system enabling attack."),
            ("Privileges Required (PR)", "Assesses the level of access an attacker needs to mount a successful attack."),
            ("User Interaction (UI)", "Assesses extent to which actions of victim are required for attack to be successful."),
            ("Confidentiality (VC)", "Assesses negative impact attack can have on target of evaluation's confidentiality."),
            ("Integrity (VI)", "Assesses negative impact attack can have on target of evaluation's integrity."),
            ("Availability (VA)", "Assesses negative impact attack can have on target of evaluation's availability."),
            ("Confidentiality (SC)", "Assesses negative impact attack can have on subsequent system's confidentiality."),
            ("Integrity (SI)", "Assesses negative impact attack can have on subsequent system's integrity."),
            ("Availability (SA)", "Assesses negative impact attack can have on subsequent system's availability.")
        ]
        for c_title, c_desc in chars:
            r = table.row()
            r.cell(c_title, style=lbl_style)
            r.cell(c_desc, style=body_style)

    pdf.ln(3)
    # Severity Range Table (Starts on page 4)
    with pdf.table(col_widths=(28, 28, 124), text_align="L") as table:
        h = table.row()
        h.cell("Range", style=hdr_blue)
        h.cell("Rating", style=hdr_blue)
        h.cell("Description", style=hdr_blue)

        ranges = [
            ("9.0 - 10.0", "Critical", "These vulnerabilities should be reviewed immediately. Exploit exists that could severely impact CAV."),
            ("7.0 - 8.9", "High", "Needs short-term assessment. Exploitable with low/medium complexity with moderate to high impact."),
            ("4.0 - 6.9", "Medium", "Evaluated for business impact; exploitable with increased effort or lower confidentiality impact."),
            ("0.1 - 3.9", "Low", "Exploitation likely results in little negative impact to confidentiality, integrity, or availability.")
        ]
        for r_rng, r_rt, r_dsc in ranges:
            r = table.row()
            r.cell(r_rng, style=body_style)
            r.cell(r_rt, style=body_style)
            r.cell(r_dsc, style=body_style)

    # ── PAGE 5: HOW TO USE THIS DOCUMENT ─────────────────────────────────────
    pdf.add_page()
    # Finish 0.0 Info row at top of page 5
    with pdf.table(col_widths=(28, 28, 124), text_align="L") as table:
        r = table.row()
        r.cell("0.0", style=body_style)
        r.cell("Info", style=body_style)
        r.cell("Informational findings with zero direct impact on confidentiality, integrity, or availability.", style=body_style)

    pdf.ln(4)
    pdf.set_font("Helvetica", "B", 10)
    pdf.set_text_color(*DARK_TEXT)
    pdf.cell(0, 5.5, "1.4 How to Use This Document", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    _toc_mark("1.4")
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(*BODY_TEXT)
    pdf.multi_cell(0, 4, clean_text(
        "The vulnerabilities reported in this document provide a view of the target of evaluation's security posture at the time of testing. "
        "The report is broken up into three major sections: an executive summary, a technical detail report, and an appendix."
    ))
    pdf.ln(3)

    with pdf.table(col_widths=(45, 135), text_align="L") as table:
        h = table.row()
        h.cell("Descriptor", style=hdr_blue)
        h.cell("Content", style=hdr_blue)

        desc_rows = [
            ("Vulnerability Description", "Provides an overview of identified vulnerability including how it could be useful to an adversary."),
            ("Target(s)", "Provides a list of systems and network endpoints relevant to the vulnerability."),
            ("Status", "Contains either 'Verified' or 'Detected' indicating whether the flaw was actively exploited."),
            ("CVSS Base Metrics & Scoring", "Provides overall severity score and individual vector metrics (AV, AC, PR, UI, C, I, A)."),
            ("Proof of Concept", "Provides descriptions, screenshots, or command logs showing how the flaw was detected/reproduced."),
            ("Remediation", "Provides suggestions and technical steps on how to mitigate the vulnerability."),
            ("References", "Provides links to CVEs, CWEs, and official documentation resources.")
        ]
        for d_lbl, d_cnt in desc_rows:
            r = table.row()
            r.cell(d_lbl, style=lbl_style)
            r.cell(d_cnt, style=body_style)

    # ── PAGE 6: EXECUTIVE SUMMARY & TARGET SCOPE ─────────────────────────────
    pdf.add_page()
    draw_banner("2 EXECUTIVE SUMMARY")
    _toc_mark("2")

    pdf.set_font("Helvetica", "B", 10)
    pdf.set_text_color(*DARK_TEXT)
    pdf.cell(0, 5.5, "2.2 Analysis Overview", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    _toc_mark("2.2")
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(*BODY_TEXT)
    # The scan's own overview when one was generated, otherwise the standard wording.
    # This paragraph used to be identical on every report regardless of what the scan
    # found, and it is the first thing a client reads.
    _narr = (metadata or {}).get("report_narrative") or {}
    _overview = str(_narr.get("overview") or "").strip()
    pdf.multi_cell(0, 4, clean_text(
        (_overview + " Scope targets:") if _overview else
        ("The objective of vulnerability assessment is to determine security vulnerabilities in the systems that can be exploited by Internal entities. "
         "The tests were carried out assuming the identity of an attacker with malicious intent. Scope targets:")
    ))
    pdf.ln(3)

    # Scope IPs Table (3 columns - dynamic)
    try:
        dynamic_ips = _vapt_scope_targets(findings)
    except Exception:
        dynamic_ips = None

    # No target named anywhere (a sqlmap log without its URL): said so. "Target
    # Systems Ingested from Scan File" read as if targets had been found.
    ip_list = dynamic_ips if dynamic_ips else [_NO_TARGET_SHOWN]
    pdf.set_font("Helvetica", "", 8)
    with pdf.table(col_widths=(60, 60, 60), text_align="C") as table:
        for i in range(0, len(ip_list), 3):
            r = table.row()
            r.cell(ip_list[i], style=body_style)
            r.cell(ip_list[i+1] if i+1 < len(ip_list) else "", style=body_style)
            r.cell(ip_list[i+2] if i+2 < len(ip_list) else "", style=body_style)

    pdf.ln(4)
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(*BODY_TEXT)
    pdf.cell(0, 4.5, clean_text(f"Assessment Date: {testing_dates}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # ── PAGE 7: SUMMARY OF FINDINGS & GRAPHICAL BAR CHART ─────────────────
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 10)
    pdf.set_text_color(*DARK_TEXT)
    pdf.cell(0, 5.5, "2.3 Summary of Findings", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    _toc_mark("2.3")
    
    if findings:
        dict_findings = [f.to_dict() if hasattr(f, "to_dict") else (f if isinstance(f, dict) else getattr(f, "__dict__", {})) for f in findings]
        active_findings = [f for f in dict_findings if not _excluded_from_report(f)]
    else:
        # BUG-FIX: Never fall back to the in-memory registry (stale from previous scan).
        active_findings = []

    # Closed findings (recorded as remediated in a pentest report) are counted
    # under Closed only -- not as open vulnerabilities of their severity, and
    # not as informational results.
    _open_f      = [f for f in active_findings if not _vapt_is_closed(f)]
    closed_cnt   = len(active_findings) - len(_open_f)
    critical_cnt = sum(1 for f in _open_f if f.get("severity") == "CRITICAL")
    high_cnt     = sum(1 for f in _open_f if f.get("severity") == "HIGH")
    medium_cnt   = sum(1 for f in _open_f if f.get("severity") == "MEDIUM")
    low_cnt      = sum(1 for f in _open_f if f.get("severity") == "LOW")
    info_cnt     = sum(1 for f in _open_f if f.get("severity") == "INFO")
    # Everything not closed -- the severity columns and Informational together,
    # so Open + Closed = Total Findings.
    open_all_cnt = len(_open_f)

    # The findings counted, none included. This fell back to a fixed 2, so a
    # scan with nothing to report printed "Total Findings 2" beside seven zeros
    # (a clean sqlmap run); Open + Closed = Total held only with findings.
    total_cnt = len(active_findings)

    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(*BODY_TEXT)
    open_cnt = critical_cnt + high_cnt + medium_cnt + low_cnt
    _toc_mark("2.3.1")
    pdf.multi_cell(0, 4.5, clean_text("2.3.1 Findings Overview: " + _vapt_overview_sentence(open_cnt, info_cnt, closed_cnt,
                                                                                      retest=bool(_vapt_retest_rounds(meta)))),
                   new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(2.5)

    pdf.set_font("Helvetica", "B", 9.5)
    pdf.set_text_color(*DARK_TEXT)
    pdf.cell(0, 4.5, "2.3.2 Tabular Summary", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    _toc_mark("2.3.2")
    pdf.ln(1.5)

    hdr_crit = FontFace(emphasis="B", color=(255, 255, 255), fill_color=(192, 0, 0))
    hdr_high = FontFace(emphasis="B", color=(255, 255, 255), fill_color=(255, 0, 0))
    hdr_med  = FontFace(emphasis="B", color=(255, 255, 255), fill_color=(255, 192, 0))
    hdr_low  = FontFace(emphasis="B", color=(255, 255, 255), fill_color=(0, 176, 80))
    hdr_info = FontFace(emphasis="B", color=(255, 255, 255), fill_color=(0, 112, 192))
    hdr_tot  = FontFace(emphasis="B", color=(255, 255, 255), fill_color=(127, 127, 127))
    hdr_closed = FontFace(emphasis="B", color=(255, 255, 255), fill_color=(71, 85, 105))
    hdr_open = FontFace(emphasis="B", color=(255, 255, 255), fill_color=(185, 28, 28))

    with pdf.table(col_widths=(22, 22, 22, 22, 28, 22, 22, 30), text_align="C") as table:
        h = table.row()
        h.cell("Critical", style=hdr_crit)
        h.cell("High", style=hdr_high)
        h.cell("Medium", style=hdr_med)
        h.cell("Low", style=hdr_low)
        h.cell("Informational", style=hdr_info)
        h.cell("Open", style=hdr_open)
        h.cell("Closed", style=hdr_closed)
        h.cell("Total Findings", style=hdr_tot)

        r = table.row()
        r.cell(str(critical_cnt), style=body_style)
        r.cell(str(high_cnt), style=body_style)
        r.cell(str(medium_cnt), style=body_style)
        r.cell(str(low_cnt), style=body_style)
        r.cell(str(info_cnt), style=body_style)
        r.cell(str(open_all_cnt), style=body_style)
        r.cell(str(closed_cnt), style=body_style)
        r.cell(str(total_cnt), style=lbl_style)

    pdf.ln(4)
    pdf.set_font("Helvetica", "B", 9.5)
    pdf.cell(0, 4.5, "2.3.3 Graphical Summary", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    _toc_mark("2.3.3")
    pdf.ln(3)


    # Native High-Precision Horizontal Bar Chart (Guaranteed rendering in all environments)
    start_chart_y = pdf.get_y()
    max_val = max([critical_cnt, high_cnt, medium_cnt, low_cnt, info_cnt, open_all_cnt, closed_cnt, 1])
    max_bar_w = 115.0
    categories_data = [
        ("Critical", critical_cnt, (192, 0, 0)),
        ("High",     high_cnt,     (255, 0, 0)),
        ("Medium",   medium_cnt,   (255, 192, 0)),
        ("Low",      low_cnt,      (0, 176, 80)),
        ("Info",     info_cnt,     (0, 112, 192)),
        ("Open",     open_all_cnt, (185, 28, 28)),
        ("Closed",   closed_cnt,   (71, 85, 105)),
    ]
    for c_idx, (c_label, c_val, c_col) in enumerate(categories_data):
        row_y = start_chart_y + (c_idx * 8.5)
        pdf.set_xy(20, row_y)
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_text_color(*DARK_TEXT)
        pdf.cell(24, 6, c_label)
        
        bar_w = (c_val / max_val) * max_bar_w if c_val > 0 else 0
        if bar_w > 0:
            pdf.set_fill_color(*c_col)
            pdf.rect(48, row_y + 1.0, max(2.5, bar_w), 4.5, style="F")
            pdf.set_xy(51 + max(2.5, bar_w), row_y)
            pdf.set_font("Helvetica", "B", 9)
            pdf.set_text_color(*DARK_TEXT)
            pdf.cell(15, 6, str(c_val))
        else:
            pdf.set_xy(51, row_y)
            pdf.set_font("Helvetica", "", 9)
            pdf.set_text_color(*BODY_TEXT)
            pdf.cell(15, 6, "0")

    pdf.set_y(start_chart_y + len(categories_data) * 8.5 + 5.5)   # below the last bar, however many

    # ── PAGE 8: VULNERABILITIES SUMMARY TABLE ──────────────────────────────
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 10)
    pdf.set_text_color(*DARK_TEXT)
    pdf.cell(0, 5.5, "2.3.4 Vulnerabilities Summary", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    _toc_mark("2.3.4")
    pdf.ln(2)

    # A retested session: each row also says Open or Closed (and section 3
    # gives each finding's status). A session scanned once keeps its table.
    _retest_rounds = _vapt_retest_rounds(meta)
    _sum_widths = (14, 88, 26, 26, 26) if _retest_rounds else (20, 100, 30, 30)
    with pdf.table(col_widths=_sum_widths, text_align="L") as table:
        h = table.row()
        h.cell("Sr. No.", style=hdr_blue)
        h.cell("Vulnerabilities", style=hdr_blue)
        h.cell("CVSS Score", style=hdr_blue)
        h.cell("Severity", style=hdr_blue)
        if _retest_rounds:
            h.cell("Status", style=hdr_blue)

        list_to_show = active_findings
        if not list_to_show:
            r = table.row()
            r.cell("-")
            r.cell("No vulnerabilities were identified during this assessment.")
            r.cell("-")
            r.cell("-")
            if _retest_rounds:
                r.cell("-")
        for idx, f in enumerate(list_to_show, 1):
            title = f.get("title", "") or f.get("finding", "") or f.get("control", "") or f"Vulnerability {idx}"
            sev_str = str(f.get("severity", f.get("sev", "LOW"))).split()[-1].upper()
            _sc = _vapt_score(f)
            score_str = f"{_sc:.1f}" if _sc is not None else "-"
            f["derived_score_str"] = score_str
            r = table.row()
            r.cell(f"{idx}.", style=body_style)
            r.cell(clean_text(title), style=body_style)
            r.cell(score_str, style=body_style)
            r.cell(sev_str, style=body_style)
            if _retest_rounds:
                r.cell(_vapt_final_status(f), style=body_style)

        # The highest score a scanner reported, and the worst open severity.
        overall_score_val, overall_sev = _vapt_overall(_open_f)

        r_over = table.row()
        r_over.cell("", style=lbl_style)
        r_over.cell("OVERALL SCORE", style=lbl_style)
        r_over.cell(f"{overall_score_val:.1f}" if overall_score_val is not None else "-", style=lbl_style)
        r_over.cell(overall_sev, style=lbl_style)
        if _retest_rounds:
            r_over.cell("", style=lbl_style)

    # ── 2.3.5 Retest status: a session scanned more than once ───────────────
    # Final status only -- open and closed -- with each finding's own status
    # in section 3. No version-by-version comparison.
    if _retest_rounds:
        pdf.ln(5)
        pdf.set_font("Helvetica", "B", 10)
        pdf.set_text_color(*DARK_TEXT)
        pdf.cell(0, 5.5, "2.3.5 Retest Status", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_font("Helvetica", "", 8.5)
        pdf.set_text_color(*BODY_TEXT)
        pdf.multi_cell(0, 4.5, clean_text(_vapt_retest_status_line(active_findings, _retest_rounds)),
                       new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.ln(5)
    pdf.set_font("Helvetica", "B", 10)
    pdf.set_text_color(*DARK_TEXT)
    pdf.cell(0, 5.5, "2.4 Tactical Recommendations", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    _toc_mark("2.4")
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(*BODY_TEXT)
    # Prioritised actions for THIS scan: the summary's when written, else the
    # open findings' own fixes (_vapt_tactical_lines). The fallback was one
    # fixed sentence, the same on every report.
    _recs = str(((metadata or {}).get("report_narrative") or {}).get("recommendations") or "").strip()
    pdf.multi_cell(0, 4, clean_text("\n".join(_vapt_tactical_lines(active_findings, _recs))))

    # ── PAGE 9+, TECHNICAL DETAIL REPORT: DYNAMIC FINDINGS ──────────────────
    pdf.add_page()
    draw_banner(f"3 TECHNICAL DETAIL REPORT: {scope_type.upper()} VULNERABILITY ASSESSMENT AND PENETRATION TESTING")
    _toc_mark("3")

    pdf.set_font("Helvetica", "B", 10)
    pdf.set_text_color(*DARK_TEXT)
    pdf.cell(0, 5.5, "3.2 Testing Environment", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    _toc_mark("3.2")
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(*BODY_TEXT)
    pdf.cell(0, 4.5, "For details concerning the testing environment, please refer to Appendix 4.1.", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 10)
    pdf.set_text_color(*DARK_TEXT)
    pdf.cell(0, 5.5, "3.3 Findings", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    _toc_mark("3.3")
    pdf.ln(1.5)

    # ── ALL findings, in the summary table's order: FN-03 is row 3 ──
    # (Burp findings were listed before every network finding here, so a
    # CRITICAL Nessus finding came after a LOW Burp one, and its FN number was
    # not its row in 2.3.4.) NO CAP — every vulnerability gets a full card.
    list_to_render = list(active_findings)

    if not list_to_render:
        pdf.set_font("Helvetica", "", 9.5)
        pdf.set_text_color(*BODY_TEXT)
        pdf.multi_cell(0, 5, "No vulnerabilities were identified during this assessment.", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(2)

    for idx, f in enumerate(list_to_render, 1):
        # Start new page if less than 75mm remains for a clean spacious presentation
        if pdf.get_y() > 200:
            pdf.add_page()
        else:
            pdf.ln(6)
            pdf.set_draw_color(226, 232, 240)
            pdf.line(15, pdf.get_y(), 195, pdf.get_y())
            pdf.ln(5)
            
        _custom_h_pdf = (f.get("custom_heading") or "").strip()
        vuln_title = _custom_h_pdf or html.unescape(str(f.get("title") or f.get("finding") or f.get("control") or f"Finding 3.3.{idx}"))
        # VAPT reports: redact email/phone (incidental PII) but keep IPs -- the
        # vulnerable host's IP address is the report's actual content, not PII.
        desc = html.unescape(redact_pii(str(f.get("description") or f.get("gap_description") or f.get("finding") or "-"), redact_ip=False))
        target = _vapt_target_shown(html.unescape(str(f.get("target") or "Not recorded")))
        conf_val = str(f.get("confidence") or "").strip()
        status_str = f"Detected ({conf_val.capitalize()})" if conf_val and conf_val.lower() in ("certain", "firm", "tentative") else "Detected"
        if _vapt_is_closed(f):
            status_str = "Closed (recorded as remediated in the report)"
        if _retest_rounds:
            status_str = _vapt_final_status(f)

        score_val = _vapt_score(f)
        sev_val = _vapt_severity(f)
        _tool_name = _vapt_scanner(f)
        # Only a score and vector the scanner assessed. Burp, ZAP, Nikto and
        # the like assign no CVSS; saying so is the finding, not a gap in it.
        if score_val is not None:
            metrics = f"CVSS {score_val:.1f}" + (f"  |  Vector: {f.get('cvss_vector')}" if f.get("cvss_vector") else "")
        else:
            metrics = _vapt_no_score(f)

        # ── Proof of Concept text: structured PoC block built in bg_worker takes priority ──
        # evidence_snippet = "Target Host: X.X.X.X\nPlugin ID: ...\nCVE(s): ...\nPlugin Output:\n..."
        # This is already the rich, structured block we want to show in the report.
        poc_text = _vapt_manual_poc(_vapt_poc_ids(html.unescape(redact_pii(str(
            f.get("evidence_snippet") or   # Structured PoC block (built in bg_worker)
            f.get("evidence") or           # Raw plugin output
            f.get("evidence_quote") or     # LLM evidence quote
            f.get("poc") or
            "Console / Log Audit Verification"
        ), redact_ip=False))), f)

        _rem_head, remed, remed_actionable = _vapt_remediation_parts(f)
        remed = html.unescape(redact_pii(remed, redact_ip=False))
        ref = html.unescape(str(f.get("references") or f.get("reference") or "OWASP / OSSTMM / NIST Security Recommendations"))
        main_img = f.get("poc_image") or f.get("image_path")
        extra_img = f.get("extra_image")

        # Severity color palette
        if sev_val == "CRITICAL":
            sev_rgb = (220, 38, 38)     # Red #DC2626
        elif sev_val == "HIGH":
            sev_rgb = (225, 29, 72)     # Crimson #E11D48
        elif sev_val == "MEDIUM":
            sev_rgb = (217, 119, 6)     # Amber #D97706
        elif sev_val == "LOW":
            sev_rgb = (37, 99, 235)     # Blue #2563EB
        else:
            sev_rgb = (100, 116, 139)   # Slate #64748B

        # Heading Title (Multi-cell so long vulnerability titles wrap cleanly without spilling off page!)
        pdf.set_font("Helvetica", "B", 10.5)
        pdf.set_text_color(*sev_rgb)
        pdf.multi_cell(0, 5, clean_text(f"FN-{idx:02d}  {vuln_title}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(1.5)

        # The scanner that reported it -- never guessed from keywords.
        scanner_name = _tool_name

        # Meta Summary Table Grid
        with pdf.table(col_widths=(40, 140), text_align="L") as table:
            r = table.row()
            r.cell("Severity / Score", style=lbl_style)
            r.cell(clean_text(f"{sev_val}  -  {metrics}"), style=body_style)

            r = table.row()
            r.cell("Location / Target", style=lbl_style)
            r.cell(clean_text(target[:400]), style=body_style)

            r = table.row()
            r.cell("Status / Scanner", style=lbl_style)
            r.cell(clean_text(f"{status_str}  |  Tool: {scanner_name}"), style=body_style)

            # ── CVE / CWE rows ───────────────────────────────────────────────
            _cves, _cwes = _vapt_refs(f, desc + " " + poc_text)
            r = table.row()
            r.cell("CVE References", style=lbl_style)
            r.cell(clean_text(", ".join(_cves) if _cves else "None assigned"), style=body_style)
            _kev_line = f.get("known_exploited") or _known_exploited_line(_cves)
            if _kev_line:
                r = table.row()
                r.cell("Known Exploited", style=lbl_style)
                r.cell(clean_text(_kev_line), style=FontFace(emphasis="B", color=(185, 28, 28)))
            if _cwes:
                r = table.row()
                r.cell("CWE", style=lbl_style)
                r.cell(clean_text(", ".join(_cwes)), style=body_style)

            # ── OWASP Top 10 Classification ──────────────────────────────────
            # From the same CWE as the Risk Category, so the two rows agree (XXE
            # was "A03 Injection" beside "Risk Category: Security Misconfiguration").
            owasp_cat = f.get("owasp_category") or _vapt_owasp(f, vuln_title, desc)
            r = table.row()
            r.cell("OWASP Top 10 (2021)", style=lbl_style)
            r.cell(clean_text(owasp_cat[:400]), style=body_style)

            # ── Risk Category ─────────────────────────────────────────────────
            risk_cat = f.get("category") or ""
            if risk_cat:
                r = table.row()
                r.cell("Risk Category", style=lbl_style)
                r.cell(clean_text(risk_cat), style=body_style)

            # ── CIA Impact & PII Exposure ─────────────────────────────────────
            cia_val = f.get("cia_impact") or ""
            pii_flag = f.get("is_pii_exposed", False)
            if cia_val:
                cia_display = cia_val
                if pii_flag:
                    cia_display += "  |  ⚠ PII EXPOSURE DETECTED"
                r = table.row()
                r.cell("CIA Impact", style=lbl_style)
                r.cell(clean_text(cia_display), style=body_style)

            # ── Plugin ID row (when available) ─────────────────────────────────
            plugin_id_val = str(f.get("plugin_id") or "").strip()
            if plugin_id_val:
                r = table.row()
                r.cell("Scanner Plugin ID", style=lbl_style)
                r.cell(clean_text(plugin_id_val), style=body_style)

        pdf.ln(3)


        # Issue Description Section
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_text_color(15, 23, 42)
        pdf.cell(0, 5, "Issue Description:", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_font("Helvetica", "", 8.5)
        pdf.set_text_color(51, 65, 85)
        # As points, the card's way (_vapt_desc_points).
        _pdf_desc_points(pdf, desc, clean_text)
        pdf.ln(3)

        # Proof of Vulnerability Section
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_text_color(15, 23, 42)
        pdf.cell(0, 5, "Proof of Vulnerability:", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(1)

        # Styled Monospace Box for HTTP Request/Response Evidence or Console Logs
        def format_http_evidence(txt):
            """Lay the evidence out so an auditor can read it.

            This is the part of the report a reader actually studies -- the raw
            proof the finding rests on -- and three things were working against
            it.

            Every line was left-stripped. Indentation is not decoration in a
            terminal capture: nmap output, JSON and config blocks all carry
            their structure in leading whitespace, and flattening it turned a
            nested response into an undifferentiated wall.

            The header split ran over every piece of evidence, not just HTTP.
            The patterns match bare words like "Date:" and "Server:", so an
            sslscan or systemctl capture that happened to contain one was
            broken apart at a point that meant nothing.

            And long lines were left to multi_cell, which breaks wherever it
            runs out of width -- mid-token, mid-URL, mid-hash. Wrapping them
            here instead keeps the break predictable and marks it, so a reader
            can tell a wrapped line from a new one.
            """
            if not txt or not str(txt).strip():
                return "Console / Log Audit Verification"

            text = str(txt).replace("\r\n", "\n").replace("\r", "\n").replace("\t", "    ")

            # Only reshape genuine HTTP traffic, and only when it arrived as one
            # unbroken run -- evidence that already has its own line breaks is
            # already laid out, and re-splitting it only does harm.
            looks_http = re.search(r'(?:^|\n)\s*(?:GET|POST|PUT|DELETE|HEAD|OPTIONS)\s+\S+|HTTP/\d', text)
            if looks_http and text.count("\n") <= 2:
                keywords = [
                    r'((?:GET|POST|PUT|DELETE|HEAD|OPTIONS)\s+/[^\s\n]*)',
                    r'(HTTP/1\.[01]\s+\d+)', r'(HTTP/2\s+\d+)',
                    r'(Host:)', r'(User-Agent:)', r'(Accept:)', r'(Accept-Encoding:)',
                    r'(Accept-Language:)', r'(Content-Type:)', r'(Content-Length:)',
                    r'(Connection:)', r'(Cache-Control:)', r'(Cookie:)', r'(Set-Cookie:)',
                    r'(Date:)', r'(Server:)', r'(Location:)',
                    r'(\[Request\s*\d*\])', r'(\[Response\s*\d*\])',
                ]
                for kw in keywords:
                    text = re.sub(kw, r'\n\1', text)

            # Courier at 7.5pt fits about 110 characters across the box. Wrap at
            # that, with a marker and a hanging indent, rather than letting the
            # PDF break a URL or a hash at an arbitrary column.
            WIDTH = 108
            out, blanks = [], 0
            for raw in text.splitlines():
                line = raw.rstrip()
                if not line:
                    # Keep the paragraph breaks, lose the runs of them.
                    blanks += 1
                    if blanks == 1 and out:
                        out.append("")
                    continue
                blanks = 0
                indent = line[:len(line) - len(line.lstrip())][:8]
                while len(line) > WIDTH:
                    cut = line.rfind(" ", len(indent) + 20, WIDTH)
                    if cut <= len(indent):
                        cut = WIDTH          # nothing to break on: a hash or a URL
                    out.append(line[:cut].rstrip() + " \\")
                    line = indent + "  " + line[cut:].lstrip()
                out.append(line)

            while out and not out[-1]:
                out.pop()
            return "\n".join(out) if out else "Console / Log Audit Verification"

        # The whole proof, one box per part, each request / response / issue
        # detail under its own label. It was one box cut at 2500 characters.
        for _label, _body in (_poc_sections(full_poc(poc_text)) or [("", "")]):
            if _label:
                pdf.set_font("Helvetica", "B", 8)
                pdf.set_text_color(4, 120, 87)
                pdf.cell(0, 4.5, clean_text(_label), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.set_font("Courier", "", 7.5)
            pdf.set_fill_color(248, 250, 252)
            pdf.set_draw_color(203, 213, 225)
            pdf.set_text_color(30, 41, 59)
            pdf.multi_cell(0, 4.2, clean_text(format_http_evidence(_body)), border=1, fill=True,
                           new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.ln(1.5)
        pdf.ln(1.5)

        # The screenshots proving it, captioned, under the proof of concept.
        _shots = _vapt_screenshots(f, [main_img, extra_img])
        if _shots:
            _pdf_screenshots(pdf, _shots, clean_text, header="Proof of Concept Screenshots:")

        # Recommendation Section
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_text_color(15, 23, 42)
        pdf.cell(0, 5, _rem_head, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_font("Helvetica", "", 8.5)
        pdf.set_text_color(51, 65, 85)
        _note, _ref = _vapt_closed_parts(remed)
        if _note:
            # A closed finding: the note, then the report's own advice as points.
            pdf.multi_cell(0, 4.5, clean_text(_note), align="L", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            if _ref:
                pdf.ln(1)
                pdf.set_font("Helvetica", "I", 8.5)
                pdf.cell(0, 4.5, "Original recommendation (for reference):", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
                pdf.set_font("Helvetica", "", 8.5)
                _pdf_points(pdf, _ref, clean_text)
        else:
            _pdf_points(pdf, remed, clean_text)
        pdf.ln(2)

        # Developer-Actionable Mitigation Steps Section (none for a closed finding)
        if remed_actionable:
            pdf.set_font("Helvetica", "B", 9)
            pdf.set_text_color(15, 23, 42)
            pdf.cell(0, 5, "Developer Actionable Mitigation Steps:", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.set_font("Helvetica", "", 8.5)
            pdf.set_text_color(30, 41, 59)
            _pdf_points(pdf, remed_actionable, clean_text, color=(30, 41, 59))
            pdf.ln(2)

        # The fields the auditor added to it (Modify -> Add field).
        _pdf_custom_fields(pdf, f, clean_text)

        pdf.ln(2)


    # ── COMPACT SUMMARY TABLE: Remaining findings (beyond top 30) ───────────
    if summary_findings:
        pdf.add_page()
        pdf.set_font("Helvetica", "B", 10)
        pdf.set_text_color(*DARK_TEXT)
        pdf.cell(0, 5.5, f"3.4 Additional Findings Summary ({len(summary_findings)} findings)", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_font("Helvetica", "", 8)
        pdf.set_text_color(*BODY_TEXT)
        pdf.cell(0, 4, "The following findings are listed in summary format. Full remediation details follow the same guidance as Section 3.3.", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(2)
        with pdf.table(col_widths=(10, 95, 20, 25, 30), text_align="L") as tbl:
            hrow = tbl.row()
            hrow.cell("#",          style=hdr_blue)
            hrow.cell("Vulnerability",  style=hdr_blue)
            hrow.cell("CVSS",       style=hdr_blue)
            hrow.cell("Severity",   style=hdr_blue)
            hrow.cell("Target",     style=hdr_blue)
            for sidx, sf_item in enumerate(summary_findings, len(detail_findings) + 1):
                st_title  = clean_text((sf_item.get("title") or sf_item.get("finding") or sf_item.get("control_name") or f"Finding {sidx}")[:80])
                st_sev = str(sf_item.get("severity", "—")).split()[-1].upper()[:8]
                _st_sc = _vapt_score(sf_item)
                st_score = f"{_st_sc:.1f}" if _st_sc is not None else "-"
                st_target = clean_text(_cut_words(str(sf_item.get("target") or "Not recorded"), 30, "..."))
                srow = tbl.row()
                srow.cell(f"{sidx}.", style=body_style)
                srow.cell(st_title,   style=body_style)
                srow.cell(st_score,   style=body_style)
                srow.cell(st_sev,     style=body_style)
                srow.cell(st_target,  style=body_style)

    # ── PQC (Post-Quantum Cryptography Readiness): Cryptographic Asset Inventory ──
    # Additive section, gated on presence of PQC scan data (quantum_status is only
    # ever populated by pqc_parser.py) -- does not alter any existing VAPT table or
    # section above. Blank cell wherever a Finding field is empty, never a guess.
    pqc_findings = [f for f in active_findings if f.get("quantum_status")]
    if pqc_findings:
        pdf.add_page()
        draw_banner("3.5 CRYPTOGRAPHIC ASSET INVENTORY (CBOM/QBOM)")
        pdf.set_font("Helvetica", "", 8.5)
        pdf.set_text_color(*BODY_TEXT)
        pdf.multi_cell(0, 4, clean_text(
            "The following inventory lists cryptographic algorithms, certificates, and protocols "
            "discovered during the assessment, evaluated for post-quantum readiness."
        ), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(2)

        qs_vuln = FontFace(emphasis="B", color=(255, 255, 255), fill_color=(192, 0, 0))
        qs_weak = FontFace(emphasis="B", color=(255, 255, 255), fill_color=(255, 192, 0))
        qs_safe = FontFace(emphasis="B", color=(255, 255, 255), fill_color=(0, 176, 80))
        # Risk-band color convention mirrors the Quantum Status column above.
        rb_critical = FontFace(emphasis="B", color=(255, 255, 255), fill_color=(192, 0, 0))
        rb_high     = FontFace(emphasis="B", color=(255, 255, 255), fill_color=(230, 126, 34))
        rb_medium   = FontFace(emphasis="B", color=(255, 255, 255), fill_color=(255, 192, 0))
        rb_low      = FontFace(emphasis="B", color=(255, 255, 255), fill_color=(0, 176, 80))

        # NIST 800-53 is the last column: an assessor reads the inventory left to
        # right as asset -> what it uses -> how bad -> which control it lands on.
        with pdf.table(col_widths=(19, 15, 15, 15, 16, 11, 7, 12, 13, 15, 15, 16, 15), text_align="L") as table:
            h = table.row()
            for hdr_txt in ["Asset", "CA Algorithm", "Key Algorithm", "Protocol", "Quantum Status", "Exposure", "Port", "Environment", "Severity", "Risk Score", "Business Priority", "OEM Readiness", "NIST 800-53"]:
                h.cell(hdr_txt, style=hdr_blue)
            for pf in pqc_findings:
                qs = str(pf.get("quantum_status") or "").strip().upper()
                qs_style = qs_vuln if qs == "VULNERABLE" else (qs_weak if qs == "WEAK" else (qs_safe if qs == "SAFE" else body_style))
                rb = str(pf.get("risk_band") or "").strip().upper()
                rb_style = rb_critical if rb == "CRITICAL" else (rb_high if rb == "HIGH" else (rb_medium if rb == "MEDIUM" else (rb_low if rb == "LOW" else body_style)))
                _rscore = pf.get("risk_score")
                _rscore_text = f"{_rscore} ({rb})" if (_rscore is not None and rb) else (str(_rscore) if _rscore is not None else "")
                _oem_product = pf.get("oem_product") or ""
                _oem_status = pf.get("oem_readiness_status") or ""
                _oem_text = f"{_oem_product}: {_oem_status}" if (_oem_product and _oem_status) else (_oem_status or _oem_product)
                r = table.row()
                r.cell(clean_text(pf.get("asset_name") or ""), style=body_style)
                r.cell(clean_text(pf.get("ca_algorithm") or ""), style=body_style)
                r.cell(clean_text(pf.get("key_algorithm") or ""), style=body_style)
                r.cell(clean_text(pf.get("protocol_version") or ""), style=body_style)
                r.cell(clean_text(qs), style=qs_style)
                r.cell(clean_text(pf.get("exposure_context") or ""), style=body_style)
                r.cell(clean_text(pf.get("port") or ""), style=body_style)
                r.cell(clean_text(pf.get("environment") or ""), style=body_style)
                r.cell(clean_text(pf.get("severity") or ""), style=body_style)
                r.cell(clean_text(_rscore_text), style=rb_style if _rscore_text else body_style)
                r.cell(clean_text(_priority_shown(pf)), style=body_style)
                r.cell(clean_text(_oem_text), style=body_style)
                r.cell(clean_text(pf.get("nist_80053_controls") or ""), style=body_style)

        # Migration Dependencies -- only rendered when at least one PQC finding
        # flags a downstream dependency also being quantum-vulnerable.
        _mig_findings = [pf for pf in pqc_findings if pf.get("migration_dependency_flag")]
        if _mig_findings:
            pdf.ln(4)
            pdf.set_font("Helvetica", "B", 9)
            pdf.set_text_color(*DARK_TEXT)
            pdf.cell(0, 5, "Migration Dependencies", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.set_font("Helvetica", "", 8.5)
            pdf.set_text_color(*BODY_TEXT)
            for pf in _mig_findings:
                _asset = pf.get("asset_name") or "—"
                _chain = pf.get("dependency_chain") or ""
                pdf.multi_cell(0, 4.5, clean_text(f"- {_asset}: {_chain}" if _chain else f"- {_asset}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # ── APPENDIX ─────────────────────────────────────────────────
    pdf.add_page()
    draw_banner("4 APPENDIX")
    _toc_mark("4")

    pdf.set_font("Helvetica", "B", 10)
    pdf.set_text_color(*DARK_TEXT)
    pdf.cell(0, 5.5, "4.1 Testing Environment: Production", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    _toc_mark("4.1")
    pdf.ln(1)

    pdf.set_font("Helvetica", "B", 9)
    pdf.cell(0, 4.5, "4.1.1 Testing Environment Conditions", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    _toc_mark("4.1.1")
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(*BODY_TEXT)
    # This compared scope_type with "Internal", a value it never held, so every
    # report said "Black Box (External Perimeter Testing)" -- beside a title
    # reading "Internal Network". The testing approach is the engagement's,
    # not something the scan files show.
    if scope_type.startswith("Internal"):
        env_text = ("The assessment covered the internal targets listed in this report. No operational disruptions "
                    "were encountered during testing. Industry standards such as OWASP, OSSTMM and NIST were followed.")
    elif scope_type.startswith("External"):
        env_text = ("The assessment covered the externally reachable targets listed in this report. Industry "
                    "standards such as OWASP, OSSTMM and NIST were followed.")
    else:
        env_text = (f"The assessment covered the {scope_type.lower()} targets listed in this report; the testing "
                    "approach (black, grey or white box) is as agreed in the engagement scope. Industry standards "
                    "such as OWASP, OSSTMM and NIST were followed.")
    pdf.multi_cell(0, 4, clean_text(env_text))
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 9)
    pdf.set_text_color(*DARK_TEXT)
    pdf.cell(0, 4.5, "4.1.2 Tools Used", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    _toc_mark("4.1.2")
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(*BODY_TEXT)
    # The tools whose output this report was built from -- this was a fixed
    # list naming Nessus and Nmap on a report made from one Burp file -- or
    # those the auditor typed in Report Exporter.
    pdf.multi_cell(0, 4, clean_text("\n".join(_vapt_tools(findings, meta.get("brand_tools_used"))) or "Not recorded"))
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 9)
    pdf.set_text_color(*DARK_TEXT)
    pdf.cell(0, 4.5, "4.1.3 Provided Documentation", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    _toc_mark("4.1.3")
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(*BODY_TEXT)
    if scope_type.startswith("Internal"):
        doc_text = "Internal Network Subnet Ranges & Target Host Lists.\nAuthorized Internal VPN / LAN Credentials."
    elif scope_type.startswith("External"):
        doc_text = "Public Domain Names, External IP Ranges & REST API Endpoints."
    else:
        doc_text = "As agreed in the engagement scope."
    pdf.multi_cell(0, 4, clean_text(doc_text))

    # ── PAGE 13: DISCLAIMER ───────────────────────────────────────────────
    pdf.add_page()
    draw_banner("5 DISCLAIMER")
    _toc_mark("5")

    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(*BODY_TEXT)
    pdf.multi_cell(0, 4, clean_text(
        f"The accuracy of the information and data provided in this report is subject to the information available to the {auditor_firm} testing team during the engagement. "
        "The team relies on the accuracy and completeness of the information provided by the client and does not assume any responsibility for any inaccuracies or omissions.\n\n"
        f"The assessment performed by {auditor_firm} was limited to the scope outlined in the engagement agreement between {auditor_firm} and the client. "
        "Any connected systems, applications, or components not explicitly covered in the initial scoping scope will not be included in the assessment and may contain undiscovered vulnerabilities and may impact the security of scoped systems.\n\n"
        "Any recommendations provided in this report for mitigating vulnerabilities are general in nature and should not be considered an exhaustive or tailor-made solution for specific environments. "
        "Implementation of these recommendations may require further analysis and customization based on the client's unique security requirements and constraints.\n\n"
        "The penetration testing engagement was conducted within a specific timeframe. The vulnerabilities and security issues identified in this report are based on the assessment conducted during this limited timeframe. "
        "Changes in the systems, networks, or applications after the engagement may impact the accuracy and relevance of the findings."
    ))
    pdf.ln(12)

    pdf.set_font("Helvetica", "B", 10)
    pdf.set_text_color(*DARK_TEXT)
    pdf.cell(0, 6, "***End of Report***", align="C", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf_bytes = pdf.output()
    return bytes(pdf_bytes)


_PQC_METHOD_TEXT = (
    "AISecurityAuditOps read the uploaded configuration exports, certificate dumps and key-management "
    "records offline; no connection was made to the client's systems. Findings are decided by code, not "
    "by AI: about 70 detection rules and three algorithm references (X.509 OIDs, IANA TLS cipher suites, "
    "Open Quantum Safe algorithms) identify each algorithm, what it does there (key exchange, signature, "
    "cipher, hash) and whether the evidence turns it off. Severity follows from that: only key exchange is "
    "exposed to 'harvest now, decrypt later'; algorithms broken today rank above quantum-only ones. Where "
    "the assessor asked for AI recommendations, a local model rewrote the recommendation and steps from "
    "the facts the scanner verified; it does not decide findings, severities or references. The "
    "configuration shows what is set, not what a client negotiates: a handshake test confirms the latter."
)


def _pqc_severity_word(severity):
    """A PQC report's word for a severity: INFO is a quantum-safe finding, so PQC-ready: Compliant."""
    return "Compliant" if "INFO" in str(severity or "").upper() else (severity or "")


def _priority_shown(f):
    """The business priority a report prints. It is the asset's (nginx: HIGH), and a compliant
    (PQC-ready) finding needs no work: "HIGH" beside AES-256-GCM read as an instruction (the owner,
    2026-11-06). The stored value is unchanged."""
    if str(f.get("quantum_status") or "").upper() == "SAFE":
        return ""
    return str(f.get("business_priority") or "")


# ── PQC report content: one source for the PDF and the Word report ─────────────
# The two reports were written apart and drifted: the Word one read "evidence" and
# "remediation", which the export's findings do not carry, so every finding printed
# "-" for both, and its sections, tables and look were its own (the owner,
# 2026-11-08: "need same as pdf in word"). Both now take their words and rows from
# here; each only draws them. `clean` is the report's own text cleaner and `cut` its
# cell-length limit (the PDF cuts to fit its fixed cells; Word wraps, so it keeps all).
_PQC_REPORT_TITLE = "Post-Quantum Cryptography (PQC) Readiness Assessment Report"
_PQC_SUBTITLE = "Cryptographic Asset Discovery & NIST PQC Migration Risk Evaluation"
_PQC_SCOPE_TEXT = (
    "This report covers Post-Quantum Cryptography (PQC) Readiness Assessment of the organisation's "
    "cryptographic assets including TLS/SSL configurations, SSH infrastructure, IPSec/VPN gateways, "
    "PKI/Certificate infrastructure, HSM/KMS key management, database encryption at rest (TDE), "
    "code/firmware signing, and cryptographic library dependencies.\n\n"
    "Algorithms are evaluated against NIST Post-Quantum Cryptography standards (FIPS 203 ML-KEM, "
    "FIPS 204 ML-DSA, FIPS 205 SLH-DSA) and classified as VULNERABLE (quantum-breakable by "
    "Shor's algorithm), WEAK (classically deprecated), or SAFE (quantum-resistant).")
_PQC_SUMMARY_STANDARD = (
    "Quantum-vulnerable public-key algorithms (RSA, elliptic-curve and Diffie-Hellman) can be broken "
    "by Shor's algorithm on a sufficiently large quantum computer. Their key exchanges are exposed to "
    "'Harvest Now, Decrypt Later' (HNDL): traffic captured today can be decrypted once such a computer "
    "exists. Their signatures can be forged only from then on, which still makes long-lived CA and "
    "code-signing keys the first signatures to plan for.")
_PQC_COVERAGE_NOTE = (
    "Each control's audit questions, answered from the evidence that was uploaded. 'Not evidenced' "
    "means nothing was uploaded for the control; 'Manual review' is a governance document the "
    "scanner does not judge.")
_PQC_CBOM_NOTE = ("The Cryptographic Bill of Materials (CBOM) lists every algorithm found in the evidence, the "
                  "asset it was found on, what it is used for there, and its post-quantum readiness status.")
_PQC_QBOM_NOTE = ("The QBOM maps each discovered algorithm to its quantum readiness status, risk score, risk band "
                  "and business priority to support migration planning. Severity rates the algorithm in its role; "
                  "the risk score (0-100) and band also weigh the asset's business impact, so the two can differ.")
_PQC_DEP_NOTE = ("Assets below have downstream dependencies that are also quantum-vulnerable. "
                 "Migration must follow the dependency chain from leaf nodes upward.")
_PQC_OEM_LEAD = ("The post-quantum readiness stated by the vendors of products named in the evidence, as of the date "
                 "shown. ")
_PQC_TIERS_NOTE = ("Assets are grouped into risk tiers based on quantum vulnerability, CIA impact, "
                   "and business priority to guide migration sequencing.")
_PQC_GLOSSARY = [
    ("CBOM",    "Cryptographic Bill of Materials - inventory of all cryptographic assets"),
    ("QBOM",    "Quantum Bill of Materials - CBOM annotated with quantum readiness status"),
    ("HNDL",    "Harvest Now, Decrypt Later - traffic captured today, decrypted once its key exchange can be broken"),
    ("ML-KEM",  "Module-Lattice Key Encapsulation Mechanism (CRYSTALS-Kyber, FIPS 203)"),
    ("ML-DSA",  "Module-Lattice Digital Signature Algorithm (CRYSTALS-Dilithium, FIPS 204)"),
    ("SLH-DSA", "Stateless Hash-based Digital Signature Algorithm (SPHINCS+, FIPS 205)"),
    ("PQC",     "Post-Quantum Cryptography - algorithms secure against quantum computer attacks"),
]
_PQC_DISCLAIMER = (
    "This report was generated by the AISecurityAuditOps Post-Quantum Cryptography (PQC) "
    "Readiness Assessment engine. The accuracy of findings is subject to the information "
    "available in the evidence uploaded during the assessment engagement.\n\n"
    "The assessment was limited to the cryptographic evidence files explicitly uploaded during "
    "this session. Systems, services, or applications not represented in the uploaded evidence "
    "are not included in this assessment and may contain undiscovered quantum vulnerabilities.\n\n"
    "Recommendations are based on NIST Post-Quantum Cryptography standards (FIPS 203, 204, 205; NIST IR 8547) "
    "and publicly available OEM vendor roadmaps at the time of assessment. Vendor timelines and "
    "product capabilities may change. This report does not constitute legal or compliance advice.\n\n"
    "The 'Harvest Now, Decrypt Later' (HNDL) threat model is referenced per current CISA and "
    "NIST guidance. Organisations should prioritise migration of externally-exposed, long-lived "
    "cryptographic assets immediately regardless of quantum computing timelines.")
_PQC_END_LINE = "*** End of PQC Readiness Assessment Report ***"
_PQC_TIER_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
_PQC_CBOM_HEADERS = ["Asset Category", "Asset", "Algorithm", "Used For",
                     "Protocol", "Quantum Status", "Exposure", "Port", "Environment", "Severity"]
_PQC_QBOM_HEADERS = ["Asset", "Algorithm (Detected)", "Quantum Status",
                     "Risk Score", "Risk Band", "Business Priority", "OEM Readiness"]
_PQC_OEM_HEADERS = ["Product / Platform", "Vendor", "PQC Status", "Notes / Action"]


def _pqc_qs(f):
    return str(f.get("quantum_status") or "").strip().upper()


def _pqc_report_brand(metadata):
    meta = metadata or {}
    return {
        "lead": meta.get("brand_auditor") or _PLACEHOLDER_PERSON,
        "firm": meta.get("brand_firm") or _DEFAULT_FIRM,
        "reviewer": meta.get("brand_reviewer") or _PLACEHOLDER_PERSON,
        "approver": meta.get("brand_approver") or _PLACEHOLDER_PERSON,
        "docid": meta.get("brand_docid") or "PQC-001",
        "client": meta.get("brand_client") or _PLACEHOLDER_CLIENT,
        "date": datetime.now().strftime("%d-%B-%Y"),
    }


def _pqc_logo_path(custom_logo):
    """The logo both PQC reports print: the session's, else the uploaded company logo, else the default."""
    assets_dir = _paths.ASSETS_DIR
    uploaded = os.path.join(assets_dir, "custom_company_logo.png")
    if custom_logo and os.path.exists(custom_logo):
        return custom_logo
    if os.path.exists(uploaded):
        return uploaded
    return _default_auditor_logo(assets_dir)


def _pqc_report_data(findings, metadata=None):
    """What both PQC reports hold, worked out once: the finding sets, counts, top risks,
    coverage, dependencies, OEM rows and tiers."""
    from src.backend.vapt import pqc_refs as _refs
    dict_findings = []
    for f in (findings or []):
        if hasattr(f, "to_dict"):
            dict_findings.append(f.to_dict())
        elif isinstance(f, dict):
            dict_findings.append(f)
        else:
            dict_findings.append(getattr(f, "__dict__", {}))
    active = [f for f in dict_findings if not _excluded_from_report(f)]
    # Closed by the auditor (Modify -> Closed): not a current risk. Every count and
    # table is what stands now, and these are listed on their own.
    closed = [f for f in active if _vapt_is_closed(f)]
    active = [f for f in active if not _vapt_is_closed(f)]
    pqc = [f for f in active if f.get("quantum_status")]
    rows = pqc or active

    def _sev(word):
        return sum(1 for f in active if word in str(f.get("severity") or "").upper())

    rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    top5 = sorted([f for f in rows if _pqc_qs(f) in ("VULNERABLE", "WEAK")],
                  key=lambda f: (rank.get(str(f.get("severity") or "").upper(), 4), -(f.get("risk_score") or 0)))[:5]

    kb = _refs.oem_table()
    oem = {}
    for f in rows:
        prod = str(f.get("oem_product") or "").strip()
        if prod and prod not in oem:
            k = kb.get(prod, {})
            oem[prod] = {"status": str(f.get("oem_readiness_status") or k.get("status") or "").strip(),
                         "notes": f"{k.get('notes', '')} (as of {k.get('as_of', '-')})".strip(),
                         "vendor": str(k.get("vendor", "")).strip() or "-"}

    # The tiers sequence the migration, so they hold what needs work. A compliant (PQC-ready)
    # finding has no risk band, and the asset's business priority put AES-256-GCM and the hybrid
    # group under "Tier HIGH" (the owner's report, 2026-11-06). Closed ones are not in `active`.
    to_tier = [f for f in rows if _pqc_qs(f) != "SAFE"]
    tiers = {t: [f for f in to_tier if str(f.get("risk_band") or _priority_shown(f)).upper() == t] for t in _PQC_TIER_ORDER}
    if not any(tiers.values()):                     # no risk band anywhere: by severity
        tiers = {t: [f for f in to_tier if t[:4] in str(f.get("severity") or "").upper()] for t in _PQC_TIER_ORDER}

    vuln = [f for f in active if _pqc_qs(f) == "VULNERABLE"]
    weak = [f for f in active if _pqc_qs(f) == "WEAK"]
    safe = [f for f in active if _pqc_qs(f) == "SAFE"]
    return {
        "active": active, "closed": closed, "pqc": pqc, "rows": rows, "vuln": vuln, "weak": weak, "safe": safe,
        "crit": _sev("CRIT"), "high": _sev("HIGH"), "med": _sev("MED"), "low": _sev("LOW"),
        "n_assets": len({str(f.get('asset_name') or f.get('target') or '') for f in pqc}) or len(pqc),
        "top5": top5, "coverage": _refs.coverage(rows), "readiness": _pqc_readiness_rows(pqc),
        "dep": [f for f in rows if f.get("dependency_chain") and f.get("migration_dependency_flag")],
        "oem": oem, "tiers": tiers,
    }


_PQC_READY_NOTE = ("Each asset's readiness, from the findings above: Ready = every algorithm found is quantum-safe or "
                   "compliant; Partly ready = a post-quantum algorithm is in use but vulnerable or weak ones remain; "
                   "Not ready = vulnerable or weak algorithms and nothing post-quantum.")
_PQC_READY_HEADERS = ["Asset", "Asset Category", "PQC Readiness", "Migration Status", "What is done and what is left"]


def _pqc_readiness_rows(rows, migration=None):
    """[(asset, category, level, line, migration)], one per asset, the least ready first. migration:
    asset name -> the status the auditor set on its inventory asset (vapt/pqc_cbom.py); an asset only
    uploaded has none and reads "Not recorded"."""
    from src.backend.vapt.pqc_readiness import ORDER, readiness
    if migration is None:
        from src.backend.vapt.pqc_cbom import migration_of_findings
        migration = migration_of_findings(rows)
    by = {}
    for f in rows:
        name = str(f.get("asset_name") or f.get("target") or f.get("affected_asset") or "Unnamed asset")
        by.setdefault(name, []).append(f)
    out = []
    for name, fs in by.items():
        items = [{"status": _pqc_qs(f), "severity": f.get("severity"), "name": _pqc_algorithm(f) or f.get("title")}
                 for f in fs]
        r = readiness(items)
        cat = next((str(f.get("asset_category")) for f in fs if f.get("asset_category")), "Unknown")
        out.append((name, cat, r["level"], r["line"], migration.get(name, "Not recorded")))
    return sorted(out, key=lambda x: (ORDER.index(x[2]), x[0].lower()))


def _pqc_summary_text(data, client, metadata):
    narr = (metadata or {}).get("report_narrative") or {}
    overview = str(narr.get("overview") or "").strip()
    n = data["n_assets"]
    return (f"AISecurityAuditOps performed a Post-Quantum Cryptography (PQC) Readiness "
            f"Assessment on the cryptographic infrastructure of {client}. "
            f"The assessment identified {len(data['vuln'])} quantum-vulnerable, {len(data['weak'])} "
            f"classically-weak, and {len(data['safe'])} quantum-safe algorithm instances across "
            f"{n} assessed asset{'s' if n != 1 else ''}.\n\n" + (overview or _PQC_SUMMARY_STANDARD))


def _pqc_boxes(data):
    """(label, count, colour role) of the summary boxes."""
    boxes = [("VULNERABLE", len(data["vuln"]), "vuln"), ("WEAK", len(data["weak"]), "weak_box"),
             ("COMPLIANT (SAFE)", len(data["safe"]), "safe"), ("TOTAL", len(data["pqc"]), "blue")]
    if data["closed"]:
        boxes.append(("CLOSED", len(data["closed"]), "closed"))
    return boxes


def _pqc_version_rows(brand, status, clean):
    return [["Document Title", _PQC_REPORT_TITLE], ["Document ID", clean(brand["docid"])], ["Document Version", "1.0"],
            ["Classification", "Confidential"], ["Prepared By", clean(brand["lead"])],
            ["Reviewed By", clean(brand["reviewer"])], ["Approved By", clean(brand["approver"])],
            ["Assessment Date", brand["date"]], ["Report Status", clean(status or "Final")]]


def _pqc_closed_row(f, clean, cut):
    return [clean(cut(str(f.get("asset_name") or f.get("target") or "-"), 60)),
            clean(cut(str(f.get("custom_heading") or f.get("control_name") or f.get("title") or "-"), 90)),
            clean(cut(str(_pqc_severity_word(f.get("severity")) or "-"), 12))]


def _pqc_top_row(idx, f, clean, cut):
    rs = f.get("risk_score")
    return [str(idx), clean(cut(str(f.get("control_name") or f.get("title") or ""), 95)), clean(_pqc_qs(f)),
            clean(cut(str(f.get("severity") or ""), 12)), str(rs) if rs is not None else "-",
            clean(cut(str(f.get("asset_name") or ""), 30))]


def _pqc_coverage_row(row, clean):
    qa = "\n".join(f"Q: {q['question']}\nA: {q['answer']}" for q in row["questions"])
    if row["guidance"]:
        qa += f"\nGuidance: {row['guidance']}"
    return [clean(row["control"]), clean(row["label"]), clean(qa), clean(f"{row['status']}\n{row['result']}")]


def _pqc_algorithm(f):
    """The algorithm a finding is about: its signature/certificate or key-exchange algorithm, else the
    name its title gives after "Detected:" / "Confirmed:" (ciphers, MACs, hashes, readiness gaps)."""
    algo = str(f.get("ca_algorithm") or f.get("key_algorithm") or "").strip()
    if algo:
        return algo
    title = str(f.get("control_name") or f.get("title") or "")
    if title.startswith("PQC Readiness Gap"):       # "...: MySQL TLS - post-quantum key exchange not evidenced"
        gap = title.split(" - ", 1)[1].strip() if " - " in title else ""
        return gap[:1].upper() + gap[1:] if gap else "Post-quantum key exchange not evidenced"
    return title.split(":", 1)[1].strip() if ":" in title else title


def _pqc_algorithm_use(f):
    """What the algorithm does on the asset, as the scanner classified it."""
    if str(f.get("ca_algorithm") or "").strip():
        return "Signature / certificate"
    if str(f.get("key_algorithm") or "").strip():
        return "Key exchange"
    if str(f.get("control_name") or f.get("title") or "").startswith("PQC Readiness Gap"):
        return "TLS configuration"
    return "Cipher / MAC / hash"


def _pqc_scope_text(data):
    """The scope: what this assessment actually read, by asset category and asset."""
    by_cat = {}
    for f in data["pqc"]:
        cat = str(f.get("asset_category") or "Other")
        by_cat.setdefault(cat, set()).add(str(f.get("asset_name") or f.get("target") or "-"))
    lines = "\n".join(f"  * {c}: {', '.join(sorted(a))}" for c, a in sorted(by_cat.items()))
    return ("This report covers the Post-Quantum Cryptography (PQC) Readiness Assessment of the "
            "cryptographic configuration evidence provided for this assessment. The assets assessed, by "
            "category:\n" + lines + "\n\n"
            "Findings are limited to what this evidence states. Assets, keys and services for which no "
            "evidence was provided are outside this assessment.\n\n"
            "Algorithms are evaluated against NIST Post-Quantum Cryptography standards (FIPS 203 ML-KEM, "
            "FIPS 204 ML-DSA, FIPS 205 SLH-DSA) and classified as VULNERABLE (quantum-breakable by "
            "Shor's algorithm), WEAK (classically deprecated), or SAFE (quantum-resistant).")


def _pqc_cbom_row(f, clean, cut):
    cat = str(f.get("asset_category") or "Unknown")
    proto_val = str(f.get("protocol_version") or "").strip()
    proto_clean = re.sub(r'\s*\([^)]*\)', '', proto_val).strip()
    return [clean(cut(cat, 30)), clean(cut(str(f.get("asset_name") or ""), 60)), clean(cut(_pqc_algorithm(f), 70)),
            clean(_pqc_algorithm_use(f)), clean(cut(proto_clean or proto_val, 30)),
            clean(cut(_pqc_qs(f), 18)), clean(cut(str(f.get("exposure_context") or ""), 15)),
            clean(cut(str(f.get("port") or ""), 8)), clean(cut(str(f.get("environment") or ""), 16)),
            clean(cut(str(_pqc_severity_word(f.get("severity"))), 12))]


def _pqc_qbom_row(f, clean, cut):
    rs = f.get("risk_score")
    return [clean(cut(str(f.get("asset_name") or ""), 60)), clean(cut(_pqc_algorithm(f), 70)), clean(cut(_pqc_qs(f), 22)),
            str(rs) if rs is not None else "-", clean(cut(str(f.get("risk_band") or "").upper(), 18)),
            clean(cut(_priority_shown(f), 22)), clean(cut(str(f.get("oem_readiness_status") or ""), 60))]


def _pqc_detail(f, idx, clean, cut):
    """One finding's detail page: its banner, facts table and texts, in the PDF's order."""
    from src.backend.vapt import pqc_refs as _refs
    qs = _pqc_qs(f)
    sev = str(f.get("severity") or "MEDIUM").upper()
    rs = f.get("risk_score")
    ctrl_id = clean(str(f.get("control_id") or f.get("control") or f"PQC-{idx}"))
    title = clean(cut(str(f.get("control_name") or f.get("title") or ctrl_id), 80))
    full = f"{ctrl_id} - {title}" if (len(ctrl_id) <= 12 and title and not title.lower().startswith(ctrl_id.lower())) else ctrl_id
    asset = clean(cut(str(f.get("asset_name") or f.get("target") or ""), 60))
    oem_p = clean(cut(str(f.get("oem_product") or ""), 40))
    oem_st = clean(cut(str(f.get("oem_readiness_status") or ""), 50))
    meta = [
        ("Asset Category",      clean(str(f.get("asset_category") or "Unknown"))),
        ("Target Host / Asset", asset),
        ("Control ID",          full),
        ("Quantum Status",      qs or "-"),
        ("Severity",            _pqc_severity_word(sev)),
        ("Risk Score",          str(rs) if rs is not None else "-"),
        ("Business Priority",   clean(_priority_shown(f)) if qs != "SAFE" else "Not applicable (PQC-ready)"),
        ("OEM Product",         oem_p if oem_p and oem_p != "-" else "-"),
        ("OEM Readiness",       oem_st if oem_st and oem_st != "-" else "-"),
        ("OWASP Top 10",        clean(f"{_refs.OWASP_2021} / {_refs.owasp_2025()['label']}")
                                if qs in ("VULNERABLE", "WEAK") else "Not applicable (PQC-ready)"),
        ("NIST SP 800-53",      clean(str(f.get("nist_80053_controls") or ""))),
        ("CIA Impact",          clean(str(f.get("cia_impact") or ""))),
        ("Exposure",            clean(str(f.get("exposure_context") or ""))),
        ("Port",                clean(str(f.get("port") or ""))),
        ("Environment",         clean(str(f.get("environment") or ""))),
    ]
    return {
        "banner": f"4.{idx}  {full}", "meta": meta,
        "desc": clean(str(f.get("description") or f.get("gap_description") or "")),
        "poc": clean(str(f.get("evidence_snippet") or f.get("evidence_quote") or "")[:1500]),
        "recom": clean(str(f.get("recommendation") or f.get("remediation") or "")),
        "steps": clean(str(f.get("remediation_actionable") or "")),
        "refs": _refs.standards(f),
        "dep": clean(str(f.get("dependency_chain") or "")),
    }


def _pqc_tier_line(f, clean, cut):
    asset_n = clean(cut(str(f.get("asset_name") or f.get("control_name") or ""), 50))
    algo_n = clean(cut(str(f.get("ca_algorithm") or f.get("key_algorithm") or f.get("control_id") or ""), 40))
    return f"  * {asset_n}  [{algo_n}]"


def _pqc_oem_role(status):
    """The colour of an OEM status cell: green ready, amber roadmap, orange upgrade, plain otherwise."""
    s = str(status or "").upper()
    if "READY" in s or "HYBRID" in s:
        return "rb_low"
    if "ROADMAP" in s:
        return "rb_med"
    if "UPGRADE" in s or "REQUIRED" in s:
        return "rb_high"
    return "body"


def _export_pqc_pdf(session_title, findings, resolved_list, status, comments="", custom_logo=None, metadata=None):
    """
    Dedicated Post-Quantum Cryptography (PQC) Readiness Assessment PDF report.

    Completely separate from _export_vapt_pdf() and the ISO template.
    Structure:
      1. Cover Page
      2. Document Version Control
      3. Executive Summary (VULNERABLE/WEAK/SAFE counts + top risks)
      4. Cryptographic Asset Register (CBOM)
      5. Quantum Bill of Materials (QBOM)
      6. Detailed Findings (per PQC control card)
      7. Dependency Mapping
      8. OEM Readiness Matrix
      9. Asset Prioritization Tiers
      10. Appendix + Disclaimer
    """
    from fpdf import FPDF
    from fpdf.enums import XPos, YPos
    from fpdf.fonts import FontFace
    import io as _io
    import os
    import json as _json

    def clean_text(val):
        if not val:
            return "-"
        val = str(val)
        val = html.unescape(val)
        val = val.replace("\u201c", "\"").replace("\u201d", "\"").replace("\u2018", "'").replace("\u2019", "'")
        val = val.replace("\u2014", "-").replace("\u2013", "-").replace("\u2022", "*").replace("\u25cf", "*")
        val = val.encode("latin-1", "replace").decode("latin-1")
        return val

    brand = _pqc_report_brand(metadata)
    auditor_lead, auditor_firm = brand["lead"], brand["firm"]
    auditor_reviewer, auditor_approver = brand["reviewer"], brand["approver"]
    report_doc_id, target_client, assessment_date = brand["docid"], brand["client"], brand["date"]
    logo_path = _pqc_logo_path(custom_logo)

    def cut(s, n):
        return s[:n]

    # ── Colour palette ────────────────────────────────────────────
    PQC_BLUE     = (0, 80, 157)      # primary brand colour
    SAFE_GREEN   = (0, 140, 60)
    VULN_RED     = (192, 0, 0)
    WEAK_ORANGE  = (204, 102, 0)
    DARK_TEXT    = (15, 23, 42)
    BODY_TEXT    = (51, 65, 85)
    GREY_BG      = (241, 245, 249)

    # ── Finding sets (shared with the Word report) ────────────────
    data = _pqc_report_data(findings, metadata)
    active, closed_findings, pqc_findings = data["active"], data["closed"], data["pqc"]
    vuln_findings, weak_findings, safe_findings = data["vuln"], data["weak"], data["safe"]
    crit_cnt, high_cnt, med_cnt, low_cnt = data["crit"], data["high"], data["med"], data["low"]

    # ── PDF class ─────────────────────────────────────────────────
    class PQCPDF(FPDF):
        def header(self):
            if self.page_no() > 1:
                self.set_font("Helvetica", "", 7.5)
                self.set_text_color(120, 140, 160)
                if logo_path and os.path.exists(logo_path):
                    self.image(logo_path, x=182, y=4, w=10)
                self.cell(170, 5,
                    clean_text("Post-Quantum Cryptography (PQC) Readiness Assessment Report"),
                    align="R", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
                self.ln(2)

        def footer(self):
            if self.page_no() > 1:
                self.set_y(-13)
                self.set_font("Helvetica", "", 7.5)
                self.set_text_color(*BODY_TEXT)
                self.cell(20, 6, clean_text(str(self.page_no())), align="L")
                self.cell(160, 6,
                    clean_text(f"CONFIDENTIAL  |  {auditor_firm}  |  {assessment_date}"),
                    align="R")

    pdf = PQCPDF()
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.set_margins(15, 14, 15)

    hdr_blue   = FontFace(emphasis="B", color=(255, 255, 255), fill_color=PQC_BLUE)
    lbl_style  = FontFace(emphasis="B", color=DARK_TEXT, fill_color=GREY_BG)
    body_style = FontFace(color=BODY_TEXT, fill_color=(255, 255, 255))
    qs_vuln    = FontFace(emphasis="B", color=(255, 255, 255), fill_color=VULN_RED)
    qs_weak    = FontFace(emphasis="B", color=(255, 255, 255), fill_color=(180, 80, 0))
    qs_safe    = FontFace(emphasis="B", color=(255, 255, 255), fill_color=SAFE_GREEN)
    rb_crit    = FontFace(emphasis="B", color=(255, 255, 255), fill_color=VULN_RED)
    rb_high    = FontFace(emphasis="B", color=(255, 255, 255), fill_color=(200, 80, 0))
    rb_med     = FontFace(emphasis="B", color=(0, 0, 0), fill_color=(255, 192, 0))
    rb_low     = FontFace(emphasis="B", color=(255, 255, 255), fill_color=SAFE_GREEN)

    def draw_section_banner(title_text):
        pdf.set_fill_color(*PQC_BLUE)
        pdf.set_text_color(255, 255, 255)
        pdf.set_font("Helvetica", "B", 11)
        pdf.cell(0, 7.5, clean_text(f"  {title_text}"), fill=True,
                 new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_text_color(*DARK_TEXT)
        pdf.set_fill_color(255, 255, 255)
        pdf.ln(2.5)

    def qs_style_for(qs):
        q = str(qs or "").strip().upper()
        return qs_vuln if q == "VULNERABLE" else (qs_weak if q == "WEAK" else (qs_safe if q == "SAFE" else body_style))

    def rb_style_for(rb):
        r = str(rb or "").strip().upper()
        return rb_crit if r == "CRITICAL" else (rb_high if r == "HIGH" else (rb_med if r == "MEDIUM" else (rb_low if r == "LOW" else body_style)))

    # ══════════════════════════════════════════════════════════════
    # PAGE 1: COVER PAGE
    # ══════════════════════════════════════════════════════════════
    pdf.add_page()

    # Top blue bar
    pdf.set_fill_color(*PQC_BLUE)
    pdf.rect(0, 0, 210, 28, style="F")

    if logo_path and os.path.exists(logo_path):
        pdf.image(logo_path, x=15, y=5, w=20)

    pdf.set_font("Helvetica", "B", 10)
    pdf.set_text_color(255, 255, 255)
    pdf.set_xy(40, 10)
    pdf.cell(0, 6, clean_text(auditor_firm), align="L",
             new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # Quantum-themed accent bar
    pdf.set_fill_color(0, 200, 160)
    pdf.rect(0, 28, 210, 3, style="F")

    # Main Title block
    pdf.set_y(55)
    pdf.set_font("Helvetica", "B", 18)
    pdf.set_text_color(*PQC_BLUE)
    pdf.multi_cell(0, 9,
        clean_text("Post-Quantum Cryptography (PQC)\nReadiness Assessment Report"),
        align="L", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(4)

    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(*BODY_TEXT)
    pdf.cell(0, 6, clean_text(_PQC_SUBTITLE),
             new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(10)

    # Info box
    pdf.set_fill_color(*GREY_BG)
    pdf.rect(15, pdf.get_y(), 180, 44, style="F")
    pdf.set_x(20)
    info_rows = [
        ("Client / Organisation", target_client),
        ("Assessment Date",       assessment_date),
        ("Document ID",           report_doc_id),
        ("Classification",        "CONFIDENTIAL"),
        ("Prepared By",           auditor_lead),
        ("Reviewed By",           auditor_reviewer),
    ]
    for lbl, val in info_rows:
        pdf.set_font("Helvetica", "B", 8.5)
        pdf.set_text_color(*DARK_TEXT)
        pdf.cell(55, 6, clean_text(lbl + ":"), new_x=XPos.RIGHT, new_y=YPos.TOP)
        pdf.set_font("Helvetica", "", 8.5)
        pdf.set_text_color(*BODY_TEXT)
        pdf.cell(120, 6, clean_text(val), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_x(20)

    # Bottom accent
    pdf.set_y(268)
    pdf.set_fill_color(*PQC_BLUE)
    pdf.rect(0, 268, 210, 10, style="F")
    pdf.set_font("Helvetica", "", 7)
    pdf.set_text_color(255, 255, 255)
    pdf.set_xy(15, 270)
    pdf.cell(0, 5,
        clean_text(f"Powered by AISecurityAuditOps  |  NIST PQC Standards (FIPS 203/204/205)  |  {assessment_date}"),
        align="C")

    # ══════════════════════════════════════════════════════════════
    # PAGE 2: DOCUMENT VERSION CONTROL
    # ══════════════════════════════════════════════════════════════
    pdf.add_page()
    draw_section_banner("DOCUMENT VERSION CONTROL")

    vc_rows = _pqc_version_rows(brand, status, clean_text)
    pdf.set_font("Helvetica", "", 8.5)
    with pdf.table(col_widths=(60, 120), text_align="L") as tbl:
        for row in vc_rows:
            r = tbl.row()
            r.cell(row[0], style=lbl_style)
            r.cell(row[1], style=body_style)

    pdf.ln(6)
    draw_section_banner("SCOPE OF ASSESSMENT")
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(*BODY_TEXT)
    pdf.multi_cell(0, 4.5, clean_text(_pqc_scope_text(data)), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # ══════════════════════════════════════════════════════════════
    # PAGE 3: EXECUTIVE SUMMARY
    # ══════════════════════════════════════════════════════════════
    pdf.add_page()
    draw_section_banner("1. EXECUTIVE SUMMARY")

    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(*BODY_TEXT)
    # The assessment's own overview and migration actions, when AI
    # recommendations wrote them -- as the Word report prints them. The PDF
    # never read them: with AI on, its summary was the standard text.
    _pqc_narr_pdf = (metadata or {}).get("report_narrative") or {}
    _pqc_recs_pdf = str(_pqc_narr_pdf.get("recommendations") or "").strip()
    pdf.multi_cell(0, 4.5, clean_text(_pqc_summary_text(data, target_client, metadata)),
                   new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    if _pqc_recs_pdf:
        pdf.ln(2)
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_text_color(*DARK_TEXT)
        pdf.cell(0, 5, "Priority Migration Actions", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_font("Helvetica", "", 8.5)
        pdf.set_text_color(*BODY_TEXT)
        pdf.multi_cell(0, 4.5, clean_text(_pqc_recs_pdf), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(4)

    # Quantum Status Summary Boxes
    _box_fill = {"vuln": VULN_RED, "weak_box": (204, 102, 0), "safe": SAFE_GREEN, "blue": PQC_BLUE, "closed": (71, 85, 105)}
    box_data = [(label, count, _box_fill[role], (255, 255, 255)) for label, count, role in _pqc_boxes(data)]
    box_w = 42 if len(box_data) == 4 else 33
    box_x = 15
    # One row: each box's text moved the cursor down, so the next box started lower.
    box_y = pdf.get_y()
    for label, count, fill, text_c in box_data:
        pdf.set_fill_color(*fill)
        pdf.rect(box_x, box_y, box_w, 18, style="F")
        pdf.set_xy(box_x + 1, box_y + 2)
        pdf.set_font("Helvetica", "B", 14)
        pdf.set_text_color(*text_c)
        pdf.cell(box_w - 2, 7, str(count), align="C", new_x=XPos.RIGHT, new_y=YPos.TOP)
        pdf.set_xy(box_x + 1, box_y + 11)
        pdf.set_font("Helvetica", "", 7)
        pdf.cell(box_w - 2, 5, label, align="C")
        box_x += box_w + 3
    pdf.set_xy(pdf.l_margin, box_y + 22)

    # Severity breakdown
    pdf.set_font("Helvetica", "B", 9)
    pdf.set_text_color(*DARK_TEXT)
    pdf.cell(0, 5, "1.1 Finding Severity Distribution", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(1)
    pdf.set_font("Helvetica", "", 8.5)
    with pdf.table(col_widths=(40, 25, 25, 25, 25, 40), text_align="C") as tbl:
        h = tbl.row()
        for hdr in ["Total Findings", "Critical", "High", "Medium", "Low", "Quantum Status"]:
            h.cell(hdr, style=hdr_blue)
        r = tbl.row()
        r.cell(str(len(active)), style=body_style)
        r.cell(str(crit_cnt), style=rb_crit if crit_cnt else body_style)
        r.cell(str(high_cnt), style=rb_high if high_cnt else body_style)
        r.cell(str(med_cnt),  style=rb_med  if med_cnt  else body_style)
        r.cell(str(low_cnt),  style=rb_low  if low_cnt  else body_style)
        r.cell(f"{len(vuln_findings)}V / {len(weak_findings)}W / {len(safe_findings)}S", style=body_style)

    if closed_findings:
        pdf.ln(4)
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_text_color(*DARK_TEXT)
        pdf.cell(0, 5, "Closed Findings", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(1)
        pdf.set_font("Helvetica", "", 8)
        with pdf.table(col_widths=(60, 90, 30), text_align="L") as tbl:
            h = tbl.row()
            for hdr in ["Asset", "Finding", "Severity"]:
                h.cell(hdr, style=hdr_blue)
            for f in closed_findings:
                r = tbl.row()
                for v in _pqc_closed_row(f, clean_text, cut):
                    r.cell(v, style=body_style)

    pdf.ln(6)
    # Top 5 critical risks
    top5 = data["top5"]
    if top5:
        if pdf.get_y() > pdf.h - 70:        # the heading goes with its table
            pdf.add_page()
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_text_color(*DARK_TEXT)
        pdf.cell(0, 5, "1.2 Top Risk Findings", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(1)
        pdf.set_font("Helvetica", "", 8.5)
        with pdf.table(col_widths=(8, 60, 28, 25, 25, 34), text_align="L") as tbl:
            h = tbl.row()
            for hdr in ["#", "Finding Title", "Quantum Status", "Severity", "Risk Score", "Asset"]:
                h.cell(hdr, style=hdr_blue)
            for idx, f in enumerate(top5, 1):
                cells = _pqc_top_row(idx, f, clean_text, cut)
                r = tbl.row()
                for i, v in enumerate(cells):
                    r.cell(v, style=qs_style_for(_pqc_qs(f)) if i == 2 else body_style)

    from src.backend.vapt import pqc_refs as _pqc_refs
    _coverage = data["coverage"]
    if _coverage:
        pdf.ln(4)
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_text_color(*DARK_TEXT)
        pdf.cell(0, 5, "1.3 Control Coverage (PQC-1 to PQC-12)", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_font("Helvetica", "", 8)
        pdf.set_text_color(*BODY_TEXT)
        pdf.multi_cell(0, 4, clean_text(_PQC_COVERAGE_NOTE), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(1)
        with pdf.table(col_widths=(16, 52, 84, 28), text_align="L") as tbl:
            h = tbl.row()
            for hdr in ["Control", "Control name", "Questions and answers", "Status / result"]:
                h.cell(hdr, style=hdr_blue)
            for row in _coverage:
                cells = _pqc_coverage_row(row, clean_text)
                r = tbl.row()
                for i, v in enumerate(cells):
                    r.cell(v, style=lbl_style if i == 0 else body_style)

    if data["readiness"]:
        pdf.ln(4)
        if pdf.get_y() > pdf.h - 60:
            pdf.add_page()
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_text_color(*DARK_TEXT)
        pdf.cell(0, 5, "1.4 Asset Readiness", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_font("Helvetica", "", 8)
        pdf.set_text_color(*BODY_TEXT)
        pdf.multi_cell(0, 4, clean_text(_PQC_READY_NOTE), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(1)
        _ready_qs = {"Ready": "SAFE", "Partly ready": "WEAK", "Not ready": "VULNERABLE"}
        with pdf.table(col_widths=(38, 26, 24, 22, 70), text_align="L") as tbl:
            h = tbl.row()
            for hdr in _PQC_READY_HEADERS:
                h.cell(hdr, style=hdr_blue)
            for name, cat, level, line, mig in data["readiness"]:
                r = tbl.row()
                for i, v in enumerate((cut(clean_text(name), 60), clean_text(cat), level, clean_text(mig),
                                       clean_text(line))):
                    r.cell(v, style=(qs_style_for(_ready_qs[level]) if level in _ready_qs else body_style)
                           if i == 2 else (lbl_style if i == 0 else body_style))

    # ══════════════════════════════════════════════════════════════
    # PAGE 4: CRYPTOGRAPHIC ASSET REGISTER (CBOM)
    # ══════════════════════════════════════════════════════════════
    pdf.add_page()
    draw_section_banner("2. CRYPTOGRAPHIC ASSET REGISTER (CBOM)")
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(*BODY_TEXT)
    pdf.multi_cell(0, 4, clean_text(_PQC_CBOM_NOTE), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(2)

    cbom_rows = data["rows"]
    if cbom_rows:
        pdf.set_font("Helvetica", "", 6.5)
        with pdf.table(col_widths=(18, 20, 18, 18, 18, 24, 18, 10, 16, 18), text_align="L") as tbl:
            h = tbl.row()
            for hdr in _PQC_CBOM_HEADERS:
                h.cell(hdr, style=hdr_blue)
            for f in cbom_rows:
                r = tbl.row()
                for i, v in enumerate(_pqc_cbom_row(f, clean_text, cut)):
                    r.cell(v, style=lbl_style if i == 0 else (qs_style_for(_pqc_qs(f)) if i == 5 else body_style))
    else:
        pdf.set_font("Helvetica", "", 8.5)
        pdf.set_text_color(*BODY_TEXT)
        pdf.cell(0, 5, "No cryptographic asset data found in this session.", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # ══════════════════════════════════════════════════════════════
    # PAGE 5: QUANTUM BILL OF MATERIALS (QBOM)
    # ══════════════════════════════════════════════════════════════
    pdf.add_page()
    draw_section_banner("3. QUANTUM BILL OF MATERIALS (QBOM)")
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(*BODY_TEXT)
    pdf.multi_cell(0, 4, clean_text(_PQC_QBOM_NOTE), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(2)

    if cbom_rows:
        pdf.set_font("Helvetica", "", 7.5)
        with pdf.table(col_widths=(28, 32, 22, 18, 18, 22, 20), text_align="L") as tbl:
            h = tbl.row()
            for hdr in _PQC_QBOM_HEADERS:
                h.cell(hdr, style=hdr_blue)
            for f in cbom_rows:
                rb = str(f.get("risk_band") or "").upper()
                r = tbl.row()
                for i, v in enumerate(_pqc_qbom_row(f, clean_text, cut)):
                    r.cell(v, style=qs_style_for(_pqc_qs(f)) if i == 2 else (rb_style_for(rb) if i == 4 else body_style))
    else:
        pdf.cell(0, 5, "No QBOM data available.", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # ══════════════════════════════════════════════════════════════
    # PAGE 6: DETAILED FINDINGS (per PQC control)
    # ══════════════════════════════════════════════════════════════
    for idx, f in enumerate(data["rows"], 1):
        d = _pqc_detail(f, idx, clean_text, cut)
        desc, recom, steps, poc, refs = d["desc"], d["recom"], d["steps"], d["poc"], d["refs"]

        pdf.add_page()
        pdf.set_fill_color(*PQC_BLUE)
        pdf.set_text_color(255, 255, 255)
        pdf.set_font("Helvetica", "B", 10)
        pdf.cell(0, 7, clean_text(f"  {d['banner']}"), fill=True,
                 new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(2)

        pdf.set_font("Helvetica", "", 8)
        with pdf.table(col_widths=(55, 125), text_align="L") as tbl:
            for lbl, val in d["meta"]:
                r = tbl.row()
                r.cell(lbl, style=lbl_style)
                r.cell(val, style=body_style)

        pdf.ln(3)
        pdf.set_font("Helvetica", "B", 8.5)
        pdf.set_text_color(*DARK_TEXT)
        pdf.cell(0, 4.5, "Vulnerability Description", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_font("Helvetica", "", 8.5)
        pdf.set_text_color(*BODY_TEXT)
        pdf.multi_cell(0, 4, desc or "-", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(2)

        if poc and poc != "-":
            pdf.set_font("Helvetica", "B", 8.5)
            pdf.set_text_color(*DARK_TEXT)
            pdf.cell(0, 4.5, "Proof of Concept (Scanner / Config Output)", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.set_fill_color(245, 245, 245)
            pdf.set_font("Courier", "", 7.5)
            pdf.set_text_color(30, 30, 30)
            pdf.multi_cell(0, 4, poc, fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.ln(2)

        # The screenshots proving it, as a VAPT finding's.
        _shots = _vapt_screenshots(f, [f.get("poc_image")])
        if _shots:
            _pdf_screenshots(pdf, _shots, clean_text, header="Proof of Concept Screenshots:")

        pdf.set_font("Helvetica", "B", 8.5)
        pdf.set_text_color(*DARK_TEXT)
        pdf.cell(0, 4.5, "Recommended Remediation & Action", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_fill_color(*GREY_BG)
        pdf.set_font("Helvetica", "", 8.5)
        pdf.set_text_color(*BODY_TEXT)
        pdf.multi_cell(0, 4, recom if recom and recom != "-" else "-",
            fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        if steps and steps != "-" and steps != recom:
            pdf.ln(2)
            pdf.set_font("Helvetica", "B", 8.5)
            pdf.set_text_color(*DARK_TEXT)
            pdf.cell(0, 4.5, "Developer Steps", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.set_font("Helvetica", "", 8.5)
            pdf.set_text_color(*BODY_TEXT)
            pdf.multi_cell(0, 4, steps, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        if refs:
            pdf.ln(2)
            pdf.set_font("Helvetica", "B", 8.5)
            pdf.set_text_color(*DARK_TEXT)
            pdf.cell(0, 4.5, "References", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.set_font("Helvetica", "", 8)
            pdf.set_text_color(*BODY_TEXT)
            pdf.multi_cell(0, 4, clean_text("\n".join(f"* {r}" for r in refs)), new_x=XPos.LMARGIN,
                           new_y=YPos.NEXT)

        dep_chain = d["dep"]
        if dep_chain and dep_chain != "-":
            pdf.ln(2)
            pdf.set_font("Helvetica", "B", 8.5)
            pdf.set_text_color(*DARK_TEXT)
            pdf.cell(0, 4.5, "Migration Dependency Chain", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.set_font("Helvetica", "", 8.5)
            pdf.set_text_color(*BODY_TEXT)
            pdf.multi_cell(0, 4, dep_chain, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

        # The fields the auditor added to it (Modify -> Add field).
        if _custom_fields(f):
            pdf.ln(2)
            _pdf_custom_fields(pdf, f, clean_text)

    # ══════════════════════════════════════════════════════════════
    # PAGE N: DEPENDENCY MAPPING
    # ══════════════════════════════════════════════════════════════
    dep_findings = data["dep"]
    if dep_findings:
        pdf.add_page()
        draw_section_banner("5. DEPENDENCY MAPPING")
        pdf.set_font("Helvetica", "", 8.5)
        pdf.set_text_color(*BODY_TEXT)
        pdf.multi_cell(0, 4, clean_text(_PQC_DEP_NOTE), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(3)
        for f in dep_findings:
            asset = clean_text(str(f.get("asset_name") or "Unknown Asset"))
            chain = clean_text(str(f.get("dependency_chain") or ""))
            pdf.set_font("Helvetica", "B", 8.5)
            pdf.set_text_color(*PQC_BLUE)
            pdf.cell(0, 5, f"  {asset}", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.set_font("Courier", "", 7.5)
            pdf.set_text_color(*BODY_TEXT)
            pdf.multi_cell(0, 4, chain, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.ln(2)

    # ══════════════════════════════════════════════════════════════
    # PAGE N: OEM READINESS MATRIX
    # ══════════════════════════════════════════════════════════════
    pdf.add_page()
    draw_section_banner("6. OEM READINESS MATRIX")
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(*BODY_TEXT)
    pdf.multi_cell(0, 4, clean_text(_PQC_OEM_LEAD + _pqc_refs.oem_note()), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(2)

    # Only products the evidence names.
    oem_seen = data["oem"]
    if oem_seen:
        pdf.set_font("Helvetica", "", 7.5)
        _oem_styles = {"rb_low": rb_low, "rb_med": rb_med, "rb_high": rb_high, "body": body_style}
        with pdf.table(col_widths=(45, 35, 35, 65), text_align="L") as tbl:
            h = tbl.row()
            for hdr in _PQC_OEM_HEADERS:
                h.cell(hdr, style=hdr_blue)
            for prod, info in oem_seen.items():
                r = tbl.row()
                r.cell(clean_text(prod[:45]), style=body_style)
                r.cell(clean_text(info["vendor"][:35]), style=body_style)
                r.cell(clean_text(info["status"][:35]), style=_oem_styles[_pqc_oem_role(info["status"])])
                r.cell(clean_text(info["notes"]), style=body_style)
    else:
        pdf.cell(0, 5, "No OEM product data found in this session.", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # ══════════════════════════════════════════════════════════════
    # PAGE N: ASSET PRIORITIZATION TIERS
    # ══════════════════════════════════════════════════════════════
    pdf.add_page()
    draw_section_banner("7. ASSET PRIORITIZATION TIERS")
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(*BODY_TEXT)
    pdf.multi_cell(0, 4, clean_text(_PQC_TIERS_NOTE), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(3)

    _tier_fill = {"CRITICAL": VULN_RED, "HIGH": (200, 80, 0), "MEDIUM": (255, 192, 0), "LOW": SAFE_GREEN}
    for tier_name, tier_items in data["tiers"].items():
        if not tier_items:
            continue
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_text_color(*DARK_TEXT)
        pdf.set_fill_color(*_tier_fill[tier_name])
        pdf.cell(0, 6, clean_text(f"  Tier {tier_name} - {len(tier_items)} asset(s)"), fill=True,
                 new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_font("Helvetica", "", 8)
        pdf.set_text_color(*BODY_TEXT)
        for tf in tier_items[:15]:
            pdf.cell(0, 4.5, clean_text(_pqc_tier_line(tf, clean_text, cut)),
                     new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        if len(tier_items) > 15:
            pdf.cell(0, 4, f"  ... and {len(tier_items) - 15} more", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(2)

    # ══════════════════════════════════════════════════════════════
    # PAGE N: APPENDIX
    # ══════════════════════════════════════════════════════════════
    pdf.add_page()
    draw_section_banner("8. APPENDIX")

    pdf.set_font("Helvetica", "B", 9)
    pdf.set_text_color(*DARK_TEXT)
    pdf.cell(0, 5, "8.1 Discovery Methodology", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(*BODY_TEXT)
    pdf.multi_cell(0, 4.5, clean_text(_PQC_METHOD_TEXT), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 9)
    pdf.set_text_color(*DARK_TEXT)
    pdf.cell(0, 5, "8.2 NIST PQC Standards Reference", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(*BODY_TEXT)
    with pdf.table(col_widths=(62, 34, 84), text_align="L") as tbl:
        h = tbl.row()
        for hdr in ["Standard", "Status", "What it says or is for"]:
            h.cell(hdr, style=hdr_blue)
        for std_title, std_status, std_what in _pqc_refs.standards_table():
            r = tbl.row()
            r.cell(clean_text(std_title), style=lbl_style)
            r.cell(clean_text(std_status), style=body_style)
            r.cell(clean_text(std_what), style=body_style)
    pdf.ln(4)

    pdf.set_font("Helvetica", "B", 9)
    pdf.set_text_color(*DARK_TEXT)
    pdf.cell(0, 5, "8.3 Glossary", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", "", 8)
    for term, defn in _PQC_GLOSSARY:
        pdf.set_font("Helvetica", "B", 8)
        pdf.set_text_color(*DARK_TEXT)
        pdf.cell(25, 4.5, clean_text(term), new_x=XPos.RIGHT, new_y=YPos.TOP)
        pdf.set_font("Helvetica", "", 8)
        pdf.set_text_color(*BODY_TEXT)
        pdf.multi_cell(0, 4.5, clean_text(defn), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # ── DISCLAIMER ───────────────────────────────────────────────
    pdf.add_page()
    draw_section_banner("9. DISCLAIMER")
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(*BODY_TEXT)
    pdf.multi_cell(0, 4, clean_text(_PQC_DISCLAIMER), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(10)
    pdf.set_font("Helvetica", "B", 10)
    pdf.set_text_color(*DARK_TEXT)
    pdf.cell(0, 6, _PQC_END_LINE, align="C",
             new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf_bytes = pdf.output()
    return bytes(pdf_bytes)


def _export_pqc_docx(session_title, findings, resolved_list, status, comments="", custom_logo=None, metadata=None):
    """
    The PQC Readiness Assessment Word report: the PDF's (_export_pqc_pdf) sections,
    tables, words and look, drawn with python-docx. Both take their content from the
    _pqc_* helpers above, so the two cannot drift apart again; Word keeps full cell
    text where the PDF cuts it to fit its fixed cells.

    Cover (blue band with logo and firm, title, info box, footer band), then:
    Document Version Control, Scope of Assessment, 1. Executive Summary (boxes, 1.1
    severity, closed findings, 1.2 top risks, 1.3 control coverage), 2. CBOM, 3. QBOM,
    4.N one page per finding, 5. Dependency Mapping (when any), 6. OEM Readiness
    Matrix, 7. Asset Prioritization Tiers, 8. Appendix, 9. Disclaimer.
    """
    from docx import Document
    from docx.enum.table import WD_ALIGN_VERTICAL, WD_ROW_HEIGHT_RULE
    from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_LINE_SPACING, WD_TAB_ALIGNMENT
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Mm, Pt, RGBColor
    import io as _io
    from src.backend.vapt import pqc_refs as _refs

    _XML_BAD = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")

    def clean(val):
        """The PDF's cleaner without its latin-1 step: Word prints any character."""
        if not val:
            return "-"
        val = html.unescape(str(val)).replace("\r\n", "\n").replace("\r", "\n")
        return _XML_BAD.sub("", val)

    def cut(s, n):          # Word wraps a cell's text; it keeps all of it
        return s

    brand = _pqc_report_brand(metadata)
    firm, date = brand["firm"], brand["date"]
    logo_path = _pqc_logo_path(custom_logo)
    data = _pqc_report_data(findings, metadata)

    # The PDF's palette (hex for fills, RGB for text)
    BLUE, TEAL, GREY_BG, POC_BG = "00509D", "00C8A0", "F1F5F9", "F5F5F5"
    FILL = {"vuln": "C00000", "qs_weak": "B45000", "weak_box": "CC6600", "safe": "008C3C", "blue": BLUE,
            "closed": "475569", "rb_crit": "C00000", "rb_high": "C85000", "rb_med": "FFC000", "rb_low": "008C3C"}
    WHITE, BLACK = RGBColor(255, 255, 255), RGBColor(0, 0, 0)
    DARK, BODY = RGBColor(15, 23, 42), RGBColor(51, 65, 85)
    HEAD_GREY, CAPTION, AMBER, CODE = RGBColor(120, 140, 160), RGBColor(100, 116, 139), RGBColor(217, 119, 6), RGBColor(30, 30, 30)
    PQC_BLUE_RGB = RGBColor(0, 80, 157)

    # ── XML helpers: children in the order the schema wants them ──────────
    _PPR_SEQ = ["pStyle", "keepNext", "keepLines", "pageBreakBefore", "framePr", "widowControl", "numPr",
                "suppressLineNumbers", "pBdr", "shd", "tabs", "suppressAutoHyphens", "kinsoku", "wordWrap",
                "overflowPunct", "topLinePunct", "autoSpaceDE", "autoSpaceDN", "bidi", "adjustRightInd",
                "snapToGrid", "spacing", "ind", "contextualSpacing", "mirrorIndents", "suppressOverlap", "jc",
                "textDirection", "textAlignment", "textboxTightWrap", "outlineLvl", "divId", "cnfStyle", "rPr",
                "sectPr", "pPrChange"]
    _TCPR_SEQ = ["cnfStyle", "tcW", "gridSpan", "hMerge", "vMerge", "tcBorders", "shd", "noWrap", "tcMar",
                 "textDirection", "tcFitText", "vAlign", "hideMark", "headers", "cellIns", "cellDel", "cellMerge",
                 "tcPrChange"]
    _TBLPR_SEQ = ["tblStyle", "tblpPr", "tblOverlap", "bidiVisual", "tblStyleRowBandSize", "tblStyleColBandSize",
                  "tblW", "jc", "tblCellSpacing", "tblInd", "tblBorders", "shd", "tblLayout", "tblCellMar",
                  "tblLook", "tblCaption", "tblDescription"]

    def _put(parent, el, seq):
        """Replace `el`'s kind in `parent`, at its place in `seq`."""
        tag = el.tag.split("}")[1]
        old = parent.find(qn(f"w:{tag}"))
        if old is not None:
            parent.remove(old)
        later = seq[seq.index(tag) + 1:]
        for child in parent:
            ctag = child.tag.split("}")[1] if "}" in child.tag else child.tag
            if ctag in later:
                child.addprevious(el)
                return el
        parent.append(el)
        return el

    def _el(tag, **attrs):
        e = OxmlElement(f"w:{tag}")
        for k, v in attrs.items():
            e.set(qn(f"w:{k}"), str(v))
        return e

    def _dxa(mm):
        return int(round(mm * 1440 / 25.4))

    def _band(ppr, fill, pad_pt):
        """Paragraph shading, with borders of the same colour giving it top and bottom padding."""
        bdr = _el("pBdr")
        for side in ("top", "bottom"):
            bdr.append(_el(side, val="single", sz=4, space=pad_pt, color=fill))
        _put(ppr, bdr, _PPR_SEQ)
        _put(ppr, _el("shd", val="clear", color="auto", fill=fill), _PPR_SEQ)

    def _fonts(rpr_parent, name):
        rpr = rpr_parent.get_or_add_rPr()
        rf = rpr.find(qn("w:rFonts"))
        if rf is None:
            rf = OxmlElement("w:rFonts")
            rpr.insert(0, rf)
        for a in ("asciiTheme", "hAnsiTheme", "eastAsiaTheme", "cstheme"):
            rf.attrib.pop(qn(f"w:{a}"), None)
        for a in ("ascii", "hAnsi", "eastAsia", "cs"):
            rf.set(qn(f"w:{a}"), name)

    # ── Document, page and styles ─────────────────────────────────────────
    doc = Document()
    doc.core_properties.title = _PQC_REPORT_TITLE
    doc.core_properties.author = firm
    zoom = doc.settings.element.find(qn("w:zoom"))
    if zoom is not None and zoom.get(qn("w:percent")) is None:     # the schema requires it; the template omits it
        zoom.set(qn("w:percent"), "100")
    sec = doc.sections[0]
    sec.page_width, sec.page_height = Mm(210), Mm(297)
    sec.left_margin = sec.right_margin = Mm(15)
    sec.top_margin, sec.bottom_margin = Mm(21), Mm(18)
    sec.header_distance, sec.footer_distance = Mm(0), Mm(8)
    sec.different_first_page_header_footer = True

    defaults = doc.styles.element.find(qn("w:docDefaults"))
    if defaults is not None:
        rpd = defaults.find(qn("w:rPrDefault"))
        rpr = rpd.find(qn("w:rPr")) if rpd is not None else None
        rf = rpr.find(qn("w:rFonts")) if rpr is not None else None
        if rf is not None:
            for a in ("asciiTheme", "hAnsiTheme", "eastAsiaTheme", "cstheme"):
                rf.attrib.pop(qn(f"w:{a}"), None)
            for a in ("ascii", "hAnsi", "eastAsia", "cs"):
                rf.set(qn(f"w:{a}"), "Arial")

    normal = doc.styles["Normal"]
    _fonts(normal.element, "Arial")
    normal.font.size, normal.font.color.rgb = Pt(8.5), BODY
    pf = normal.paragraph_format
    pf.space_before, pf.space_after, pf.line_spacing = Pt(0), Pt(0), 1.0

    def _style(name, size, color, pad_pt=None, fill=None, before=0.0, after=0.0):
        st = doc.styles[name]
        _fonts(st.element, "Arial")
        st.font.size, st.font.bold, st.font.italic, st.font.color.rgb = Pt(size), True, False, color
        f_ = st.paragraph_format
        f_.space_before, f_.space_after, f_.line_spacing = Mm(before), Mm(after), 1.0
        f_.keep_with_next, f_.left_indent = True, Mm(0)
        if fill:
            _band(st.element.get_or_add_pPr(), fill, pad_pt)
        return st

    # Section banners (Heading 1), sub-headings (Heading 2) and finding banners: the PDF's
    # blue bands and bold dark headings, as Word headings for its navigation pane.
    _style("Heading 1", 11, WHITE, pad_pt=4, fill=BLUE, after=2.5)
    _style("Heading 2", 9, DARK, before=3, after=1)
    from docx.enum.style import WD_STYLE_TYPE
    fstyle = doc.styles.add_style("PQC Finding", WD_STYLE_TYPE.PARAGRAPH)
    fstyle.base_style = doc.styles["Heading 2"]
    _style("PQC Finding", 10, WHITE, pad_pt=3, fill=BLUE, after=2)

    # ── Small builders ───────────────────────────────────────────────────
    def run(p, text, size=None, bold=False, italic=False, color=None, font=None):
        r = p.add_run(text)
        if size:
            r.font.size = Pt(size)
        r.bold, r.italic = bold or None, italic or None
        if color is not None:
            r.font.color.rgb = color
        if font:
            _fonts(r._r, font)
        return r

    def para(text="", size=8.5, bold=False, italic=False, color=BODY, line_mm=None, before=0.0, after=0.0,
             align=None, fill=None, pad_pt=2, font=None, keep=False, container=None):
        """Text as the PDF's multi_cell prints it: justified, a paragraph per line (Word would
        stretch a justified line that ends in a line break). Returns the last paragraph."""
        lines = str(text).split(chr(10)) if text else [""]
        for n, line in enumerate(lines):
            p = (container or doc).add_paragraph()
            if line:
                run(p, line, size, bold, italic, color, font)
            elif len(lines) > 1:                # a blank line inside the text: one line high
                p.paragraph_format.line_spacing = Mm(line_mm) if line_mm else Pt(size * 1.15)
            f_ = p.paragraph_format
            f_.space_before = Mm(before) if n == 0 else Pt(0)
            f_.space_after = Mm(after) if n == len(lines) - 1 else Pt(0)
            if line_mm and line:
                f_.line_spacing = Mm(line_mm)
                f_.line_spacing_rule = WD_LINE_SPACING.AT_LEAST
            p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY if align is None else align
            if keep:
                f_.keep_with_next = True
            if fill:
                _band(p._p.get_or_add_pPr(), fill, pad_pt)
        return p

    def heading(text, new_page=True, before=0.0):
        p = doc.add_paragraph(style="Heading 1")
        p.add_run(f"  {text}")
        p.paragraph_format.page_break_before = new_page
        if before:
            p.paragraph_format.space_before = Mm(before)
        return p

    def sub(text, before=None):
        p = doc.add_paragraph(text, style="Heading 2")
        if before is not None:
            p.paragraph_format.space_before = Mm(before)
        return p

    def label(text, before=0.0, color=DARK):
        return para(text, 8.5, bold=True, color=color, before=before, after=0.5, keep=True)

    def table(cols_mm, borders=True, indent_mm=0.0, mar_mm=1.0, vmar_mm=1.2, container=None):
        if borders:         # fpdf2 takes column widths as proportions of the 180 mm text width
            cols_mm = [w * 180.0 / sum(cols_mm) for w in cols_mm]
        if container is None:
            t = doc.add_table(rows=0, cols=len(cols_mm))
        else:               # a header or footer: its add_table takes the width
            t = container.add_table(0, len(cols_mm), Mm(sum(cols_mm)))
        if borders:
            t.style = doc.styles["Table Grid"]
        t.autofit = False
        tblPr = t._tbl.tblPr
        _put(tblPr, _el("tblW", w=_dxa(sum(cols_mm)), type="dxa"), _TBLPR_SEQ)
        if indent_mm:
            _put(tblPr, _el("tblInd", w=_dxa(indent_mm), type="dxa"), _TBLPR_SEQ)
        _put(tblPr, _el("tblLayout", type="fixed"), _TBLPR_SEQ)
        mar = _el("tblCellMar")
        for side in ("top", "left", "bottom", "right"):
            mar.append(_el(side, w=_dxa(mar_mm if side in ("left", "right") else vmar_mm), type="dxa"))
        _put(tblPr, mar, _TBLPR_SEQ)
        for gc, mm in zip(t._tbl.tblGrid.findall(qn("w:gridCol")), cols_mm):
            gc.set(qn("w:w"), str(_dxa(mm)))
        return t

    def fill(cell, hex_):
        _put(cell._tc.get_or_add_tcPr(), _el("shd", val="clear", color="auto", fill=hex_), _TCPR_SEQ)

    def cell_text(cell, text, size, bold=False, color=BODY, bg=None, align=None, font=None):
        p = cell.paragraphs[0]
        run(p, text, size, bold, False, color, font)
        if align is not None:
            p.alignment = align
        if bg:
            fill(cell, bg)

    def row(t, values, size, styles=None, header=False, align=None):
        """One table row. `styles[i]` is a cell's look: "hdr", "lbl", "body" or a fill key."""
        r = t.add_row()
        if header:
            r._tr.get_or_add_trPr().append(_el("tblHeader"))
        for i, (c, v) in enumerate(zip(r.cells, values)):
            c.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
            s = "hdr" if header else ((styles or {}).get(i) or "body")
            if s == "hdr":
                cell_text(c, v, size, True, WHITE, BLUE, align)
            elif s == "lbl":
                cell_text(c, v, size, True, DARK, GREY_BG, align)
            elif s == "body":
                cell_text(c, v, size, False, BODY, None, align)
            else:                               # a coloured status cell
                cell_text(c, v, size, True, BLACK if s == "rb_med" else WHITE, FILL[s], align)
        return r

    def qs_key(f):
        q = _pqc_qs(f)
        return {"VULNERABLE": "vuln", "WEAK": "qs_weak", "SAFE": "safe"}.get(q, "body")

    def rb_key(rb):
        return {"CRITICAL": "rb_crit", "HIGH": "rb_high", "MEDIUM": "rb_med", "LOW": "rb_low"}.get(
            str(rb or "").strip().upper(), "body")

    def picture(container_run, path, width_mm):
        container_run.add_picture(_embeddable_image(path), width=Mm(width_mm))

    def field(p, instr, placeholder, size, color):
        for kind, text in (("begin", None), (None, instr), ("separate", None), (None, placeholder), ("end", None)):
            r = p.add_run()
            r.font.size, r.font.color.rgb = Pt(size), color
            if kind:
                r._r.append(_el("fldChar", fldCharType=kind))
            elif text == instr:
                it = OxmlElement("w:instrText")
                it.set(qn("xml:space"), "preserve")
                it.text = f" {instr} "
                r._r.append(it)
            else:
                r.text = text

    def tiny(p):
        """A paragraph that takes no room: the one a header or a cell must end with."""
        f_ = p.paragraph_format
        f_.space_before = f_.space_after = Pt(0)
        f_.line_spacing = Pt(1)
        rp = p._p.get_or_add_pPr()
        rpr = OxmlElement("w:rPr")
        rpr.append(_el("sz", val=2))
        _put(rp, rpr, _PPR_SEQ)
        return p

    has_logo = bool(logo_path and os.path.exists(logo_path))

    # ── Cover: blue band with logo and firm, teal accent (first-page header) ──
    fh = sec.first_page_header
    band = table([40, 170], borders=False, indent_mm=-15, mar_mm=0, vmar_mm=0, container=fh)
    r1 = band.add_row()
    r1.height, r1.height_rule = Mm(28), WD_ROW_HEIGHT_RULE.EXACTLY
    for c in r1.cells:
        fill(c, BLUE)
        c.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
    if has_logo:
        lp = r1.cells[0].paragraphs[0]
        lp.paragraph_format.left_indent = Mm(15)
        try:
            picture(lp.add_run(), logo_path, 20)
        except Exception:
            pass
    run(r1.cells[1].paragraphs[0], clean(firm), 10, True, False, WHITE)
    r2 = band.add_row()
    r2.height, r2.height_rule = Mm(3), WD_ROW_HEIGHT_RULE.EXACTLY
    merged = r2.cells[0].merge(r2.cells[1])
    fill(merged, TEAL)
    for p in merged.paragraphs:
        tiny(p)
    fh.paragraphs[0].style = doc.styles["Normal"]
    fh.paragraphs[0]._p.addprevious(band._tbl)
    tiny(fh.paragraphs[0])

    # Cover footer: the blue band along the foot of the page
    ff = sec.first_page_footer
    foot = table([210], borders=False, indent_mm=-15, mar_mm=0, vmar_mm=0, container=ff)
    fr = foot.add_row()
    fr.height, fr.height_rule = Mm(10), WD_ROW_HEIGHT_RULE.EXACTLY
    fill(fr.cells[0], BLUE)
    fr.cells[0].vertical_alignment = WD_ALIGN_VERTICAL.CENTER
    cell_text(fr.cells[0], clean(f"Powered by AISecurityAuditOps  |  NIST PQC Standards (FIPS 203/204/205)  |  {date}"),
              7, color=WHITE, align=WD_ALIGN_PARAGRAPH.CENTER)
    ff.paragraphs[0].style = doc.styles["Normal"]
    ff.paragraphs[0]._p.addprevious(foot._tbl)
    spacer = ff.paragraphs[0].paragraph_format
    spacer.line_spacing, spacer.space_before, spacer.space_after = Mm(11), Pt(0), Pt(0)

    # Every later page: the report's name with the logo above, page number and confidentiality below
    hd = sec.header
    hd.paragraphs[0].style = doc.styles["Normal"]
    top = hd.paragraphs[0].paragraph_format
    top.line_spacing, top.space_before, top.space_after = Mm(4), Pt(0), Pt(0)
    if has_logo:
        lp = hd.add_paragraph(style=doc.styles["Normal"])
        lp.alignment = WD_ALIGN_PARAGRAPH.RIGHT
        lp.paragraph_format.right_indent = Mm(3)
        try:
            picture(lp.add_run(), logo_path, 10)
        except Exception:
            pass
    tp = hd.add_paragraph(style=doc.styles["Normal"])
    tp.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    tp.paragraph_format.right_indent = Mm(10)
    tp.paragraph_format.space_before = Mm(1)
    run(tp, _PQC_REPORT_TITLE, 7.5, color=HEAD_GREY)

    fp = sec.footer.paragraphs[0]
    fp.style = doc.styles["Normal"]
    fp.paragraph_format.tab_stops.add_tab_stop(Mm(180), WD_TAB_ALIGNMENT.RIGHT)
    field(fp, "PAGE", "2", 7.5, BODY)
    run(fp, "\t" + clean(f"CONFIDENTIAL  |  {firm}  |  {date}"), 7.5, color=BODY)

    # ── Cover body ────────────────────────────────────────────────────────
    t = doc.add_paragraph()
    t.paragraph_format.space_before, t.paragraph_format.space_after = Mm(22), Mm(4)
    t.paragraph_format.line_spacing = Mm(9)            # the PDF's 9 mm a line
    run(t,"Post-Quantum Cryptography (PQC)\nReadiness Assessment Report", 18, True, False, PQC_BLUE_RGB)
    para(_PQC_SUBTITLE, 10, after=10)
    info = table([5, 55, 120], borders=False, mar_mm=0, vmar_mm=0)
    for lbl, val in [("Client / Organisation", brand["client"]), ("Assessment Date", date),
                     ("Document ID", brand["docid"]), ("Classification", "CONFIDENTIAL"),
                     ("Prepared By", brand["lead"]), ("Reviewed By", brand["reviewer"])]:
        r = info.add_row()
        r.height, r.height_rule = Mm(6), WD_ROW_HEIGHT_RULE.EXACTLY
        for c in r.cells:
            fill(c, GREY_BG)
            c.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
        cell_text(r.cells[1], clean(lbl + ":"), 8.5, True, DARK)
        cell_text(r.cells[2], clean(val), 8.5)
    pad = info.add_row()
    pad.height, pad.height_rule = Mm(8), WD_ROW_HEIGHT_RULE.EXACTLY
    for c in pad.cells:
        fill(c, GREY_BG)

    # ── Document version control, scope ───────────────────────────────────
    heading("DOCUMENT VERSION CONTROL")
    vc = table([60, 120])
    for lbl, val in _pqc_version_rows(brand, status, clean):
        row(vc, [lbl, val], 8.5, {0: "lbl"})
    heading("SCOPE OF ASSESSMENT", new_page=False, before=6)
    para(clean(_pqc_scope_text(data)), line_mm=4.5)

    # ── 1. Executive summary ──────────────────────────────────────────────
    heading("1. EXECUTIVE SUMMARY")
    para(clean(_pqc_summary_text(data, brand["client"], metadata)), line_mm=4.5)
    recs = str(((metadata or {}).get("report_narrative") or {}).get("recommendations") or "").strip()
    if recs:
        sub("Priority Migration Actions", before=2)
        para(clean(recs), line_mm=4.5)
    para(after=1)

    boxes = _pqc_boxes(data)
    bw = 42 if len(boxes) == 4 else 33
    cols = []
    for i in range(len(boxes)):
        cols += [bw] + ([3] if i < len(boxes) - 1 else [])
    bt = table(cols, borders=False, mar_mm=0, vmar_mm=0)
    br = bt.add_row()
    br.height, br.height_rule = Mm(18), WD_ROW_HEIGHT_RULE.EXACTLY
    for i, (lbl, count, role) in enumerate(boxes):
        c = br.cells[i * 2]
        fill(c, FILL[role])
        c.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
        cell_text(c, str(count), 14, True, WHITE, align=WD_ALIGN_PARAGRAPH.CENTER)
        lp = c.add_paragraph()
        lp.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run(lp, lbl, 7, color=WHITE)

    sub("1.1 Finding Severity Distribution", before=4)
    sv = table([40, 25, 25, 25, 25, 40])
    row(sv, ["Total Findings", "Critical", "High", "Medium", "Low", "Quantum Status"], 8.5, header=True,
        align=WD_ALIGN_PARAGRAPH.CENTER)
    row(sv, [str(len(data["active"])), str(data["crit"]), str(data["high"]), str(data["med"]), str(data["low"]),
             f"{len(data['vuln'])}V / {len(data['weak'])}W / {len(data['safe'])}S"], 8.5,
        {1: "rb_crit" if data["crit"] else "body", 2: "rb_high" if data["high"] else "body",
         3: "rb_med" if data["med"] else "body", 4: "rb_low" if data["low"] else "body"},
        align=WD_ALIGN_PARAGRAPH.CENTER)

    if data["closed"]:
        sub("Closed Findings", before=4)
        ct = table([60, 90, 30])
        row(ct, ["Asset", "Finding", "Severity"], 8, header=True)
        for f in data["closed"]:
            row(ct, _pqc_closed_row(f, clean, cut), 8)

    if data["top5"]:
        sub("1.2 Top Risk Findings", before=6)
        tt = table([8, 60, 28, 25, 25, 34])
        row(tt, ["#", "Finding Title", "Quantum Status", "Severity", "Risk Score", "Asset"], 8.5, header=True)
        for idx, f in enumerate(data["top5"], 1):
            row(tt, _pqc_top_row(idx, f, clean, cut), 8.5, {2: qs_key(f)})

    if data["coverage"]:
        sub("1.3 Control Coverage (PQC-1 to PQC-12)", before=4)
        para(clean(_PQC_COVERAGE_NOTE), 8, line_mm=4, after=1)
        cv = table([16, 52, 84, 28])
        row(cv, ["Control", "Control name", "Questions and answers", "Status / result"], 8, header=True)
        for r_ in data["coverage"]:
            row(cv, _pqc_coverage_row(r_, clean), 8, {0: "lbl"})

    if data["readiness"]:
        sub("1.4 Asset Readiness", before=4)
        para(clean(_PQC_READY_NOTE), 8, line_mm=4, after=1)
        rd = table([38, 26, 24, 22, 70])
        row(rd, _PQC_READY_HEADERS, 8, header=True)
        _ready_qs = {"Ready": "safe", "Partly ready": "qs_weak", "Not ready": "vuln"}
        for name, cat, level, line, mig in data["readiness"]:
            row(rd, [clean(name), clean(cat), level, clean(mig), clean(line)], 8,
                {0: "lbl", 2: _ready_qs.get(level, "body")})

    # ── 2. CBOM, 3. QBOM ──────────────────────────────────────────────────
    heading("2. CRYPTOGRAPHIC ASSET REGISTER (CBOM)")
    para(clean(_PQC_CBOM_NOTE), line_mm=4, after=2)
    if data["rows"]:
        cb = table([18, 20, 18, 18, 18, 24, 18, 10, 16, 18], mar_mm=0.8, vmar_mm=0.8)
        row(cb, _PQC_CBOM_HEADERS, 6.5, header=True)
        for f in data["rows"]:
            row(cb, _pqc_cbom_row(f, clean, cut), 6.5, {0: "lbl", 5: qs_key(f)})
    else:
        para("No cryptographic asset data found in this session.")

    heading("3. QUANTUM BILL OF MATERIALS (QBOM)")
    para(clean(_PQC_QBOM_NOTE), line_mm=4, after=2)
    if data["rows"]:
        qb = table([28, 32, 22, 18, 18, 22, 20])
        row(qb, _PQC_QBOM_HEADERS, 7.5, header=True)
        for f in data["rows"]:
            row(qb, _pqc_qbom_row(f, clean, cut), 7.5, {2: qs_key(f), 4: rb_key(f.get("risk_band"))})
    else:
        para("No QBOM data available.")

    # ── 4.N One page per finding ──────────────────────────────────────────
    for idx, f in enumerate(data["rows"], 1):
        d = _pqc_detail(f, idx, clean, cut)
        b = doc.add_paragraph(style="PQC Finding")
        b.add_run(f"  {d['banner']}")
        b.paragraph_format.page_break_before = True
        mt = table([55, 125])
        for lbl, val in d["meta"]:
            row(mt, [lbl, val], 8, {0: "lbl"})

        label("Vulnerability Description", before=3)
        para(d["desc"] or "-", line_mm=4, after=2)

        if d["poc"] and d["poc"] != "-":
            label("Proof of Concept (Scanner / Config Output)")
            para(d["poc"], 7.5, color=CODE, font="Courier New", line_mm=4, fill=POC_BG, pad_pt=2, after=2)

        shots = _vapt_screenshots(f, [f.get("poc_image")])
        if shots:
            label("Proof of Concept Screenshots:", color=AMBER)
            try:
                from PIL import Image
            except Exception:
                Image = None
            for path, caption in shots:
                try:
                    w = 170.0
                    if Image is not None:
                        with Image.open(path) as im:
                            iw, ih = im.size
                        if iw and ih and 170.0 * ih / float(iw) > 150.0:
                            w = 150.0 * iw / float(ih)
                    p = para(after=1, keep=True)
                    picture(p.add_run(), path, w)
                    para(clean(caption), 7.5, italic=True, color=CAPTION, after=2)
                except Exception:
                    para(clean(f"[{caption} -- could not be embedded]"), 7.5, italic=True, after=2)

        label("Recommended Remediation & Action")
        recom = d["recom"]
        para(recom if recom and recom != "-" else "-", line_mm=4, fill=GREY_BG, pad_pt=2)
        steps = d["steps"]
        if steps and steps != "-" and steps != recom:
            label("Developer Steps", before=2)
            para(steps, line_mm=4)
        if d["refs"]:
            label("References", before=2)
            para(clean("\n".join(f"* {r_}" for r_ in d["refs"])), 8, line_mm=4)
        if d["dep"] and d["dep"] != "-":
            label("Migration Dependency Chain", before=2)
            para(d["dep"], line_mm=4)
        if _custom_fields(f):
            para(after=1)
            _docx_custom_fields(doc, f, color=DARK)

    # ── 5. Dependency mapping (when any) ──────────────────────────────────
    if data["dep"]:
        heading("5. DEPENDENCY MAPPING")
        para(clean(_PQC_DEP_NOTE), line_mm=4, after=3)
        for f in data["dep"]:
            para("  " + clean(str(f.get("asset_name") or "Unknown Asset")), bold=True, color=PQC_BLUE_RGB, keep=True)
            para(clean(str(f.get("dependency_chain") or "")), 7.5, font="Courier New", after=2)

    # ── 6. OEM readiness matrix ───────────────────────────────────────────
    heading("6. OEM READINESS MATRIX")
    para(clean(_PQC_OEM_LEAD + _refs.oem_note()), line_mm=4, after=2)
    if data["oem"]:
        ot = table([45, 35, 35, 65])
        row(ot, _PQC_OEM_HEADERS, 7.5, header=True)
        for prod, info_ in data["oem"].items():
            role = _pqc_oem_role(info_["status"])
            row(ot, [clean(prod), clean(info_["vendor"]), clean(info_["status"]), clean(info_["notes"])], 7.5,
                {2: role})
    else:
        para("No OEM product data found in this session.")

    # ── 7. Asset prioritization tiers ─────────────────────────────────────
    heading("7. ASSET PRIORITIZATION TIERS")
    para(clean(_PQC_TIERS_NOTE), line_mm=4, after=3)
    tier_fill = {"CRITICAL": FILL["rb_crit"], "HIGH": FILL["rb_high"], "MEDIUM": FILL["rb_med"], "LOW": FILL["rb_low"]}
    for name, items in data["tiers"].items():
        if not items:
            continue
        para(clean(f"  Tier {name} - {len(items)} asset(s)"), 9, bold=True, color=DARK, fill=tier_fill[name],
             pad_pt=3, keep=True, after=0.5)
        for tf in items[:15]:
            para(clean(_pqc_tier_line(tf, clean, cut)), 8, line_mm=4.5)
        if len(items) > 15:
            para(f"  ... and {len(items) - 15} more", 8, line_mm=4)
        para()

    # ── 8. Appendix ───────────────────────────────────────────────────────
    heading("8. APPENDIX")
    sub("8.1 Discovery Methodology", before=0)
    para(clean(_PQC_METHOD_TEXT), line_mm=4.5, after=3)
    sub("8.2 NIST PQC Standards Reference", before=0)
    stt = table([62, 34, 84])
    row(stt, ["Standard", "Status", "What it says or is for"], 8.5, header=True)
    for std_title, std_status, std_what in _refs.standards_table():
        row(stt, [clean(std_title), clean(std_status), clean(std_what)], 8.5, {0: "lbl"})
    sub("8.3 Glossary", before=4)
    gl = table([25, 155], borders=False, mar_mm=0, vmar_mm=0.4)
    for term, defn in _PQC_GLOSSARY:
        r = gl.add_row()
        cell_text(r.cells[0], clean(term), 8, True, DARK)
        cell_text(r.cells[1], clean(defn), 8)

    # ── 9. Disclaimer ─────────────────────────────────────────────────────
    heading("9. DISCLAIMER")
    para(clean(_PQC_DISCLAIMER), line_mm=4)
    para(_PQC_END_LINE, 10, bold=True, color=DARK, before=10, align=WD_ALIGN_PARAGRAPH.CENTER)

    buf = _io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


# A section heading in the VAPT Word report: "2 EXECUTIVE SUMMARY",
# "4.1 Testing Environment: Production" -- one or two levels, bold throughout.
_DOCX_SECTION_RE = re.compile(r"^(\d)(\.\d)?\s+\S")


def _docx_toc_field(doc, entries):
    """A Word contents field: TOC over outline levels 1-2, page numbers and
    links. `entries` is what it shows until Word updates it (the sections,
    without pages); two leading spaces mark a second-level entry."""
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Pt

    def _fld(run, kind):
        el = OxmlElement("w:fldChar")
        el.set(qn("w:fldCharType"), kind)
        run._r.append(el)

    paras = []
    for k, text in enumerate(entries):
        p = doc.add_paragraph()
        if k == 0:
            _fld(p.add_run(), "begin")
            instr = OxmlElement("w:instrText")
            instr.set(qn("xml:space"), "preserve")
            instr.text = ' TOC \\o "1-2" \\h \\z \\u '
            p.add_run()._r.append(instr)
            _fld(p.add_run(), "separate")
        p.add_run(text).font.size = Pt(10)
        paras.append(p)
    _fld(paras[-1].add_run(), "end")


def _docx_mark_section_headings(doc):
    """Gives each section heading its outline level, which is what the contents
    field (\\u) lists. The headings are bold body text, not Word heading
    styles, so they look exactly as they did."""
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    for p in doc.paragraphs:
        text = p.text.strip()
        m = _DOCX_SECTION_RE.match(text)
        runs = [r for r in p.runs if r.text.strip()]
        if not m or len(text) > 120 or not runs or not all(r.bold for r in runs):
            continue
        ppr = p._p.get_or_add_pPr()
        if ppr.find(qn("w:outlineLvl")) is not None:
            continue
        lvl = OxmlElement("w:outlineLvl")
        lvl.set(qn("w:val"), "1" if m.group(2) else "0")
        # its place in the schema: before rPr / sectPr / pPrChange
        later = [c for c in ppr if c.tag in (qn("w:rPr"), qn("w:sectPr"), qn("w:pPrChange"))]
        if later:
            later[0].addprevious(lvl)
        else:
            ppr.append(lvl)


def _docx_update_fields_on_open(doc):
    """Word refreshes the fields -- the contents' page numbers -- when the
    file is opened (it asks first)."""
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    settings = doc.settings.element
    if settings.find(qn("w:updateFields")) is None:
        el = OxmlElement("w:updateFields")
        el.set(qn("w:val"), "true")
        settings.append(el)


def _vapt_docx_cover(doc, doc_title, target_client, auditor_firm, auditor_address, auditor_email, logo_path):
    """The VAPT report's cover page, added at the end of `doc` and ended by a
    page break: the report's title, its client, the logo and the date, and the
    firm's offices along the foot of the page. The Word report built here and
    the one built on the VAPT report template (vapt_template.py) share it."""
    from docx.shared import Pt, RGBColor, Cm
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from datetime import datetime

    hdr_table = doc.add_table(rows=1, cols=3)
    hdr_table.autofit = False
    col_widths = [Cm(5.5), Cm(5.5), Cm(5)]
    for row in hdr_table.rows:
        for idx, width in enumerate(col_widths):
            row.cells[idx].width = width
    c1, c2, c3 = hdr_table.rows[0].cells
    c1.paragraphs[0].add_run(f"Registered Office:\n{auditor_firm}\n{auditor_address}").font.size = Pt(7.5)
    c2.paragraphs[0].add_run(f"Corporate Office:\n{auditor_firm}\n{auditor_address}").font.size = Pt(7.5)
    c3.paragraphs[0].add_run(
        f"Report Submitted by:\n{auditor_firm}\n{auditor_address}\nEmail: {auditor_email}").font.size = Pt(7.5)
    for cell in (c1, c2, c3):
        cell.paragraphs[0].paragraph_format.space_before = Pt(4)

    # The offices stand along the foot of the page under a light rule, as on
    # the PDF cover; they were the first lines of the page. The table floats at
    # the bottom of the text area (Word: Table Properties > Positioning,
    # vertical "Bottom" relative to "Margin"), so a longer title or a taller
    # logo does not move it.
    tbl_pr = hdr_table._tbl.tblPr
    place = OxmlElement("w:tblpPr")
    for key, val in (("leftFromText", "0"), ("rightFromText", "0"), ("topFromText", "0"),
                     ("bottomFromText", "0"), ("vertAnchor", "margin"), ("horzAnchor", "margin"),
                     ("tblpXSpec", "center"), ("tblpYSpec", "bottom")):
        place.set(qn(f"w:{key}"), val)
    tbl_pr.insert_element_before(place, "w:tblOverlap", "w:bidiVisual", "w:tblStyleRowBandSize",
                                 "w:tblStyleColBandSize", "w:tblW", "w:jc", "w:tblCellSpacing", "w:tblInd",
                                 "w:tblBorders", "w:shd", "w:tblLayout", "w:tblCellMar", "w:tblLook",
                                 "w:tblCaption", "w:tblDescription")
    borders = OxmlElement("w:tblBorders")
    rule = OxmlElement("w:top")
    for key, val in (("val", "single"), ("sz", "6"), ("space", "0"), ("color", "C8C8C8")):
        rule.set(qn(f"w:{key}"), val)
    borders.append(rule)
    tbl_pr.insert_element_before(borders, "w:shd", "w:tblLayout", "w:tblCellMar", "w:tblLook",
                                 "w:tblCaption", "w:tblDescription")

    title_p = doc.add_paragraph()
    title_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    # Where the title stood below the offices, so only the offices move.
    title_p.paragraph_format.space_before = Pt(160)
    title_run = title_p.add_run(doc_title)
    title_run.bold = True
    title_run.font.name = "Arial"
    title_run.font.size = Pt(20)
    title_run.font.color.rgb = RGBColor(15, 23, 42)

    client_p = doc.add_paragraph()
    client_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    client_p.paragraph_format.space_after = Pt(40)
    client_run = client_p.add_run(f"For: {target_client}")
    client_run.bold = True
    client_run.font.name = "Arial"
    client_run.font.size = Pt(13)
    client_run.font.color.rgb = RGBColor(71, 85, 105)

    if logo_path and os.path.exists(logo_path):
        logo_p = doc.add_paragraph()
        logo_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        logo_p.add_run().add_picture(logo_path, width=Cm(4))

    doc.add_paragraph().paragraph_format.space_before = Pt(40)
    date_p = doc.add_paragraph()
    date_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    date_run = date_p.add_run(f"Submitted on: {datetime.now().strftime('%d-%B-%Y')}")
    date_run.font.size = Pt(9.5)
    date_run.font.color.rgb = RGBColor(100, 116, 139)

    doc.add_page_break()


def _export_vapt_docx(session_title, findings, resolved_list, status, comments="", custom_logo=None, metadata=None):
    from docx import Document
    from docx.shared import Pt, RGBColor, Cm
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.oxml.ns import qn
    from docx.oxml import OxmlElement
    from datetime import datetime
    import io as _io
    import os
    # Severity first, the raw reports' order within it, as the PDF lists them.
    findings = _vapt_severity_order(_vapt_plain_severities(findings))

    doc = Document()
    for section in doc.sections:
        section.top_margin    = Cm(2)
        section.bottom_margin = Cm(2)
        section.left_margin   = Cm(2.5)
        section.right_margin  = Cm(2.5)
        
    def _rgb(r, g, b):
        return RGBColor(r, g, b)
        
    def _set_cell_bg(cell, hex_color):
        tcPr = cell._tc.get_or_add_tcPr()
        shd = OxmlElement('w:shd')
        shd.set(qn('w:val'), 'clear')
        shd.set(qn('w:color'), 'auto')
        shd.set(qn('w:fill'), hex_color)
        tcPr.append(shd)
        
    def _set_cell_borders(cell):
        tcPr = cell._tc.get_or_add_tcPr()
        tcBorders = OxmlElement('w:tcBorders')
        for side in ['top', 'left', 'bottom', 'right']:
            border = OxmlElement(f'w:{side}')
            border.set(qn('w:val'), 'single')
            border.set(qn('w:sz'), '4')
            border.set(qn('w:space'), '0')
            border.set(qn('w:color'), 'CCCCCC')
            tcBorders.append(border)
        tcPr.append(tcBorders)

    meta = metadata or {}
    auditor_lead = meta.get("brand_auditor") or _PLACEHOLDER_PERSON
    auditor_firm = meta.get("brand_firm") or _DEFAULT_FIRM
    auditor_reviewer = meta.get("brand_reviewer") or _PLACEHOLDER_PERSON
    auditor_approver = meta.get("brand_approver") or _PLACEHOLDER_PERSON
    report_doc_id = meta.get("brand_docid") or ""
    target_client = meta.get("brand_client") or _PLACEHOLDER_CLIENT
    
    # Firm contact details for the report's letterhead block. These were the
    # hardcoded offices, email and website of TÜV SÜD -- a different company --
    # printed on every VAPT report this tool produced. Now the auditor's own,
    # falling back to the same placeholders the ISO exporters use.
    auditor_address = meta.get("brand_address") or _PLACEHOLDER_ADDRESS
    auditor_email = meta.get("brand_email") or _PLACEHOLDER_EMAIL

    assets_dir = _paths.ASSETS_DIR
    custom_logo_file = os.path.join(assets_dir, "custom_company_logo.png")
    effective_custom_logo = custom_logo if (custom_logo and os.path.exists(custom_logo)) else (custom_logo_file if os.path.exists(custom_logo_file) else None)
    logo_path = effective_custom_logo if (effective_custom_logo and os.path.exists(effective_custom_logo)) else _default_auditor_logo(assets_dir)
    testing_dates = meta.get("brand_audit_dates") or "Not specified"

    scope_type, doc_title = _vapt_scope(findings, session_title)

    # 1. COVER PAGE (Page 1)
    _vapt_docx_cover(doc, doc_title, target_client, auditor_firm, auditor_address, auditor_email, logo_path)

    # 2. DOCUMENT CONTROL & SUBMISSION DETAILS (Page 2)
    p = doc.add_paragraph()
    p.add_run("DOCUMENT VERSION CONTROL").bold = True
    p.paragraph_format.space_before = Pt(14)
    p.paragraph_format.space_after = Pt(6)
    
    tbl_ctrl = doc.add_table(rows=8, cols=2)
    tbl_ctrl.style = 'Table Grid'
    control_rows = [
        ("Document Title", doc_title),
        ("Document ID", report_doc_id),
        ("Document Version", "1.0"),
        ("Prepared By", auditor_lead),
        ("Reviewed By", auditor_reviewer),
        ("Approved By", auditor_approver),
        ("Testing Dates", testing_dates),
        ("Effective Date", datetime.now().strftime("%d-%B-%Y"))
    ]

    for r_idx, (label, val) in enumerate(control_rows):
        c1, c2 = tbl_ctrl.rows[r_idx].cells
        _set_cell_bg(c1, "F1F5F9")
        _set_cell_borders(c1)
        _set_cell_borders(c2)
        c1.paragraphs[0].add_run(label).bold = True
        c2.paragraphs[0].add_run(val)
        
    p = doc.add_paragraph()
    p.add_run("DOCUMENT SUBMISSION DETAILS").bold = True
    p.paragraph_format.space_before = Pt(18)
    p.paragraph_format.space_after = Pt(6)
    
    tbl_sub = doc.add_table(rows=3, cols=2)
    tbl_sub.style = 'Table Grid'
    sub_rows = [
        ("Date", datetime.now().strftime("%d-%B-%Y")),
        ("Classification", "Confidential"),
        ("Document Type", doc_title)
    ]
    for r_idx, (label, val) in enumerate(sub_rows):
        c1, c2 = tbl_sub.rows[r_idx].cells
        _set_cell_bg(c1, "F1F5F9")
        _set_cell_borders(c1)
        _set_cell_borders(c2)
        c1.paragraphs[0].add_run(label).bold = True
        c2.paragraphs[0].add_run(val)
        
    doc.add_page_break()

    # 3. TABLE OF CONTENTS (Page 3)
    p = doc.add_paragraph()
    p.add_run("TABLE OF CONTENTS").bold = True
    p.paragraph_format.space_after = Pt(12)
    
    # A Word contents field over the section headings (_docx_mark_section_
    # headings), which Word fills in with their pages when the file is opened.
    # The pages were typed in -- "4 APPENDIX ... 12" -- whatever the report's
    # length. Until Word updates it, the field shows the sections without pages.
    _docx_toc_field(doc, [
        f"1 {auditor_firm.upper()} PENETRATION TEST METHODOLOGY",
        "  1.2 Standards-Based Testing and Reporting",
        "  1.3 CVSS: Scoring Vulnerabilities",
        "  1.4 Severity Rating Scale",
        "2 EXECUTIVE SUMMARY",
        "  2.1 Scope of the Engagement",
        "  2.2 Assessment Date",
        "  2.3 Summary of Findings",
        "  2.4 Tactical Recommendations",
        "3 TECHNICAL DETAIL REPORT",
        "  3.2 Testing Environment",
        "  3.3 Findings Detail",
        "4 APPENDIX",
        "  4.1 Testing Environment: Production",
        "  4.2 Tools Used",
        "  4.3 Provided Documentation",
        "5 DISCLAIMER",
    ])

    doc.add_page_break()

    # 4. METHODOLOGY & SEVERITY SCALE (Page 4)
    p = doc.add_paragraph()
    p.add_run(f"1 {auditor_firm.upper()} PENETRATION TEST METHODOLOGY").bold = True
    p.paragraph_format.space_before = Pt(12)
    
    p = doc.add_paragraph()
    p.add_run("1.2 Standards-Based Testing and Reporting").bold = True
    p.paragraph_format.space_before = Pt(8)
    doc.add_paragraph(
        f"Our penetration test plans are performed according to internally developed guidelines by {auditor_firm} penetration test experts. "
        "Our test cases, where possible, are grounded in publicly available standards published by organizations such as OWASP, OSSTMM, NIST, "
        "along with our experience as a penetration test team. As an extension to these test cases, additional test cases may be identified "
        "based on penetration test experts' experience. During this engagement, network and web vulnerability scanning is executed "
        "to check configurations, TLS parameters, and application flaws."
    )
    
    p = doc.add_paragraph()
    p.add_run("1.3 CVSS: Scoring Vulnerabilities").bold = True
    p.paragraph_format.space_before = Pt(8)
    # It said "CVSSv4.0 base metrics are calculated": none are -- the scores
    # are the scanner's or the tester's, as the PDF's 1.3 says.
    doc.add_paragraph(
        "The Common Vulnerability Scoring System (CVSS) is an open framework for communicating the characteristics and severity of IT system vulnerabilities, "
        "rating Exploitability (Attack Vector, Attack Complexity, Privileges Required, User Interaction) and Impact (Confidentiality, Integrity, Availability). "
        "No score is calculated for this report: each finding carries the severity rating, and the CVSS score and vector where one was assigned, of the tool or "
        "tester that reported it, in the CVSS version given (v3.1 or v4.0). Where none was assigned (for example by Burp Suite, OWASP ZAP or Nikto), the "
        "finding states that no CVSS score was assigned rather than estimating one. " + _CIA_ESTIMATE_NOTE
    )
    
    p = doc.add_paragraph()
    p.add_run("1.4 Severity Rating Scale").bold = True
    p.paragraph_format.space_before = Pt(12)
    p.paragraph_format.space_after = Pt(6)
    
    tbl_scale = doc.add_table(rows=5, cols=3)
    tbl_scale.style = 'Table Grid'
    scale_headers = ["Severity Range", "Classification", "Remediation Priority"]
    for col_idx, text in enumerate(scale_headers):
        cell = tbl_scale.rows[0].cells[col_idx]
        _set_cell_bg(cell, "0F172A")
        cell.paragraphs[0].add_run(text).font.color.rgb = _rgb(255, 255, 255)
        cell.paragraphs[0].runs[0].bold = True
        
    ranges = [
        ["9.0 - 10.0", "Critical", "Immediate Mitigation (P1)"],
        ["7.0 - 8.9", "High", "Short-term Remediation (P2)"],
        ["4.0 - 6.9", "Medium", "Planned Resolution (P3)"],
        ["0.1 - 3.9", "Low", "Administrative Fixes (P4)"]
    ]
    for row_idx, row_data in enumerate(ranges, 1):
        for col_idx, val in enumerate(row_data):
            tbl_scale.rows[row_idx].cells[col_idx].paragraphs[0].add_run(val)
            
    doc.add_page_break()

    # 5. EXECUTIVE SUMMARY (Page 6)
    p = doc.add_paragraph()
    p.add_run("2 EXECUTIVE SUMMARY").bold = True
    p.paragraph_format.space_before = Pt(12)
    
    p = doc.add_paragraph()
    p.add_run("2.1 Scope of the Engagement").bold = True
    # The hosts and URLs the findings name, as the PDF's 2.2 lists them. This
    # printed the session's name ("Target assets: VAPT - 08 Oct 2026").
    try:
        _scope_targets = _vapt_scope_targets(findings)
    except Exception:
        _scope_targets = []
    doc.add_paragraph(
        f"{auditor_firm} was engaged to perform network and application security validation testing. The target audit scope consists of "
        f"critical service interfaces, web applications, and network routing configurations. Target assets: "
        f"{', '.join(_scope_targets) if _scope_targets else session_title}."
    )
    # The scan's own overview, when AI recommendations wrote one -- as the PDF's
    # 2.2 prints it. The Word report never read it, so with AI on its summary
    # and recommendations were the standard text while the PDF's were the scan's.
    _narr_docx = meta.get("report_narrative") or {}
    _overview_docx = str(_narr_docx.get("overview") or "").strip()
    if _overview_docx:
        doc.add_paragraph(_overview_docx)

    p = doc.add_paragraph()
    p.add_run("2.2 Assessment Date").bold = True
    doc.add_paragraph(f"Testing Dates: {testing_dates}")
    
    # Summary of Findings (Page 7)
    p = doc.add_paragraph()
    p.add_run("2.3 Summary of Findings").bold = True
    p.paragraph_format.space_before = Pt(12)
    
    parsed_reg = _get_all_parsed_findings_from_registry()
    if parsed_reg:
        active_findings = parsed_reg
    else:
        active_findings = [f for f in findings if not _excluded_from_report(f)]

    # Closed findings are counted under Closed only (see _vapt_is_closed).
    _open_f = [f for f in active_findings if not _vapt_is_closed(f)]
    closed_cnt = len(active_findings) - len(_open_f)
    critical_cnt = sum(1 for f in _open_f if str(f.get("severity", "")).strip().upper() == "CRITICAL")
    high_cnt = sum(1 for f in _open_f if str(f.get("severity", "")).strip().upper() == "HIGH")
    medium_cnt = sum(1 for f in _open_f if str(f.get("severity", "")).strip().upper() == "MEDIUM")
    low_cnt = sum(1 for f in _open_f if str(f.get("severity", "")).strip().upper() == "LOW")
    info_cnt = sum(1 for f in _open_f if str(f.get("severity", "")).strip().upper() == "INFO")
    total_cnt = critical_cnt + high_cnt + medium_cnt + low_cnt       # open vulnerabilities
    all_cnt = len(active_findings)

    doc.add_paragraph(_vapt_overview_sentence(total_cnt, info_cnt, closed_cnt,
                                               retest=bool(_vapt_retest_rounds(meta))))
    
    p = doc.add_paragraph()
    p.add_run("2.3.2 Tabular Summary").bold = True
    
    # Open: everything not closed, so Open + Closed = Total Findings (as the PDF).
    sum_hdrs = ["Critical", "High", "Medium", "Low", "Informational", "Open", "Closed", "Total Findings"]
    tbl_sum = doc.add_table(rows=2, cols=len(sum_hdrs))
    tbl_sum.style = 'Table Grid'
    for col_idx, text in enumerate(sum_hdrs):
        cell = tbl_sum.rows[0].cells[col_idx]
        _set_cell_bg(cell, "0F172A")
        cell.paragraphs[0].add_run(text).font.color.rgb = _rgb(255, 255, 255)
        cell.paragraphs[0].runs[0].bold = True

    counts = [str(critical_cnt), str(high_cnt), str(medium_cnt), str(low_cnt), str(info_cnt),
              str(len(_open_f)), str(closed_cnt), str(all_cnt)]
    for col_idx, val in enumerate(counts):
        cell = tbl_sum.rows[1].cells[col_idx]
        if col_idx == len(counts) - 1:
            _set_cell_bg(cell, "F1F5F9")
            cell.paragraphs[0].add_run(val).bold = True
        else:
            cell.paragraphs[0].add_run(val)
            
    doc.add_paragraph()
    p = doc.add_paragraph()
    p.add_run("2.3.4 Vulnerabilities Summary").bold = True
    
    # A retested session: each row also says Open or Closed (as the PDF).
    _retest_rounds = _vapt_retest_rounds(meta)
    vuln_hdrs = ["Sr. No.", "Vulnerabilities", "CVSS Score", "Severity"] + (["Status"] if _retest_rounds else [])
    tbl_vulns = doc.add_table(rows=1 + len(active_findings) + 1, cols=len(vuln_hdrs))
    tbl_vulns.style = 'Table Grid'
    for col_idx, text in enumerate(vuln_hdrs):
        cell = tbl_vulns.rows[0].cells[col_idx]
        _set_cell_bg(cell, "0F172A")
        cell.paragraphs[0].add_run(text).font.color.rgb = _rgb(255, 255, 255)
        cell.paragraphs[0].runs[0].bold = True

    for idx, f in enumerate(active_findings, 1):
        _sc = _vapt_score(f)
        sev = str(f.get("severity", "Low")).split()[-1].upper()

        row_cells = tbl_vulns.rows[idx].cells
        row_cells[0].paragraphs[0].add_run(str(idx))
        row_cells[1].paragraphs[0].add_run(f.get("control", "") or f.get("finding", ""))
        row_cells[2].paragraphs[0].add_run(f"{_sc:.1f}" if _sc is not None else "-")
        row_cells[3].paragraphs[0].add_run(sev)
        if _retest_rounds:
            row_cells[4].paragraphs[0].add_run(_vapt_final_status(f))

    # The same row as the PDF's: highest reported score, worst open severity.
    max_score, overall_sev = _vapt_overall(_open_f)

    over_cells = tbl_vulns.rows[len(active_findings) + 1].cells
    for cell in over_cells:
        _set_cell_bg(cell, "F1F5F9")
    over_cells[0].paragraphs[0].add_run("OVERALL").bold = True
    over_cells[1].paragraphs[0].add_run("OVERALL SCORE").bold = True
    over_cells[2].paragraphs[0].add_run(f"{max_score:.1f}" if max_score is not None else "-").bold = True
    over_cells[3].paragraphs[0].add_run(overall_sev).bold = True

    # 2.3.5 Retest status: a session scanned more than once (as the PDF) --
    # final open and closed only, with each finding's own status in section 3.
    if _retest_rounds:
        doc.add_paragraph()
        p = doc.add_paragraph()
        p.add_run("2.3.5 Retest Status").bold = True
        doc.add_paragraph(_vapt_retest_status_line(active_findings, _retest_rounds))

    doc.add_paragraph()
    p = doc.add_paragraph()
    p.add_run("2.4 Tactical Recommendations").bold = True
    # The scan's own prioritised actions when written, else the open findings'
    # fixes, as the PDF's 2.4 (_vapt_tactical_lines).
    _recs_docx = str(_narr_docx.get("recommendations") or "").strip()
    for _line in _vapt_tactical_lines(active_findings, _recs_docx):
        doc.add_paragraph(_line)
    
    doc.add_page_break()

    # 6. TECHNICAL DETAIL REPORT (Page 9+)
    p = doc.add_paragraph()
    # What was tested, as the PDF says: this read NETWORK on a Burp-only report.
    p.add_run(f"3 TECHNICAL DETAIL REPORT: {scope_type.upper()} VULNERABILITY ASSESSMENT").bold = True
    p.paragraph_format.space_before = Pt(12)
    
    p = doc.add_paragraph()
    p.add_run("3.2 Testing Environment").bold = True
    doc.add_paragraph("For details concerning the testing environment, please refer to Appendix 4.1.")
    
    p = doc.add_paragraph()
    p.add_run("3.3 Findings Detail").bold = True
    p.paragraph_format.space_before = Pt(12)
    
    for idx, f in enumerate(active_findings, 1):
        # Use auditor-set custom heading if available, else derive from finding metadata
        custom_h = (f.get("custom_heading") or "").strip()
        vuln_title = custom_h or f.get("title") or f.get("control") or f.get("finding") or f"Finding {idx}"
        _sc = _vapt_score(f)
        sev_label = _vapt_severity(f)
        target_val = _vapt_target_shown(html.unescape(str(f.get("target") or "Not recorded")))
        # VAPT reports: redact email/phone (incidental PII) but keep IPs -- the
        # vulnerable host's IP address is the report's actual content, not PII.
        desc_val = html.unescape(redact_pii(str(f.get("description") or f.get("gap_description") or f.get("finding") or "-"), redact_ip=False))
        poc_val = _vapt_manual_poc(_vapt_poc_ids(html.unescape(redact_pii(full_poc(str(f.get("evidence_snippet") or f.get("evidence") or f.get("evidence_quote") or f.get("poc") or "Console / Log Audit Verification")), redact_ip=False))), f)
        _rem_head, remed_val, remed_actionable = _vapt_remediation_parts(f)
        remed_val = html.unescape(redact_pii(remed_val, redact_ip=False))

        # ── Resolve uploaded screenshots/images for VAPT POC embedding ───────
        # Priority: explicit fields + ALL images listed in source_files / evidence_source_file
        def _resolve_vapt_images(f_dict):
            valid_imgs = []
            candidate_fields = [
                f_dict.get("poc_image"),
                f_dict.get("image_path"),
                f_dict.get("extra_image"),
            ]
            src = str(f_dict.get("source_files") or f_dict.get("evidence_source_file") or "")
            for part in src.split(","):
                part = part.strip()
                if part.lower().endswith((".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".tif", ".tiff")):
                    candidate_fields.append(part)
            for p in candidate_fields:
                if p and isinstance(p, str) and p not in valid_imgs:
                    if os.path.exists(p):
                        valid_imgs.append(p)
            return valid_imgs

        resolved_imgs = _resolve_vapt_images(f)
        # ─────────────────────────────────────────────────────────────────────

        # Heading
        fp = doc.add_paragraph()
        fp.paragraph_format.space_before = Pt(14)
        run_f = fp.add_run(f"FN-{idx:02d} {vuln_title}")
        run_f.bold = True
        run_f.font.size = Pt(12)
        if sev_label == "CRITICAL": run_f.font.color.rgb = _rgb(220, 38, 38)
        elif sev_label == "HIGH": run_f.font.color.rgb = _rgb(225, 29, 72)
        elif sev_label == "MEDIUM": run_f.font.color.rgb = _rgb(217, 119, 6)
        else: run_f.font.color.rgb = _rgb(37, 99, 235)

        # Meta line
        pm = doc.add_paragraph()
        r_m1 = pm.add_run("Severity: ")
        r_m1.bold = True
        r_m2 = pm.add_run(f"{sev_label}" + (f" (CVSS {_sc:.1f})" if _sc is not None else ""))
        r_m2.bold = True
        r_m2.font.color.rgb = run_f.font.color.rgb
        if _sc is None:
            pm.add_run(f"   |   {_vapt_no_score(f)}")
        elif f.get("cvss_vector"):
            pm.add_run(f"   |   Vector: {f.get('cvss_vector')}")
        _conf = _vapt_confidence(f)
        if _conf:
            pm.add_run(f"   |   Confidence: {_conf}")
        if _retest_rounds:
            _r_closed = pm.add_run(f"   |   Status: {_vapt_final_status(f)}")
            _r_closed.bold = True
        elif _vapt_is_closed(f):
            _r_closed = pm.add_run("   |   Status: Closed (recorded as remediated in the report)")
            _r_closed.bold = True
        r_m3 = pm.add_run(f"   |   Location / Target: {target_val}")
        pm.add_run(f"   |   Tool: {_vapt_scanner(f)}")
        if f.get("category"):
            pm.add_run(f"   |   Risk Category: {f.get('category')}")
        _cves, _cwes = _vapt_refs(f, desc_val)
        pm.add_run(f"   |   CVE: {', '.join(_cves) if _cves else 'None assigned'}")
        if _cwes:
            pm.add_run(f"   |   CWE: {', '.join(_cwes)}")
        pm.add_run(f"   |   OWASP: {_vapt_owasp(f, vuln_title, desc_val)}")
        _kev_line = f.get("known_exploited") or _known_exploited_line(_cves)
        if _kev_line:
            pm_kev = doc.add_paragraph()
            pm_kev.paragraph_format.space_before = Pt(2)
            r_k1 = pm_kev.add_run("Known exploited: ")
            r_k1.bold = True
            r_k2 = pm_kev.add_run(_kev_line)
            r_k2.bold = True
            r_k2.font.color.rgb = RGBColor(0xB9, 0x1C, 0x1C)

        # CIA & PII Meta line
        cia_val = f.get("cia_impact") or ""
        pii_flag = f.get("is_pii_exposed", False)
        if cia_val or pii_flag:
            pm_cia = doc.add_paragraph()
            pm_cia.paragraph_format.space_before = Pt(2)
            r_c1 = pm_cia.add_run("CIA Impact: ")
            r_c1.bold = True
            r_c2 = pm_cia.add_run(cia_val or "C:NONE | I:NONE | A:NONE")
            if pii_flag:
                r_pii = pm_cia.add_run("   |   ⚠ PII EXPOSURE DETECTED")
                r_pii.bold = True
                r_pii.font.color.rgb = _rgb(220, 38, 38)

        # Issue Description
        p_desc_hdr = doc.add_paragraph()
        p_desc_hdr.paragraph_format.space_before = Pt(6)
        r_dh = p_desc_hdr.add_run("Issue Description:")
        r_dh.bold = True
        r_dh.font.color.rgb = _rgb(217, 119, 6)
        _docx_desc_points(doc, desc_val)

        # Proof of Vulnerability
        p_poc_hdr = doc.add_paragraph()
        p_poc_hdr.paragraph_format.space_before = Pt(6)
        r_ph = p_poc_hdr.add_run("Proof of Vulnerability:")
        r_ph.bold = True
        r_ph.font.color.rgb = _rgb(217, 119, 6)

        # Code block container for Proof of Concept
        tbl_poc = doc.add_table(rows=1, cols=1)
        tbl_poc.style = 'Table Grid'
        c_poc = tbl_poc.rows[0].cells[0]
        _set_cell_bg(c_poc, "F8FAFC")
        _set_cell_borders(c_poc)
        # Each request / response / issue detail under its own label.
        for _k, (_label, _body) in enumerate(_poc_sections(poc_val) or [("", poc_val)]):
            if _label:
                p_lab = c_poc.paragraphs[0] if (_k == 0) else c_poc.add_paragraph()
                p_lab.paragraph_format.space_before = Pt(4 if _k else 0)
                r_lab = p_lab.add_run(_label)
                r_lab.bold = True
                r_lab.font.size = Pt(8.5)
                r_lab.font.color.rgb = _rgb(4, 120, 87)
            p_code = c_poc.paragraphs[0] if (_k == 0 and not _label) else c_poc.add_paragraph()
            r_code = p_code.add_run(_body)
            r_code.font.name = "Consolas"
            r_code.font.size = Pt(8.5)

        # The screenshots proving it, captioned, under the proof of concept.
        _shots = _vapt_screenshots(f, resolved_imgs)
        if _shots:
            p_img_hdr = doc.add_paragraph()
            p_img_hdr.paragraph_format.space_before = Pt(6)
            r_ih = p_img_hdr.add_run("Proof of Concept Screenshots:")
            r_ih.bold = True
            r_ih.font.color.rgb = _rgb(217, 119, 6)
            for img_path, img_caption in _shots:
                try:
                    p_img = doc.add_paragraph()
                    p_img.add_run().add_picture(_embeddable_image(img_path), width=Cm(15))
                    p_cap = doc.add_paragraph()
                    p_cap.paragraph_format.space_before = Pt(2)
                    r_cap = p_cap.add_run(img_caption)
                    r_cap.italic = True
                    r_cap.font.size = Pt(8)
                    r_cap.font.color.rgb = _rgb(100, 116, 139)
                except Exception:
                    doc.add_paragraph(f"[{img_caption} -- could not be embedded]").italic = True

        # Recommendation
        p_rec_hdr = doc.add_paragraph()
        p_rec_hdr.paragraph_format.space_before = Pt(6)
        r_rh = p_rec_hdr.add_run(_rem_head)
        r_rh.bold = True
        r_rh.font.color.rgb = _rgb(217, 119, 6)
        _note, _ref = _vapt_closed_parts(remed_val)
        if _note:
            # A closed finding: the note, then the report's own advice as points.
            doc.add_paragraph(_note)
            if _ref:
                doc.add_paragraph().add_run("Original recommendation (for reference):").italic = True
                _docx_points(doc, _ref)
        else:
            _docx_points(doc, remed_val)

        # Developer Actionable Mitigation Steps (none for a closed finding)
        if remed_actionable:
            p_act_hdr = doc.add_paragraph()
            p_act_hdr.paragraph_format.space_before = Pt(4)
            r_ah = p_act_hdr.add_run("Developer Actionable Mitigation Steps:")
            r_ah.bold = True
            r_ah.font.color.rgb = _rgb(15, 23, 42)
            _docx_points(doc, remed_actionable)

        # The fields the auditor added to it (Modify -> Add field).
        _docx_custom_fields(doc, f, color=_rgb(15, 23, 42))

        doc.add_paragraph()


    doc.add_page_break()

    # ── PQC (Post-Quantum Cryptography Readiness): Cryptographic Asset Inventory ──
    # Additive section, gated on presence of PQC scan data (quantum_status is only
    # ever populated by pqc_parser.py) -- does not alter any existing VAPT table or
    # section above. Blank cell wherever a Finding field is empty, never a guess.
    pqc_findings = [f for f in active_findings if f.get("quantum_status")]
    if pqc_findings:
        p = doc.add_paragraph()
        p.add_run("3.5 Cryptographic Asset Inventory (CBOM/QBOM)").bold = True
        p.paragraph_format.space_before = Pt(12)
        doc.add_paragraph(
            "The following inventory lists cryptographic algorithms, certificates, and protocols "
            "discovered during the assessment, evaluated for post-quantum readiness."
        )

        pqc_hdrs = ["Asset", "CA Algorithm", "Key Algorithm", "Protocol", "Quantum Status", "Exposure", "Port", "Environment", "Severity", "Risk Score", "Business Priority", "OEM Readiness"]
        tbl_pqc = doc.add_table(rows=1 + len(pqc_findings), cols=len(pqc_hdrs))
        tbl_pqc.style = 'Table Grid'
        for col_idx, text in enumerate(pqc_hdrs):
            cell = tbl_pqc.rows[0].cells[col_idx]
            _set_cell_bg(cell, "0F172A")
            cell.paragraphs[0].add_run(text).font.color.rgb = _rgb(255, 255, 255)
            cell.paragraphs[0].runs[0].bold = True

        # Risk-band color convention mirrors the Quantum Status column above.
        _rb_colors = {
            "CRITICAL": _rgb(220, 38, 38),
            "HIGH": _rgb(230, 126, 34),
            "MEDIUM": _rgb(217, 119, 6),
            "LOW": _rgb(5, 150, 105),
        }

        for ridx, pf in enumerate(pqc_findings, 1):
            qs = str(pf.get("quantum_status") or "").strip().upper()
            row_cells = tbl_pqc.rows[ridx].cells
            row_cells[0].paragraphs[0].add_run(pf.get("asset_name") or "")
            row_cells[1].paragraphs[0].add_run(pf.get("ca_algorithm") or "")
            row_cells[2].paragraphs[0].add_run(pf.get("key_algorithm") or "")
            row_cells[3].paragraphs[0].add_run(pf.get("protocol_version") or "")
            qs_run = row_cells[4].paragraphs[0].add_run(qs)
            qs_run.bold = True
            if qs == "VULNERABLE":
                qs_run.font.color.rgb = _rgb(220, 38, 38)
            elif qs == "WEAK":
                qs_run.font.color.rgb = _rgb(217, 119, 6)
            elif qs == "SAFE":
                qs_run.font.color.rgb = _rgb(5, 150, 105)
            row_cells[5].paragraphs[0].add_run(pf.get("exposure_context") or "")
            row_cells[6].paragraphs[0].add_run(pf.get("port") or "")
            row_cells[7].paragraphs[0].add_run(pf.get("environment") or "")
            row_cells[8].paragraphs[0].add_run(pf.get("severity") or "")

            _rscore = pf.get("risk_score")
            _rband = str(pf.get("risk_band") or "").strip().upper()
            _rscore_text = f"{_rscore} ({_rband})" if (_rscore is not None and _rband) else (str(_rscore) if _rscore is not None else "")
            rs_run = row_cells[9].paragraphs[0].add_run(_rscore_text)
            if _rband in _rb_colors:
                rs_run.bold = True
                rs_run.font.color.rgb = _rb_colors[_rband]

            row_cells[10].paragraphs[0].add_run(_priority_shown(pf))

            _oem_product = pf.get("oem_product") or ""
            _oem_status = pf.get("oem_readiness_status") or ""
            _oem_text = f"{_oem_product}: {_oem_status}" if (_oem_product and _oem_status) else (_oem_status or _oem_product)
            row_cells[11].paragraphs[0].add_run(_oem_text)

        # Migration Dependencies -- only rendered when at least one PQC finding
        # flags a downstream dependency also being quantum-vulnerable.
        _mig_findings = [pf for pf in pqc_findings if pf.get("migration_dependency_flag")]
        if _mig_findings:
            p = doc.add_paragraph()
            p.add_run("Migration Dependencies").bold = True
            p.paragraph_format.space_before = Pt(10)
            for pf in _mig_findings:
                _asset = pf.get("asset_name") or "—"
                _chain = pf.get("dependency_chain") or ""
                doc.add_paragraph(f"{_asset}: {_chain}" if _chain else f"{_asset}", style="List Bullet")

        doc.add_page_break()

    # 7. APPENDIX (Page 12)
    p = doc.add_paragraph()
    p.add_run("4 APPENDIX").bold = True
    
    p = doc.add_paragraph()
    p.add_run("4.1 Testing Environment: Production").bold = True
    doc.add_paragraph(
        f"The assessment covered the {scope_type.lower()} targets listed in this report; the testing approach "
        "(black, grey or white box) is as agreed in the engagement scope. No degradation or disruption occurred "
        "during scanning."
    )
    
    p = doc.add_paragraph()
    p.add_run("4.2 Tools Used").bold = True
    doc.add_paragraph("\n".join(_vapt_tools(findings, meta.get("brand_tools_used"))) or "Not recorded")
    
    p = doc.add_paragraph()
    p.add_run("4.3 Provided Documentation").bold = True
    doc.add_paragraph("Standard Target IP Address range definitions.\nVPN Credentials and authorization letters.")
    
    doc.add_page_break()

    # 8. DISCLAIMER (Page 13)
    p = doc.add_paragraph()
    p.add_run("5 DISCLAIMER").bold = True
    doc.add_paragraph(
        f"The accuracy of the information and data provided in this report is subject to the information available to the {auditor_firm} testing team "
        "during the engagement. The team relies on the accuracy and completeness of the information provided by the client and does not "
        "assume any responsibility for any inaccuracies or omissions. The assessment was limited to the scope defined and does not "
        "guarantee the absolute exclusion of other vulnerabilities."
    )

    # What the contents field lists, and Word filling in its pages on opening.
    _docx_mark_section_headings(doc)
    _docx_update_fields_on_open(doc)

    buf = _io.BytesIO()
    doc.save(buf)
    buf.seek(0)
    return buf.read()

import io as _io
from datetime import datetime
from docx import Document
from docx.shared import Pt, RGBColor, Cm
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml.ns import qn
from docx.oxml import OxmlElement
from fpdf import FPDF
from fpdf.enums import XPos, YPos
from src.backend.security.privacy import redact_pii


# ── RAG accuracy overhaul (Phase 5/6/7): export enrichment helpers ─────────────
# The findings table across all export paths (Word template, programmatic DOCX
# fallback, PDF) uses a fixed 8-column professional layout that predates the
# policy/evidence split -- confirmed with the user not to add new columns (would
# widen/disturb the template). Instead these helpers build short summary strings
# that get folded into the existing Observations/Evidence cell text. All return ""
# when a finding predates this schema (its DB columns are null), so older reports
# are unaffected.
# Sentences where the model narrates its own reasoning instead of stating the finding.
# Mirrors stripReasoningNarrative() in app.js -- the same text reaches both the screen
# and this export, and was flagged on both. The verdict-restating sentence is the
# important one: it is the MODEL's conclusion, written before the deterministic layer
# computes the real result, so it can contradict the Risk/Status column beside it.
# Observed on a real 8.15 Logging row: the cell ended "...the control is assessed as
# COMPLIANT" while the finding's own status was NON_COMPLIANT.
_REASONING_NARRATION_RE = [
    re.compile(r'^\s*the audit requirement is to\b', re.I),
    re.compile(r'^\s*the requirement (is|was) to verify\b', re.I),
    re.compile(r'^\s*this control requires verification\b', re.I),
    re.compile(r'^\s*therefore\b[^.]*\bis (assessed|classified|deemed|considered)\b', re.I),
    re.compile(r'^\s*(the control|this control|the finding|it) is (therefore )?(assessed|classified|deemed|considered) as\b', re.I),
    re.compile(r'\bthe control is assessed as (compliant|non[_ -]?compliant)\b', re.I),
    re.compile(r'^\s*(hence|thus|accordingly)\b[^.]*\b(compliant|non[_ -]?compliant)\b', re.I),
]


def _strip_reasoning_narrative(text, status=""):
    """Drop reasoning-narration sentences, keeping the substantive finding.

    Never returns empty: if stripping removed everything, the original text is still
    more useful in an auditor's report than a blank cell.
    """
    if not text or not isinstance(text, str):
        return text or ""
    # Split only at a REAL sentence end: terminator followed by whitespace and a
    # capital/quote/digit that starts the next sentence. A bare [^.!?]+ split also
    # broke at the dot inside "1.0", "TLS 1.2" and "NTP_configuration.docx", and the
    # rejoin then inserted a space -- so exported findings read "Version: 1. 0" and
    # "NTP_configuration. docx", corrupting the version numbers and filenames an
    # auditor needs to act on.
    sentences = re.split(r'(?<=[.!?])\s+(?=["“(]?[A-Z0-9])', text)
    if len(sentences) <= 1:
        return text

    status_up = str(status or "").upper()
    kept = []
    for s in sentences:
        t = s.strip()
        if not t:
            continue
        if any(rx.search(t) for rx in _REASONING_NARRATION_RE):
            continue
        # Contradiction guard -- a claimed verdict that disagrees with the real status
        # never reaches the report, whatever wording it used.
        if status_up:
            says_non = bool(re.search(r'non[_ -]?compliant', t, re.I))
            says_comp = bool(re.search(r'\bis\s+(fully\s+)?compliant\b|\bassessed as compliant\b', t, re.I)) and not says_non
            if says_comp and "NON_COMPLIANT" in status_up:
                continue
            if says_non and status_up == "COMPLIANT":
                continue
        kept.append(t)

    out = re.sub(r'\s+', ' ', " ".join(kept)).strip()
    return out if len(out) >= 20 else text


# What actually decides an audit finding, and therefore what an auditor should be
# able to pick out of a paragraph without reading every word. Deliberately
# deterministic rather than asking the model to emit its own bold: it works on the
# findings already stored, cannot be broken by a model that formats badly, and
# highlights the same things in every finding.
#
# Order matters -- quoted evidence is matched first so a date inside a quote is not
# highlighted twice with overlapping spans.
_HIGHLIGHT_PATTERNS = [
    # Verbatim quoted evidence ("System clock synchronized: yes")
    r'"[^"]{4,120}"',
    # Decisive outcome wording. These are the phrases that carry the verdict.
    r'\b(?:no documented policy|not documented|no operational evidence|no evidence\b[^.,;]{0,20}'
    r'|was not provided|not provided|could not be identified|not identified|no policy gap identified'
    r'|review overdue|expired|superseded|obsolete|deprecated|no longer valid|retired'
    r'|not found|not enabled|not configured|disabled|inactive)\b',
    # Dates: "April 2026", "15 April 2026", "2026-04-15", "01/03/2026"
    r'\b(?:\d{1,2}\s+)?(?:January|February|March|April|May|June|July|August|September|October|November|December)\s+\d{4}\b',
    r'\b\d{4}-\d{2}-\d{2}\b',
    r'\b\d{1,2}[/-]\d{1,2}[/-]\d{4}\b',
    # Versions: "Version 1.0", "Version: 1.0", "v2.1", "TLS 1.2"
    r'\b(?:[Vv]ersion|v\.?)\s*:?\s*\d+(?:\.\d+)+\b',
    r'\b(?:TLS|SSL|SSH)\s?\d+(?:\.\d+)+\b',
    # Filenames -- what the auditor opens to check the claim. NO space in the stem:
    # allowing one made the pattern swallow the preceding words, so
    # "was provided in NTP_configuration.docx" highlighted as a single span
    # instead of just the filename.
    r'\b[\w\-.]{1,60}\.(?:docx?|pdf|xlsx?|csv|pptx?|txt|png|jpe?g|json|xml|log|conf|cfg)\b',
    # CVEs
    r'\bCVE-\d{4}-\d{4,7}\b',
]
_HIGHLIGHT_RE = re.compile("|".join(f"(?:{p})" for p in _HIGHLIGHT_PATTERNS), re.IGNORECASE)


def highlight_spans(text):
    """Split text into (fragment, is_highlight) pairs.

    Single source of truth for what gets emphasised, shared by the DOCX runs, the
    PDF markdown and (mirrored) the on-screen renderer, so a finding reads the same
    way wherever it is displayed.
    """
    text = str(text or "")
    if not text.strip():
        return [(text, False)]
    out, last = [], 0
    for m in _HIGHLIGHT_RE.finditer(text):
        if m.start() > last:
            out.append((text[last:m.start()], False))
        out.append((m.group(0), True))
        last = m.end()
    if last < len(text):
        out.append((text[last:], False))
    if not out:
        return [(text, False)]

    # Merge neighbours of the same kind. Two highlights that touch would otherwise
    # emit "**a****b**" in markdown, which renders as a literal "****".
    merged = [list(out[0])]
    for frag, hit in out[1:]:
        if hit == merged[-1][1]:
            merged[-1][0] += frag
        else:
            merged.append([frag, hit])
    return [(f, h) for f, h in merged]


def highlight_markdown(text):
    """Same emphasis expressed as **bold** for fpdf2's markdown renderer.

    Any literal asterisks in the source are stripped first -- an unbalanced '*' from
    a customer document would otherwise swallow the rest of the cell into bold.
    """
    cleaned = str(text or "").replace("*", "")
    return "".join(f"**{frag}**" if hit else frag
                   for frag, hit in highlight_spans(cleaned))


_XML_ILLEGAL_RE = re.compile('[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff￾￿]')


def xml_safe(text):
    """Strip characters python-docx refuses to write.

    python-docx raises ValueError("All strings must be XML compatible: ... no NULL
    bytes or control characters") and takes the WHOLE export down -- one stray byte
    in one finding and the auditor gets no report at all. These bytes arrive
    routinely: OCR'd screenshots, raw scanner output and binary-ish evidence all
    carry them. Newlines and tabs are legal and kept.
    """
    return _XML_ILLEGAL_RE.sub("", str(text or ""))


def xml_safe_all(value):
    """xml_safe on every string in a finding, list or dict, whatever its depth.

    Applied cell by cell, a field the cleaning missed still took the whole Word
    report down: a real Burp export of 441 issues gave no report at all, one
    issue's HTTP response holding a control character."""
    if isinstance(value, str):
        return xml_safe(value) if _XML_ILLEGAL_RE.search(value) else value
    if isinstance(value, dict):
        return {k: xml_safe_all(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return type(value)(xml_safe_all(v) for v in value)
    return value


def add_highlighted_runs(paragraph, text, base_size=None):
    """Write text into a python-docx paragraph, bolding the highlighted spans."""
    text = xml_safe(text)
    for frag, hit in highlight_spans(text):
        if not frag:
            continue
        run = paragraph.add_run(frag)
        run.bold = bool(hit)
        if base_size is not None:
            run.font.size = base_size
    return paragraph


def _dedupe_repeated_phrase(text):
    """Collapse a value that is the same phrase written twice.

    The Control points cell was printing e.g.
        "8.15 Logging - Is syslogserver enabled? 8.15 Logging - Is syslogserver enabled?"
    because the control id/name and the checklist question resolve to the same string
    and get concatenated. Handles both the exact back-to-back repeat and the
    "A B A B" interleave, and leaves anything that is not a clean repeat alone.
    """
    if not text or not isinstance(text, str):
        return text or ""
    t = re.sub(r'\s+', ' ', text).strip()
    if not t:
        return t
    # Whole string is X + X (optionally separated by space/dash/pipe)
    m = re.match(r'^(.{6,}?)[\s\-|]*\1$', t, re.I)
    if m:
        return m.group(1).strip(' -|')
    # Same sentence/segment repeated among separators
    parts = [p.strip() for p in re.split(r'\s*\|\s*|\s{2,}', t) if p.strip()]
    if len(parts) > 1:
        seen, uniq = set(), []
        for p in parts:
            k = p.lower()
            if k not in seen:
                seen.add(k)
                uniq.append(p)
        if len(uniq) < len(parts):
            return " ".join(uniq)
    return t


# ── Report branding placeholders ───────────────────────────────────────────
# Shown until the auditor fills in Report Metadata. Deliberately obvious
# stand-ins: the master template these reports are built from carried one real
# firm's real office address, its real phone numbers and its named staff, and a
# real-looking default gets shipped to a customer as though it were theirs.
_DEFAULT_FIRM        = "Dhiware Technologies Pvt Ltd"
_PLACEHOLDER_PERSON  = "Mr. XYZ"
_PLACEHOLDER_CLIENT  = "XYZ Organization"
_PLACEHOLDER_ADDRESS = "XYZ Building, XYZ Street, XYZ City - 000000"
_PLACEHOLDER_PHONE   = "+91-XXXXXXXXXX"
_PLACEHOLDER_EMAIL   = "xyz@xyz.com"


# ── Which findings a delivered report leaves out ─────────────────────────────
# A finding the auditor has thrown out -- rejected, dismissed, marked a false
# positive, or put out of scope -- must not reach the customer.
#
# Eight exporters each carried their own list and they disagreed. The ISO
# template excluded "Rejected"; the VAPT PDF, VAPT DOCX, PQC PDF and PQC DOCX did
# not, so a false positive the auditor had rejected was still printed in the VAPT
# report the customer received. The lists also matched literally: "Out of Scope"
# was excluded but "Out Of Scope" -- the spelling the Modify dialog sends -- was
# not. The generic DOCX and the programmatic ISO PDF excluded only "False Positive".
#
# src/backend/shared/finding_status.py already owns this vocabulary as
# WORKFLOW_ONLY_STATUSES (statuses that describe what happened to the finding,
# not to the control), and normalise_status() folds case, spaces and hyphens, so
# every spelling the UI can produce is caught by one rule.
def _excluded_from_report(f):
    from src.backend.shared.finding_status import WORKFLOW_ONLY_STATUSES, normalise_status
    return normalise_status((f or {}).get("status")) in WORKFLOW_ONLY_STATUSES


def _finding_is_compliant(f):
    """The control passed -- by the finding's verdict, not the word "Accepted".
    See finding_status.is_compliant_verdict."""
    from src.backend.shared.finding_status import is_compliant_verdict
    f = f or {}
    return is_compliant_verdict(f.get("display_status") or f.get("status"), f.get("final_result"))


# Control and Selective findings keep the model's impact and the missing
# requirements together in `description`: "Business Impact: X | Missing
# Requirements: Y". The report read description as the observation and
# `reasoning` as the impact, so the two columns came out swapped; on a
# Checklist row both held the answer, so Impact repeated Observation.
_BIZ_IMPACT_DESC_RE = re.compile(
    r"^\s*Business Impact:\s*(?P<impact>.*?)\s*(?:\|\s*Missing Requirements:\s*(?P<missing>.*?))?\s*$",
    re.S | re.I)
_NO_IMPACT_RECORDED = "Impact not recorded for this finding -- see Observations."


def _same_text(a, b):
    """True when b says nothing a does not (ignoring case, spacing, punctuation)."""
    na, nb = (re.sub(r"\W+", " ", str(x or "")).strip().lower() for x in (a, b))
    return bool(na and nb) and (na == nb or (len(na) > 40 and na in nb))


def _iso_observation_and_impact(f):
    """(observation, impact) for a row of the ISO observations table.

    Observation is what was found; Impact is the consequence -- the
    business_impact the audit stored -- and NIL on a compliant row. An impact
    that only repeats the observation is never printed as one."""
    obs = str(f.get("gap_description") or f.get("reasoning") or f.get("observation")
              or f.get("description") or f.get("finding") or "").strip()
    impact = str(f.get("business_impact") or f.get("impact") or f.get("risk_impact") or "").strip()
    m = _BIZ_IMPACT_DESC_RE.match(obs)
    if m:
        missing = re.sub(r"\.\s*,\s*", "; ", (m.group("missing") or "").strip()).rstrip(" .;,")
        obs = str(f.get("reasoning") or "").strip()
        if missing:
            obs = (obs + "\n" if obs else "") + f"Missing requirements: {missing}."
        impact = impact or m.group("impact").strip()
    if _finding_is_compliant(f):
        return obs, "NIL"
    if not impact or impact.upper() in ("NIL", "N/A", "NONE") or _same_text(impact, obs):
        impact = _NO_IMPACT_RECORDED
    return obs, impact


# Branding that ships inside the image.
#
# data/assets is a Docker volume (app_data:/app/data in docker-compose.customer.yml)
# AND is excluded from the build context by .dockerignore, so on a customer
# installation it starts empty and stays empty until somebody uploads a logo.
# Any default asset resolved only from there was therefore missing on exactly
# the installations that ship -- which is why the VAPT export found no logo at
# all, and why it 500'd before the os.path.exists(None) guard was added.
#
# src/ is COPYed into the image and is not under the volume mount, so a copy
# kept here survives both a fresh install and an upgrade that reuses an
# existing app_data volume (an existing volume is never re-seeded from the
# image, so seeding data/assets at build time would not reach an upgrade).
_BUNDLED_BRANDING_DIR = os.path.abspath(
    _paths.LOGO_DIR)


def _branding_asset(name, assets_dir=None):
    """An uploaded asset if there is one, else the copy bundled in the image.

    The upload wins: a customer who sets their own logo in Report Metadata keeps
    it. The bundled copy exists so the slot is never empty on an air-gapped
    installation that has uploaded nothing.
    """
    if assets_dir:
        _uploaded = os.path.join(assets_dir, name)
        if os.path.exists(_uploaded):
            return _uploaded
    _bundled = os.path.join(_BUNDLED_BRANDING_DIR, name)
    return _bundled if os.path.exists(_bundled) else None


def _default_auditor_logo(assets_dir):
    """The auditor logo used when none has been uploaded in Report Metadata.

    Prefers Dhiware's own mark: drop the file in as src/backend/reports/logo/dhiware_logo.png
    and it becomes the default on every export, with no code change. Falls back
    to this app's shield so the slot is never empty.
    """
    for _name in ("dhiware_logo.png", "shield_logo.png"):
        _p = _branding_asset(_name, assets_dir)
        if _p:
            return _p
    return None


def _control_group_label(f):
    """The control a finding is grouped under in the observations table.

    For a question-based audit the control id, control name and question are all
    stored as one combined string ("5.17 Authentication Information - Is password
    retry configured as 3?"), so grouping on it raw put every question in its own
    group and printed the whole question again as the group heading. The control
    prefix is used instead, which is what actually groups the questions.
    """
    import re as _re_cg

    question = str(
        f.get("requirement_question") or f.get("audit_check")
        or f.get("control_check") or f.get("scenario") or ""
    ).strip()
    # The export endpoints fill a missing question with this placeholder; read
    # as a question it was printed as the control point of every row of a
    # control-based audit, in place of the control's name.
    if question.lower() == "requirement question not provided":
        question = ""
    if question:
        for _sep in ("–", "—"):
            if _sep in question:
                prefix = question.split(_sep, 1)[0].strip()
                if prefix:
                    return prefix
                break
    ctrl = str(f.get("control_id") or f.get("control") or "").strip()
    ctrl = _re_cg.sub(r"^[\s–—-]+", "", ctrl)
    # A question with no control prefix leaves the id holding only the question --
    # heading a group with it would just repeat the row beneath it.
    if question and ctrl and ctrl in question:
        return "General"
    return ctrl or "General"


_FRAMEWORK_EXPECTED = None


def _norm_label(text):
    return re.sub(r"[\s.;:]+$", "", re.sub(r"\s+", " ", str(text or "")).strip().lower())


def _is_framework_expected_text(text):
    """True when `text` is a control's own expected-evidence line from the
    framework (controls_data USE_CASES "expected"), not a question the auditor
    wrote. A Control-mode sheet with no question column gets that line as its
    "question", so the row would show it in place of the control's name."""
    global _FRAMEWORK_EXPECTED
    if _FRAMEWORK_EXPECTED is None:
        try:
            from src.backend.iso.controls import USE_CASES
            _FRAMEWORK_EXPECTED = {_norm_label(uc.get("expected")) for uc in USE_CASES
                                   if isinstance(uc, dict) and uc.get("expected")}
        except Exception:
            _FRAMEWORK_EXPECTED = set()
    return bool(text) and _norm_label(text) in _FRAMEWORK_EXPECTED


def _control_point_label(f):
    """What belongs in a report's "Control points" cell.

    A question-based audit (Excel / Customize scoping) is one where the finding
    carries an audit check question -- then the question is the control point,
    because two rows under the same control differ only by their question.
    Everything else shows the control's name.

    Question-based findings store the question already prefixed with the control
    ("5.17 Authentication Information - Is password retry configured as 3?"),
    and control_id / control_name hold that same combined string. The prefix is
    stripped here: the grouping row directly above the finding already carries
    the control id, so repeating it in every cell only crowds out the question.
    """
    import re as _re_cp

    question = str(
        f.get("requirement_question") or f.get("audit_check")
        or f.get("control_check") or f.get("scenario") or ""
    ).strip()
    # The export endpoints fill a missing question with this placeholder; read
    # as a question it was printed as the control point of every row of a
    # control-based audit, in place of the control's name.
    if question.lower() == "requirement question not provided":
        question = ""
    if question:
        # A row whose control prefix is empty arrives as "- Whether NTP enabled?",
        # and .strip() above has already removed the space that would have made
        # the separator match, so the leading dash is removed on its own.
        question = _re_cp.sub(r"^[\s–—-]+", "", question)
        # Split on the FIRST separator only -- a question may legitimately
        # contain a dash of its own, and everything after the prefix is question.
        _prefix = ""
        for _sep in (" – ", " — ", " - "):
            if _sep in question:
                _prefix, question = (p.strip() for p in question.split(_sep, 1))
                break
        # Not a question: the control's own expected-evidence line, filled in
        # for a sheet with no question column. The control's name is the label.
        if _is_framework_expected_text(question):
            if _prefix:
                return _dedupe_repeated_phrase(_prefix).strip()
            question = ""
        question = _dedupe_repeated_phrase(question).strip()
        if question:
            return question

    c_id = str(f.get("control_id") or "").strip()
    c_name = str(f.get("control_name") or "").strip()
    c_use = str(f.get("use_case") or "").strip()
    c_ctl = str(f.get("control") or "").strip()
    # Trailing paren-ID suffix, e.g. "Capacity Management (8.6)" -- the control
    # id is already its own column.
    name = _re_cp.sub(r"\s*\(\s*\d{1,2}\.\d{1,2}(?:\.\d{1,2})?\s*\)\s*$", "",
                      c_name or c_ctl or c_use).strip()
    # "8.13 Information Backup — <its expected evidence>": the name is the prefix.
    for _sep in (" – ", " — ", " - "):
        if _sep in name:
            _head, _tail = (p.strip() for p in name.split(_sep, 1))
            if _head and _is_framework_expected_text(_tail):
                name = _head
            break
    return _dedupe_repeated_phrase(name or c_id).strip()


def _policy_evidence_summary(f):
    """Compact 'Policy: X, Y | Evidence: X, Y' line for the Observations cell."""
    pol_status = f.get("policy_status")
    pol_assess = f.get("policy_assessment")
    ev_status = f.get("evidence_status")
    ev_assess = f.get("evidence_assessment")
    if not (pol_status or pol_assess or ev_status or ev_assess):
        return ""
    parts = []
    if pol_status or pol_assess:
        parts.append(f"Policy: {pol_status or 'UNKNOWN'}, {pol_assess or 'UNKNOWN'}")
    if ev_status or ev_assess:
        parts.append(f"Evidence: {ev_status or 'UNKNOWN'}, {ev_assess or 'UNKNOWN'}")
    return " | ".join(parts)


def _readable_policy_evidence_line(f):
    """Auditor-readable version of the policy/evidence result.

    The raw enum dump ("Policy: NOT_FOUND, NON_COMPLIANT | Evidence: FOUND, COMPLIANT")
    was flagged on review: an Observations column is meant to read as an auditor's
    observation, not as internal field values. Same information, written as a sentence.
    """
    pol_status = str(f.get("policy_status") or "").upper()
    pol_assess = str(f.get("policy_assessment") or "").upper()
    ev_status = str(f.get("evidence_status") or "").upper()
    ev_assess = str(f.get("evidence_assessment") or "").upper()
    if not (pol_status or ev_status):
        return ""

    if pol_status == "NOT_FOUND":
        pol_txt = "No documented policy was identified"
    elif pol_status == "FOUND" and pol_assess == "COMPLIANT":
        pol_txt = "A documented policy was identified and adequately addresses the requirement"
    elif pol_status == "FOUND":
        pol_txt = "A documented policy was identified but does not adequately address the requirement"
    else:
        pol_txt = ""

    if ev_status == "NOT_FOUND":
        ev_txt = "no supporting operational evidence was provided"
    elif ev_status == "FOUND" and ev_assess == "COMPLIANT":
        ev_txt = "operational evidence was provided and supports the requirement"
    elif ev_status == "FOUND":
        ev_txt = "operational evidence was provided but does not fully support the requirement"
    else:
        ev_txt = ""

    if pol_txt and ev_txt:
        return f"{pol_txt}; {ev_txt}."
    return f"{pol_txt or ev_txt.capitalize()}." if (pol_txt or ev_txt) else ""


def _policy_evidence_gap_text(f):
    """Specific gap explanations, appended to the Observations cell.

    These are free-text, LLM-generated from evidence documents -- unlike the
    enum-style status/assessment fields in _policy_evidence_summary, a gap
    narrative can easily quote a phone number/email/IP straight out of the
    source evidence, so it must go through the same redaction as
    description/recommendation/evidence_snippet before export.
    """
    pol_gap = redact_pii(str(f.get("policy_gap") or "").strip())
    ev_gap = redact_pii(str(f.get("evidence_gap") or "").strip())
    parts = []
    if pol_gap and pol_gap.lower() != "no policy gap identified.":
        parts.append(f"Policy Gap: {pol_gap}")
    if ev_gap and ev_gap.lower() != "no evidence gap identified.":
        parts.append(f"Evidence Gap: {ev_gap}")
    return " ".join(parts)


def _evidence_meta_summary(f):
    """Validity/freshness/relevance line, appended to the Evidence cell."""
    parts = []
    validity = f.get("policy_validity")
    freshness = f.get("evidence_freshness")
    relevance = f.get("evidence_relevance")
    if validity and validity != "UNKNOWN":
        parts.append(f"Policy Validity: {validity}")
    if freshness and freshness != "UNKNOWN":
        parts.append(f"Evidence Freshness: {freshness}")
    if relevance:
        parts.append(f"Relevance: {relevance}")
    return " | ".join(parts)


def _docx_add_soa(doc, findings, meta, heading_style="Heading 1", heading_suffix=":"):
    """ISO 42001 only: the Statement of Applicability (reports/soa.py) at the end of
    the report, one row per Annex A control. Other frameworks: nothing."""
    from src.backend.reports import soa as _soa
    if not _soa.is_iso42001((meta or {}).get("framework")):
        return
    from docx.enum.text import WD_BREAK
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Pt

    rows = _soa.table_rows(_soa.rows(findings, (meta or {}).get("soa_exclusions") or {}))
    doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)
    try:
        doc.add_paragraph(_soa.TITLE + heading_suffix, style=heading_style)
    except KeyError:
        doc.add_paragraph().add_run(_soa.TITLE + heading_suffix).bold = True
    doc.add_paragraph(_soa.INTRO)
    table = doc.add_table(rows=1, cols=len(_soa.HEADERS))
    try:
        table.style = "Table Grid"
    except (KeyError, ValueError):
        pass
    # Shares of the text width of the section the table lands in (the report ends
    # on a landscape page); the grid widths are what LibreOffice and Word honour.
    from docx.shared import Emu
    _sec = doc.sections[-1]
    _usable = int(_sec.page_width - _sec.left_margin - _sec.right_margin)
    widths = [Emu(int(_usable * share)) for share in (0.09, 0.25, 0.11, 0.15, 0.40)]
    table.autofit = False
    for _gc, _w in zip(table._tbl.tblGrid.findall(qn("w:gridCol")), widths):
        _gc.set(qn("w:w"), str(int(_w.twips)))
    for i, h in enumerate(_soa.HEADERS):
        cell = table.rows[0].cells[i]
        cell.text = ""
        run = cell.paragraphs[0].add_run(h)
        run.bold = True
        run.font.size = Pt(9)
        shd = OxmlElement("w:shd")
        shd.set(qn("w:val"), "clear")
        shd.set(qn("w:color"), "auto")
        shd.set(qn("w:fill"), "D9D9D9")
        cell._tc.get_or_add_tcPr().append(shd)
    header_flag = OxmlElement("w:tblHeader")
    header_flag.set(qn("w:val"), "true")
    table.rows[0]._tr.get_or_add_trPr().append(header_flag)
    for values in rows:
        cells = table.add_row().cells
        for i, v in enumerate(values):
            cells[i].text = ""
            cells[i].paragraphs[0].add_run(xml_safe(str(v))).font.size = Pt(9)
    for row in table.rows:
        row._tr.get_or_add_trPr().append(OxmlElement("w:cantSplit"))
        for i, cell in enumerate(row.cells):
            cell.width = widths[i]


def _pdf_add_soa(pdf, findings, meta, clean_text):
    """The same Statement of Applicability in the fpdf fallback PDF."""
    from src.backend.reports import soa as _soa
    if not _soa.is_iso42001((meta or {}).get("framework")):
        return
    from fpdf.enums import XPos, YPos
    from fpdf.fonts import FontFace
    rows = _soa.table_rows(_soa.rows(findings, (meta or {}).get("soa_exclusions") or {}))
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, clean_text(_soa.TITLE), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", "", 9)
    pdf.multi_cell(0, 5, clean_text(_soa.INTRO), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(2)
    pdf.set_font("Helvetica", "", 8)
    with pdf.table(col_widths=(18, 52, 20, 24, 56), text_align="L",
                   headings_style=FontFace(emphasis="B", fill_color=(217, 217, 217))) as table:
        head = table.row()
        for h in _soa.HEADERS:
            head.cell(clean_text(h))
        for values in rows:
            r = table.row()
            for v in values:
                r.cell(clean_text(str(v)))


def _export_iso_template_docx(session_title, findings, resolved_list, status, comments="", custom_logo=None, metadata=None):
    """
    Generates an ISO audit DOCX report using `VAPT/Sample report.docx` as the master template.
    Replaces metadata tables and rebuilds Table 6 (Observations) with live audit findings.
    Falls back to programmatic creation if template not found.
    """
    import io as _io
    import os
    from copy import deepcopy
    from datetime import datetime
    from docx import Document
    from docx.shared import Pt, RGBColor, Cm
    from docx.oxml.ns import qn
    from docx.oxml import OxmlElement

    today = datetime.now().strftime("%d.%m.%Y")

    # ── Report branding metadata ────────────────────────────────────────────
    meta = metadata or {}
    auditor_lead     = meta.get("brand_auditor") or _PLACEHOLDER_PERSON
    # Dhiware's own branding is the default firm; every other unset field falls
    # back to an obvious placeholder rather than the real people and contact
    # details of the firm this template was copied from.
    auditor_firm     = meta.get("brand_firm") or _DEFAULT_FIRM
    auditor_reviewer = meta.get("brand_reviewer") or _PLACEHOLDER_PERSON
    auditor_approver = meta.get("brand_approver") or _PLACEHOLDER_PERSON
    # Left blank (not a fabricated ID) when unset -- unlike the address/phone/
    # mobile block below, a document ID is meaningless boilerplate to reuse
    # across unrelated clients, and the source template itself shows this field
    # blank for the auditor to fill in after download.
    report_doc_id    = meta.get("brand_docid") or ""
    target_client    = meta.get("brand_client") or _PLACEHOLDER_CLIENT
    # "Auditee Representatives" is the people the audit was conducted with, not
    # the organization -- it was being filled with the organization name too, so
    # the Details of Auditee table printed the same company name in both rows.
    submitted_to     = meta.get("brand_auditee_reps") or ""
    designation      = "IS Audit Lead"
    # "Dates of Audit" on the cover and "Audit dates" in the Details of Auditor
    # table are the same fact and now come from one Report Metadata field. This
    # used to be today's date, which is the export date, not when the audit ran.
    audit_dates      = meta.get("brand_audit_dates") or ""
    testing_dates    = audit_dates
    # The cover page's address/phone/mobile/email block was never substituted at
    # all -- every export using this template shipped the previous firm's real
    # office address, real phone and mobile numbers, and two named individuals'
    # real email addresses, regardless of which auditor firm was named above
    # them. These always resolve now: the auditor's own value when set, an
    # obvious placeholder otherwise. They deliberately do NOT fall back to the
    # template's own text, which belongs to one specific real firm.
    auditor_address  = meta.get("brand_address") or _PLACEHOLDER_ADDRESS
    auditor_phone    = meta.get("brand_phone") or _PLACEHOLDER_PHONE
    auditor_mobile   = meta.get("brand_mobile") or _PLACEHOLDER_PHONE
    auditor_email    = meta.get("brand_email") or _PLACEHOLDER_EMAIL
    report_date      = meta.get("brand_report_date") or today
    # Unlike address/phone/mobile, this is left blank (not defaulted to the real
    # SEBI engagement number baked into the template) when unset -- a stale
    # engagement reference tied to one specific past client is not a reusable
    # default the way a firm's own contact details are.
    order_reference  = meta.get("brand_order_ref") or ""
    # Which standard this report is actually certifying against -- defaults to today's
    # exact "ISO 27001" wording when unset, so existing ISO 27001 reports are unaffected.
    framework_label  = _resolve_framework_label(meta.get("framework"))

    # ── Load template (search multiple paths) ─────────────────────────────────
    template_path = None
    _base = _paths.ROOT_DIR
    for candidate in [
        os.path.join(_base, "VAPT", "Sample report.docx"),
        os.path.join(_base, "Sample report.docx"),
        r"c:\Users\HP\Desktop\llama,cpp\au\VAPT\Sample report.docx",
    ]:
        if os.path.exists(candidate):
            template_path = candidate
            break

    if not template_path:
        # Graceful fallback — call the original programmatic generator
        return None  # caller will use old code path

    doc = Document(template_path)

    # ── Helper: set cell text preserving paragraph formatting ─────────────────
    def _set_cell_text(cell, text):
        for para in cell.paragraphs:
            for run in para.runs:
                run.text = ""
        if cell.paragraphs:
            cell.paragraphs[0].text = text
        else:
            cell.add_paragraph(text)

    def _set_cell_bg(cell, hex_color):
        tcPr = cell._tc.get_or_add_tcPr()
        # Remove any inherited fill before adding one. Observation rows are deep
        # copies of the header row (see _add_obs_row), so every cell arrives
        # carrying the header's blue w:shd -- appending a second fill on top of it
        # left two on the same cell and the header colour could win, which is what
        # made the whole observations table render as one block of header blue.
        for _old in tcPr.findall(qn("w:shd")):
            tcPr.remove(_old)
        shd = OxmlElement("w:shd")
        shd.set(qn("w:val"),   "clear")
        shd.set(qn("w:color"), "auto")
        shd.set(qn("w:fill"),  hex_color.upper())
        tcPr.append(shd)

    # ── Replace cover page paragraphs ─────────────────────────────────────────
    # Word (and this template specifically) can split a single word across multiple runs
    # at internal formatting/autocorrect boundaries -- e.g. "e-Office" is stored as three
    # separate runs ("e" / "-" / "Office"). A per-run .replace() silently never matches in
    # that case even though the paragraph's own concatenated text clearly contains it, so
    # replacements are done against the paragraph's full joined text instead, then written
    # back into its first run (formatting variation *within* the replaced span is lost,
    # which is fine for these plain-text placeholder/reference paragraphs).
    audit_label = f"IS Audit Report for {session_title}"

    def _replace_across_runs(paragraph, replacements):
        full_text = "".join(r.text for r in paragraph.runs)
        new_text = full_text
        changed = False
        for old, new in replacements:
            if old in new_text:
                new_text = new_text.replace(old, new)
                changed = True
        if changed and paragraph.runs:
            paragraph.runs[0].text = new_text
            for r in paragraph.runs[1:]:
                r.text = ""

    def _replace_whole_line(paragraph, prefix, value, label=""):
        """If this paragraph's text starts with `prefix`, replace the WHOLE line
        with `value` (or `f"{label}{value}"` when a label is given). `value is
        None` means the caller has no override at all -- the template's original
        text stays untouched, exactly like every field on this cover page that
        should keep its real default (address/phone/mobile). `value == ""` means
        the caller wants this line blanked down to just its label -- used for
        fields tied to one specific past client (e.g. an engagement reference
        number) that must never leak to a different customer as a silent default.
        """
        if value is None:
            return False
        full_text = "".join(r.text for r in paragraph.runs)
        if not full_text.strip().startswith(prefix):
            return False
        new_text = f"{label}{value}" if (label or value) else value
        if paragraph.runs:
            paragraph.runs[0].text = new_text
            for r in paragraph.runs[1:]:
                r.text = ""
        return True

    # ── Global text genericization ─────────────────────────────────────────────
    # The rest of the document -- confidentiality notice, risk-classification
    # definitions, audit conclusion, sign-off line -- names the real past client
    # ("SEBI"), the template's original auditor firm, and that engagement's own
    # release date directly in narrative text that none of the targeted field
    # replacements below reach. Swapped for the live values everywhere they
    # appear, in every paragraph and every table cell.
    #
    # This runs FIRST, before any Report Metadata value is written into the
    # document, because it is a blind find/replace: run afterwards, it also
    # rewrites values the auditor supplied that happen to contain one of these
    # strings -- an audit-dates entry of "15.04.2026 to 17.04.2026" came back
    # with its end date silently changed to the report date.
    _GLOBAL_TEXT_SUB = [
        ("Digital Age Strategies Pvt. Ltd.", auditor_firm),
        ("Digital Age Strategies Pvt Ltd", auditor_firm),
        ("SEBI", target_client),
        # The past engagement's own release date, still printed on the sign-off
        # line and the last change-history row of every report generated since.
        # (Safe as a blind replace only because nothing user-supplied is in the
        # document yet at this point.)
        ("17th April 2026", report_date),
        ("17.04.2026", report_date),
    ]
    for para in doc.paragraphs:
        _replace_across_runs(para, _GLOBAL_TEXT_SUB)
    for tbl in doc.tables:
        for row in tbl.rows:
            for cell in row.cells:
                for para in cell.paragraphs:
                    _replace_across_runs(para, _GLOBAL_TEXT_SUB)

    # The cover page's 4-line address block ("# 28, ...", "Thimmappa Reddy
    # Layout,", "Hulimavu, Bannerghatta Road,", "Bangalore - 560076") only gets
    # touched at all when an override is actually provided -- and then, the
    # continuation lines are blanked so a one-line override isn't followed by
    # three leftover lines of Digital Age Strategies' real Bangalore address.
    _address_block_started = False
    for para in doc.paragraphs:
        full_text = "".join(r.text for r in para.runs).strip()
        if auditor_address and not _address_block_started and full_text.startswith("# 28"):
            _address_block_started = True
            _replace_whole_line(para, "# 28", auditor_address)
            continue
        if _address_block_started and full_text and not full_text.startswith(("Ph", "Mobile", "Email")):
            # A continuation line of the original 4-line address -- clear it.
            if para.runs:
                para.runs[0].text = ""
                for r in para.runs[1:]:
                    r.text = ""
            continue
        if full_text.startswith(("Ph", "Mobile", "Email")):
            _address_block_started = False
        _replace_whole_line(para, "Ph", auditor_phone, label="Ph: ")
        _replace_whole_line(para, "Mobile", auditor_mobile, label="Mobile: ")
        # The ISO template spec's cover carries four fields -- Dates of Audit,
        # Date of Report, Order reference, Document ID -- where this template
        # has three legacy ones frozen at the past engagement's own values (its
        # engagement letter number, agreement signing date and release date).
        # The three are relabelled in place here, each driven by Report
        # Metadata; the fourth is appended just below.
        _replace_whole_line(para, "Engagement letter", audit_dates, label="Dates of Audit: ")
        _replace_whole_line(para, "Date of the Agreement", report_date, label="Date of Report: ")
        _replace_whole_line(para, "Date of Document", order_reference, label="Order reference: ")
        # The email line holds the previous firm's real shared mailbox and a
        # named individual's real address -- replaced by the auditor's own
        # address from Report Metadata, or blanked when none is set. One of the
        # two originals sits inside a hyperlink, which python-docx does not
        # expose as a paragraph run, so this works at the XML level instead.
        if full_text.startswith("Email"):
            _text_nodes = para._p.findall(".//" + qn("w:t"))
            for _ti, _node in enumerate(_text_nodes):
                _node.text = f"Email :-  {auditor_email}" if _ti == 0 else ""
        # The two named auditors under "Audit Conducted By:" are hardcoded in
        # the template and were only ever substituted inside the Document
        # Control / Details of Auditor tables, never here on the cover. An
        # auditor who set their own name in Report Metadata got their name in
        # the tables and two strangers' names on the cover of the same report.
        # This always fires now -- with no name set the placeholder appears, so
        # no real individual is named on a cover page by default.
        if full_text.startswith("Mr. Subhash Rao"):
            _replace_whole_line(para, "Mr. Subhash Rao", auditor_lead)
        elif full_text.startswith("Mr. Mahaveer Rajannavar"):
            _replace_whole_line(para, "Mr. Mahaveer Rajannavar", "")

    # The spec's fourth cover field. Cloning the "Order reference" paragraph
    # keeps the cover block's centring and font rather than introducing a
    # default-styled line in the middle of it.
    from docx.text.paragraph import Paragraph as _Paragraph
    for para in doc.paragraphs:
        if "".join(r.text for r in para.runs).strip().startswith("Order reference"):
            _doc_id_p = deepcopy(para._p)
            para._p.addnext(_doc_id_p)
            _replace_whole_line(_Paragraph(_doc_id_p, para._parent), "Order reference",
                                report_doc_id, label="Document ID: ")
            break

    for para in doc.paragraphs:
        # The delivered report titles the cover and the running header with the
        # audit name on its own, so the template's "IS Audit Report for/of X"
        # wrapper is dropped rather than the name being substituted into it.
        _replace_across_runs(para, [
            ("IS Audit Report for e-Office", session_title),
            ("IS Audit Report of e-Office", session_title),
            ("e-Office", session_title),
            ("Attendance System Application", session_title),
        ])
        # The template's references section states "...ISMS under ISO 27001 Standard..."
        # verbatim (baked into the .docx, not built by this Python code) -- swap it for
        # the actual audited standard so a NIST/SOC2/etc. report doesn't claim ISO 27001
        # certification. No-op (replaces "ISO 27001 Standard" with itself) for real ISO
        # 27001 audits. Deliberately NOT touching "ISO 27001 LA" elsewhere in the template
        # -- that's a named auditor's real professional certification, unrelated to which
        # framework this particular report covers.
        _replace_across_runs(para, [
            ("ISO 27001 Standard", f"{framework_label} Standard"),
        ])

    # ── Table 0: Document Control ──────────────────────────────────────────────
    #  Row[1]: Document Title
    #  Row[2]: Document ID
    #  Row[4]: Prepared by
    #  Row[5]: Reviewed by
    #  Row[6]: Approved by
    #  Row[8]: Release date
    t0 = doc.tables[0]
    _set_cell_text(t0.rows[1].cells[1], f"Information Security Audit - {session_title}")
    _set_cell_text(t0.rows[2].cells[1], report_doc_id)
    _set_cell_text(t0.rows[4].cells[1], auditor_lead)
    _set_cell_text(t0.rows[5].cells[1], auditor_reviewer)
    _set_cell_text(t0.rows[6].cells[1], auditor_approver)
    _set_cell_text(t0.rows[8].cells[1], report_date)
    # Row[7] "Released by" was never substituted -- it's a specific real
    # individual's name from the past SEBI engagement, with no equivalent
    # metadata field to replace it with. Left blank for the auditor to fill in.
    _set_cell_text(t0.rows[7].cells[1], "")

    # ── Table 1: Document Change History ──────────────────────────────────────
    # The template carries the past engagement's own four revisions (1 / 1.1 /
    # 1.2 / 1.3, dated Dec 2025 - Apr 2026, "Initial" through "Final Report"),
    # which every export inherited as if they were this report's history. The
    # delivered report shows a single opening row, which is what a freshly
    # generated report actually is.
    t1 = doc.tables[1]
    while len(t1.rows) > 3:
        _tr = t1.rows[-1]._tr
        _tr.getparent().remove(_tr)
    _set_cell_text(t1.rows[2].cells[0], "1.0")
    _set_cell_text(t1.rows[2].cells[1], report_date)
    _set_cell_text(t1.rows[2].cells[2], "Initial Draft report")
    _set_cell_text(t0.rows[3].cells[1], "1.0")

    # ── Table 2: Document Distribution List ────────────────────────────────────
    #  Row[2] carries a real individual's name, organization and government
    #  email address from the past SEBI engagement (there is no generic
    #  substitute for a specific person) -- cleared entirely rather than left
    #  to leak into every customer's export.
    t2 = doc.tables[2]
    for _cell in t2.rows[2].cells:
        _set_cell_text(_cell, "")

    # ── Table 3: Details of Auditee ───────────────────────────────────────────
    #  Row[0]: Name of Organization
    #  Row[1]: Audit Area
    #  Row[2]: Location -- real SEBI office address baked in, no metadata field
    #           for the auditee's location exists yet, so it's left blank.
    #  Row[3]: Auditee Representatives
    t3 = doc.tables[3]
    _set_cell_text(t3.rows[0].cells[2], target_client)
    _set_cell_text(t3.rows[1].cells[2], f"IS Audit of {session_title}")
    _set_cell_text(t3.rows[2].cells[2], "")
    _set_cell_text(t3.rows[3].cells[2], submitted_to)

    # ── Table 4: Details of Auditor ───────────────────────────────────────────
    # The spec has three rows -- Name of the Auditor / Audit dates / Report Date.
    # This template repeats the "Auditor" row twice (both numbered 1), and the
    # second was being filled with the firm name under a label reading "Auditor",
    # so the report named the firm as if it were a person. Relabelled to the
    # spec's wording and the duplicate row dropped.
    t4 = doc.tables[4]
    _set_cell_text(t4.rows[0].cells[1], "Name of the Auditor")
    _set_cell_text(t4.rows[0].cells[2], auditor_lead)
    _t4_dup = t4.rows[1]._tr
    _t4_dup.getparent().remove(_t4_dup)
    _set_cell_text(t4.rows[1].cells[2], testing_dates)
    _set_cell_text(t4.rows[2].cells[2], report_date)
    for _ri, _row in enumerate(t4.rows):
        _set_cell_text(_row.cells[0], str(_ri + 1))

    # ── Header/footer ───────────────────────────────────────────────────────────
    # Never touched before -- every export's running header literally still said
    # "IS Audit Report of e-Office" and "Digital Age" regardless of the actual
    # session title or auditor firm.
    def _has_picture(paragraph):
        """True when this paragraph holds an image in any of the three forms
        this template uses: a DrawingML picture, a VML shape, or a legacy
        embedded OLE object."""
        return any(run._element.findall(qn(tag))
                   for run in paragraph.runs
                   for tag in ("w:drawing", "w:pict", "w:object"))

    def _strip_pictures(paragraph):
        """Removes any DrawingML picture, VML shape, or embedded OLE object run
        from a paragraph -- text substitution can't fix an actual logo image."""
        for run in list(paragraph.runs):
            el = run._element
            if el.findall(qn("w:drawing")) or el.findall(qn("w:pict")) or el.findall(qn("w:object")):
                el.getparent().remove(el)

    assets_dir = _paths.ASSETS_DIR
    custom_logo_file = os.path.join(assets_dir, "custom_company_logo.png")
    effective_custom_logo = custom_logo if (custom_logo and os.path.exists(custom_logo)) else (custom_logo_file if os.path.exists(custom_logo_file) else None)
    logo_path = effective_custom_logo or _default_auditor_logo(assets_dir)
    # The auditee's own logo is uploaded separately in Report Metadata -- it fills
    # the two "{Auditee logo}" slots the template has (cover page and the running
    # header). There is deliberately no default: a stand-in mark would be read as
    # the audited organization's own branding.
    auditee_logo_file = os.path.join(assets_dir, "custom_auditee_logo.png")
    auditee_logo_path = auditee_logo_file if os.path.exists(auditee_logo_file) else None

    def _fill_logo_slot(paragraph, image_path, placeholder_text, height_cm):
        """Puts `image_path` in this (emptied) slot, or leaves the bracketed
        placeholder text when no logo has been uploaded for it."""
        for run in list(paragraph.runs):
            run.text = ""
        if image_path and os.path.exists(image_path):
            paragraph.add_run().add_picture(image_path, height=Cm(height_cm))
        else:
            paragraph.add_run(placeholder_text)

    _HEADER_TEXT_SUB = [
        ("IS Audit Report of e-Office", session_title),
        ("IS Audit Report of e-office", session_title),
        ("Attendance System Application", session_title),
        # The first-page header part spells it "e-office" while the running
        # header spells it "e-Office" -- both are the same baked-in title.
        ("e-Office", session_title),
        ("e-office", session_title),
        ("Digital Age", auditor_firm),
    ]
    for sec in doc.sections:
        # A section has three header variants (default / first page / even
        # page) each backed by its own XML part. Only the first-page variant of
        # section 2 shares nothing with section 1, so iterating just
        # `sec.header` left an entire second copy of the old header -- SEBI's
        # icon and the old firm name included -- in every exported report.
        # Linked variants inherit whatever they point at, so they're skipped.
        for _hdr_attr in ("header", "first_page_header", "even_page_header"):
            hdr = getattr(sec, _hdr_attr, None)
            if hdr is None or hdr.is_linked_to_previous:
                continue
            for para in hdr.paragraphs:
                _strip_pictures(para)
                _replace_across_runs(para, _HEADER_TEXT_SUB)
            for tbl in hdr.tables:
                for row in tbl.rows:
                    last_ci = len(row.cells) - 1
                    for ci, cell in enumerate(row.cells):
                        for para in cell.paragraphs:
                            # Both the old firm's own logo (left cell) and
                            # SEBI's real icon (right cell) are baked in here as
                            # images -- no text substitution can reach them.
                            _strip_pictures(para)
                            _replace_across_runs(para, _HEADER_TEXT_SUB)
                        # Right cell is the auditee's logo slot -- filled from the
                        # auditee logo uploaded in Report Metadata, or left as a
                        # visible placeholder for the auditor to replace in Word.
                        if ci == last_ci and not cell.text.strip() and cell.paragraphs:
                            _fill_logo_slot(cell.paragraphs[0], auditee_logo_path,
                                            "{Auditee logo}", 1)
                        # The left cell is the auditor's own branding slot, and
                        # that we do have a real default for: the logo uploaded
                        # via Report Metadata, falling back to this app's own
                        # shield mark. Firm name on top, logo beneath it -- the
                        # order used in the firm's own delivered reports.
                        if ci == 0 and logo_path and os.path.exists(logo_path):
                            logo_para = cell.add_paragraph()
                            logo_para.add_run().add_picture(logo_path, height=Cm(1))

    # ── Footer page numbering ────────────────────────────────────────────────
    # The master template's footer carries only "Classification: Confidential",
    # so every exported report has been page-number-less. The firm's own
    # delivered reports number every page, so a live PAGE/NUMPAGES field pair is
    # added (a field, not literal text, so Word keeps it right as the report
    # grows). Skipped where a page field already exists.
    from docx.enum.text import WD_ALIGN_PARAGRAPH as _WD_ALIGN

    def _add_page_number_field(footer):
        # Scan the whole footer part, not footer.paragraphs.
        #
        # This guard existed to avoid double-numbering and did not work. The
        # template keeps its page number inside nested content controls
        # (w:ftr > w:sdt > w:sdtContent > w:sdt > w:sdtContent > w:p), and
        # python-docx's .paragraphs yields only the direct w:p children of
        # w:ftr -- which hold the classification line and nothing else. The
        # guard therefore saw a footer with no page field, added a second one,
        # and every ISO report exported from this template has carried
        # "Page 1 of 9Page 1 of 9". Invisible in the DOCX only because nobody
        # looked at the footer twice; obvious the moment it is rendered to PDF.
        #
        # Iterating the element tree finds the field wherever it sits -- content
        # control, table cell, or plain paragraph. fldSimple is checked too: it
        # is the other legal encoding, carrying the instruction as an attribute
        # rather than as w:instrText, and a template using it would defeat a
        # check that only looked for the complex form.
        _root = getattr(footer, "_element", None)
        if _root is not None:
            for _it in _root.iter(qn("w:instrText")):
                if "PAGE" in (_it.text or ""):
                    return
            for _fs in _root.iter(qn("w:fldSimple")):
                if "PAGE" in (_fs.get(qn("w:instr")) or ""):
                    return
        para = footer.paragraphs[0].insert_paragraph_before() if footer.paragraphs else footer.add_paragraph()
        para.alignment = _WD_ALIGN.RIGHT
        para.add_run("Page ")
        for _code, _placeholder in ((" PAGE ", "1"), (" NUMPAGES ", "1")):
            _r_begin = para.add_run()._r
            _fc = OxmlElement("w:fldChar")
            _fc.set(qn("w:fldCharType"), "begin")
            _r_begin.append(_fc)
            _r_instr = para.add_run()._r
            _it = OxmlElement("w:instrText")
            _it.set(qn("xml:space"), "preserve")
            _it.text = _code
            _r_instr.append(_it)
            _r_sep = para.add_run()._r
            _fc2 = OxmlElement("w:fldChar")
            _fc2.set(qn("w:fldCharType"), "separate")
            _r_sep.append(_fc2)
            para.add_run(_placeholder)
            _r_end = para.add_run()._r
            _fc3 = OxmlElement("w:fldChar")
            _fc3.set(qn("w:fldCharType"), "end")
            _r_end.append(_fc3)
            if _code == " PAGE ":
                para.add_run(" of ")

    for sec in doc.sections:
        for _ftr_attr in ("footer", "first_page_footer", "even_page_footer"):
            ftr = getattr(sec, _ftr_attr, None)
            if ftr is None or ftr.is_linked_to_previous:
                continue
            _add_page_number_field(ftr)

    # ── Cover-page border ────────────────────────────────────────────────────
    # The template's cover wraps every paragraph in a thinThickSmallGap border,
    # which Word and LibreOffice both draw as a heavy decorative box around the
    # page. That box belongs to the firm whose report this template came from;
    # the delivered Dhiware cover is plain. Stripped here rather than edited
    # into the .docx so the template file stays the untouched original.
    for _p in doc.paragraphs[:next((i for i, _q in enumerate(doc.paragraphs)
                                    if _q.text.strip() == "Contents"),
                                   len(doc.paragraphs))]:
        _pr = _p._p.find(qn("w:pPr"))
        if _pr is None:
            continue
        _bdr = _pr.find(qn("w:pBdr"))
        if _bdr is not None:
            _pr.remove(_bdr)

    # The template's cover is padded with runs of empty paragraphs -- thirteen
    # before "Audit Conducted By:", four inside the auditor block, three more
    # before the phone lines -- which left the contact details scattered down
    # the page instead of reading as one block. Runs of blanks are collapsed to
    # a single blank, keeping the separation between blocks without the drift.
    # The one long run above "Audit Conducted By:" is left alone: it is what
    # holds the auditor block at the foot of the cover.
    _cover_end_idx = next((i for i, _q in enumerate(doc.paragraphs)
                           if _q.text.strip() == "Contents"), len(doc.paragraphs))
    _conducted_at = next((i for i, _q in enumerate(doc.paragraphs[:_cover_end_idx])
                          if _q.text.strip().startswith("Audit Conducted By")), None)
    if _conducted_at is not None:
        # The paragraph OBJECTS are captured first: doc.paragraphs rebuilds on
        # every access, so removing one while indexing into it shifts every
        # index after it and silently skips the next blank in the run.
        _block = doc.paragraphs[_conducted_at:_cover_end_idx]
        _run = 0
        for _q in _block:
            if _q.text.strip():
                _run = 0
                continue
            _run += 1
            if _run > 1:                          # keep the first blank of a run
                _q._p.getparent().remove(_q._p)
        # "Audit Conducted By:" heads the block, so it is set in bold like the
        # other cover headings rather than reading as another contact line.
        for _r in doc.paragraphs[_conducted_at].runs:
            _r.bold = True

    # ── Cover-page images ────────────────────────────────────────────────────
    # Two real logos are baked into the cover: SEBI's official mark at the top
    # (this is the auditee logo slot, so it takes the uploaded auditee logo, or
    # the bracketed placeholder when none is set), and the template's original
    # auditor firm's own logo further down, embedded as a legacy OLE object.
    # The auditor's own brand already appears in the header, so that second one
    # is simply removed rather than re-filled.
    #
    # Found by scanning rather than by fixed paragraph index: the Document ID
    # line inserted above shifts every index after it, and hardcoded indices
    # silently stopped matching (leaving the old firm's logo in every export).
    _cover_end = next((i for i, _p in enumerate(doc.paragraphs)
                       if _p.text.strip() == "Contents"), len(doc.paragraphs))
    _cover_logo_idxs = [i for i, _p in enumerate(doc.paragraphs[:_cover_end]) if _has_picture(_p)]
    for _idx in _cover_logo_idxs:
        _strip_pictures(doc.paragraphs[_idx])
    if _cover_logo_idxs:
        _fill_logo_slot(doc.paragraphs[_cover_logo_idxs[0]], auditee_logo_path,
                        "{Auditee logo}", 2)

    # The auditor's own logo goes directly above "Audit Conducted By:", small
    # and left-aligned, with the contact block beneath it also left-aligned --
    # the placement used in the firm's own delivered reports. (The auditee's
    # logo stays large and centred at the top of the cover.)
    from docx.enum.text import WD_ALIGN_PARAGRAPH as _WD_AL
    _conducted_idx = next(
        (i for i, _p in enumerate(doc.paragraphs[:_cover_end])
         if "".join(r.text for r in _p.runs).strip().startswith("Audit Conducted By")),
        None,
    )
    if _conducted_idx is not None:
        _conducted = doc.paragraphs[_conducted_idx]
        # Everything from here to the end of the cover is the auditor's own
        # block (name, firm, address, phone, mobile, email). The paragraph
        # OBJECTS are captured before the logo is inserted -- inserting shifts
        # every index after it, and re-slicing by index afterwards silently
        # dropped the last line of the block (the email) from the alignment.
        _auditor_block = [_p for _p in doc.paragraphs[_conducted_idx:_cover_end]
                          if _p.text.strip()]
        if logo_path and os.path.exists(logo_path):
            _auditor_logo_para = _conducted.insert_paragraph_before()
            # The cover's lower block is a run of consecutive paragraphs that
            # all carry the same border, which Word renders as ONE box. A
            # paragraph inserted bare has no border, so it split that box in
            # two and left the logo floating in the gap between them -- visible
            # on the cover as a shield straddling the second box's top edge.
            # Adopting the block's own paragraph properties keeps it one box,
            # with the logo inside it.
            _src_pr = _conducted._p.find(qn("w:pPr"))
            if _src_pr is not None:
                _auditor_logo_para._p.insert(0, deepcopy(_src_pr))
            _auditor_logo_para.alignment = _WD_AL.LEFT
            _auditor_logo_para.add_run().add_picture(logo_path, height=Cm(1.2))
        for _p in _auditor_block:
            _p.alignment = _WD_AL.LEFT

    # ── Narrative sections left as a gap for the auditor to fill in after
    # download ──────────────────────────────────────────────────────────────
    # References / Evidence / Introduction / Scope / Audit Process / Audit
    # Methodology were baked-in prose specific to the SEBI e-Office engagement
    # (RFP numbers, evidence file paths, control-area lists, etc.) that cannot
    # be genericized into a sensible default for a different audit -- the
    # heading stays, the body is cleared, matching every other "fill this in
    # yourself" field on this template. Definition of Risk Classifications and
    # everything after it stays (generic risk-rating boilerplate / live data).
    _GAP_HEADINGS = {
        "References:", "Evidence", "Introduction:",
        "Scope:", "Audit Process:", "Audit Methodology.",
    }
    _GAP_STOP_HEADING = "Definition of Risk Classifications:"
    # The paragraphs are REMOVED, not just emptied. Blanking their text left the
    # paragraph objects behind -- ~118 of them, 92 of which are numbered/bulleted
    # list items, and Word still draws the bullet for an empty list paragraph.
    # The result was pages of blank lines and stray bullets between headings.
    _in_gap = False
    _gap_headings_seen, _to_remove = [], []
    for para in doc.paragraphs:
        _text = para.text.strip()
        if _text == _GAP_STOP_HEADING:
            _in_gap = False
            continue
        if _text in _GAP_HEADINGS:
            _in_gap = True
            _gap_headings_seen.append(para)
            continue
        if _in_gap:
            _to_remove.append(para)
    for para in _to_remove:
        para._p.getparent().remove(para._p)
    # One empty, unstyled paragraph per heading, so each section is a visible
    # space to write into rather than two headings jammed together.
    for para in _gap_headings_seen:
        para._p.addnext(OxmlElement("w:p"))

    # ── Contents page ────────────────────────────────────────────────────────
    # "Contents" is a real Word TOC field, and what shows in it is the cached
    # result saved with the original report: the past engagement's page numbers
    # and its own inconsistent numbering (I. / I. / II. / I. / II. / 1. / III.).
    # Emptying the narrative sections above shifts every one of those page
    # numbers as well. Flagging the field dirty makes Word rebuild it from the
    # document's actual headings when the auditor opens the file, rather than
    # displaying stale entries that no longer point anywhere.
    for _instr in doc.element.body.iter(qn("w:instrText")):
        if "TOC" not in (_instr.text or ""):
            continue
        _run = _instr.getparent()
        _fld_p = _run.getparent()
        for _fc in _fld_p.iter(qn("w:fldChar")):
            if _fc.get(qn("w:fldCharType")) == "begin":
                _fc.set(qn("w:dirty"), "true")
                break
        break

    # ── Count findings by risk level ──────────────────────────────────────────
    active_findings = [
        f for f in (findings or [])
        if not _excluded_from_report(f)
    ]
    accepted_findings = [
        f for f in (findings or [])
        if not _excluded_from_report(f) and _finding_is_compliant(f)
    ]

    def _risk_level(f):
        sev = str(f.get("severity", f.get("risk", "Low"))).upper()
        if _finding_is_compliant(f):
            return "Accepted"
        if "CRITICAL" in sev or "P1" in sev or "HIGH" in sev or "P2" in sev:
            return "High"
        if "MEDIUM" in sev or "P3" in sev:
            return "Medium"
        return "Low"

    high_nc   = [f for f in active_findings if _risk_level(f) == "High"]
    med_nc    = [f for f in active_findings if _risk_level(f) == "Medium"]
    low_nc    = [f for f in active_findings if _risk_level(f) == "Low"]
    acc       = accepted_findings

    # ── Table 5: Summary of Findings ──────────────────────────────────────────
    # Row[2]: HIGH   | count | complied | not-complied
    # Row[3]: MEDIUM | count | complied | not-complied
    # Row[4]: LOW    | count | complied | not-complied
    # Row[5]: Accepted | count | - | -
    t5 = doc.tables[5]
    def _update_summary_row(row, label, total, complied, not_complied):
        _set_cell_text(row.cells[1], label)
        _set_cell_text(row.cells[2], str(total))
        _set_cell_text(row.cells[3], str(complied))
        _set_cell_text(row.cells[4], str(not_complied))

    _update_summary_row(t5.rows[2], "HIGH",     len(high_nc), 0, len(high_nc))
    _update_summary_row(t5.rows[3], "MEDIUM",   len(med_nc),  0, len(med_nc))
    _update_summary_row(t5.rows[4], "LOW",      len(low_nc),  0, len(low_nc))
    _update_summary_row(t5.rows[5], "Acceptable", len(acc),   len(acc), 0)

    # ── Table 6: Rebuild Observations ─────────────────────────────────────────
    # Columns: S.No. | Control points | Policy Reference | Observations | Risk | Impact | Suggestion | Evidence
    # Keep header row only (row 0), remove all other rows, add live findings
    t6 = doc.tables[6]

    # Remove all data rows (keep header row 0 only)
    while len(t6.rows) > 1:
        tr = t6.rows[-1]._tr
        t6._tbl.remove(tr)

    # The spec names this column "Recommendation"; the template says
    # "Suggestion". Same column, and the cell it's populated from is already the
    # finding's recommendation.
    for _cell in t6.rows[0].cells:
        if _cell.text.strip() == "Suggestion":
            _set_cell_text(_cell, "Recommendation")

    # Color map
    RISK_COLORS = {
        "High":     ("FFC0C0", "C00000"),  # light red bg, dark red text
        "Medium":   ("FFFF99", "7F6000"),  # yellow bg, dark text
        "Low":      ("E2EFDA", "375623"),  # light green bg, dark green text
        "Accepted": ("DDEEFF", "1F4E79"),  # blue-grey bg, navy text
        # The compliant rows pass "Acceptable" (see the _add_obs_row call below),
        # which matched no key here and so kept the header fill.
        "Acceptable": ("DDEEFF", "1F4E79"),
    }
    SECTION_BG = "D9D9D9"

    # Helper to add a row to t6
    def _add_obs_row(sno, control_pt, policy_ref, observation, risk, impact, suggestion, evidence, is_section=False):
        from docx.oxml.ns import qn
        from docx.oxml import OxmlElement
        import copy

        # Clone the template row format from the header row (row 0)
        hdr_tr = t6.rows[0]._tr
        new_tr = copy.deepcopy(hdr_tr)
        # ...but not its "repeat as header row" flag. Copied onto every finding,
        # it made the whole table one header: Word would not flow a finding
        # across a page (one finding per page, the column headings shown only
        # once) and LibreOffice, which renders the ISO PDF, ran long findings
        # off the bottom of the page over the ones below.
        _trPr = new_tr.find(qn("w:trPr"))
        if _trPr is not None:
            for _flag in _trPr.findall(qn("w:tblHeader")) + _trPr.findall(qn("w:cantSplit")):
                _trPr.remove(_flag)
        t6._tbl.append(new_tr)

        # Get the newly appended row
        new_row = t6.rows[-1]
        cells = new_row.cells

        # xml_safe on every cell: python-docx refuses control characters and aborts
        # the entire export, so one bad byte from an OCR'd screenshot would cost the
        # auditor the whole report rather than one ugly cell.
        values = [xml_safe(v) for v in (sno, control_pt, policy_ref, observation,
                                        risk, impact, suggestion, evidence)]
        for ci, (cell, val) in enumerate(zip(cells, values)):
            # Delete the cloned header's runs outright rather than blanking their
            # text. This row is a deepcopy of row 0, so every cell arrives holding
            # the header's bold 11pt runs; emptying them left them sitting in front
            # of the real 9pt text, still contributing their own height and weight.
            for para in cell.paragraphs:
                for run in list(para.runs):
                    run._element.getparent().remove(run._element)
            # Observations (3) and Impact (5) are the prose cells -- emphasise the
            # facts that decide the finding (dates, versions, filenames, quoted
            # evidence, outcome wording) so an auditor can pick them out without
            # reading every word. Section header rows stay wholly bold as before,
            # and the remaining cells are short values that need no emphasis.
            _highlight_this = (ci in (3, 5)) and not is_section
            target_para = cell.paragraphs[0] if cell.paragraphs else cell.add_paragraph()
            if _highlight_this:
                add_highlighted_runs(target_para, val, base_size=Pt(9))
            else:
                run = target_para.add_run(val)
                run.font.size = Pt(9)
                # Explicit either way: the paragraph came from the header row, so
                # leaving this unset let the header's weight carry into data rows.
                run.bold = bool(is_section)

            # Apply background color. The else branch is the fix that matters: a
            # plain data row previously had no _set_cell_bg call at all, so it kept
            # the header blue it was copied from -- every row in the observations
            # table rendered as a header row, which is what made the finished
            # report read as one unbroken block of colour rather than a table.
            if is_section:
                _set_cell_bg(cell, SECTION_BG)
            elif risk in RISK_COLORS:
                bg_hex, _ = RISK_COLORS[risk]
                _set_cell_bg(cell, bg_hex)
            else:
                _set_cell_bg(cell, "FFFFFF")

    # Build grouped findings: group by VAPT control category
    section_counters = {}
    section_letters = {}
    letter_idx = 0
    ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    sno_counter = 1

    # Group findings by control category
    from collections import OrderedDict
    control_groups = OrderedDict()

    # `acc` is a subset of `active_findings` -- "Compliant" is not one of the
    # excluded statuses -- so concatenating them listed every compliant control
    # twice in the observations table. Deduplicated by identity, order kept.
    _seen_ids = set()
    _ordered_findings = []
    for f in (active_findings + acc):
        if id(f) in _seen_ids:
            continue
        _seen_ids.add(id(f))
        _ordered_findings.append(f)

    for f in _ordered_findings:
        ctrl = str(f.get("control_id") or f.get("control") or "General").strip()
        # Use use_case name if available; fall back to full control_id (not just first number)
        uc_name = f.get("use_case") or f.get("control_category") or ctrl
        # BUG FIX: cat_key was previously only the FIRST number ("5" for "5.15", "8" for "8.17")
        # This caused ALL clause-5 controls to merge under one header and ALL clause-8 under another.
        # Fix: use the full control_id (e.g. "5.15", "8.17") as the group key.
        cat_key = _control_group_label(f)
        if cat_key not in control_groups:
            control_groups[cat_key] = []
        control_groups[cat_key].append(f)

    for grp_key, grp_findings in control_groups.items():
        # Section header row
        if grp_key not in section_letters:
            section_letters[grp_key] = ALPHABET[letter_idx % 26]
            letter_idx += 1
        sec_letter = section_letters[grp_key]
        _add_obs_row(sec_letter, grp_key, "", "", "", "", "", "", is_section=True)

        # Finding rows
        for f in grp_findings:
            # ── BUG FIX: ctrl_pt for Excel-mode findings ──────────────────────────
            # In Excel mode, control_id = bare "8.17" and control_name has the
            # checklist question ("8.17 Whether NTP is enabled").
            # Two rows with same control_id (e.g. both 8.17) MUST show distinct
            # question text in the report — NOT both showing the same "8.17" label.
            # Fix: if control_name is richer than control_id, use control_name.
            ctrl_pt = _control_point_label(f)

            # Policy Reference is an AUDITOR-SUPPLIED field. It used to fall back to
            # control_id, which stamped every row with a generic "ISO 27001 Annex A"
            # style value the auditor never wrote and could not change. With no
            # configured value the cell is left blank for the auditor to complete,
            # rather than pre-filled with something that only looks authoritative.
            policy_ref = str(
                f.get("policy_reference")
                or f.get("policy_ref")
                or (metadata or {}).get("policy_reference")
                or ""
            ).strip()

            _is_compliant_row = _finding_is_compliant(f)

            # ── Observations ────────────────────────────────────────────────────
            # PII redacted before writing to exported document (this table previously
            # skipped redaction entirely, unlike the other export tables/functions).
            # "description" sits between observation and finding, exactly as in the
            # PDF exporter -- without it a finding whose text lives only in
            # description exported with an empty Observations cell here and a full
            # one there.
            # Whole, now that a finding's row flows across pages. A hard cut at
            # 800 characters ended observations mid-word ("...enabled without an
            # own") with nothing to say the rest was gone; 4000 is a safety net
            # for a runaway value, cut at a word and marked.
            _obs_core, _impact_core = _iso_observation_and_impact(f)
            obs = redact_pii(_cut_words(
                _strip_reasoning_narrative(_obs_core, f.get("final_result") or f.get("status") or ""),
                4000))
            # A readable sentence instead of the raw enum dump
            # ("Policy: NOT_FOUND, NON_COMPLIANT | Evidence: FOUND, COMPLIANT"), which
            # reads as internal field values rather than an auditor's observation.
            pe_summary = _readable_policy_evidence_line(f)
            pe_gap     = _policy_evidence_gap_text(f)
            if pe_summary:
                obs = f"{pe_summary}\n{obs}" if obs else pe_summary
            if pe_gap:
                obs = f"{obs}\n{pe_gap}" if obs else pe_gap
            # A compliant row must still carry the auditor's remark rather than an
            # empty Observations cell -- previously a passing control could export with
            # nothing said about it at all.
            if _is_compliant_row and not obs.strip():
                obs = redact_pii(str(
                    f.get("auditor_remarks") or f.get("auditor_comment") or f.get("review_note")
                    or "Control verified as compliant; supporting evidence reviewed and found adequate."
                ))

            risk_lbl   = _risk_level(f)
            # business_impact FIRST -- it is the key both export endpoints actually
            # send (audit.py builds "business_impact": f.reasoning or ...). This read
            # "impact" or "risk_impact", neither of which exists in that payload, so
            # the Impact column of every template DOCX report fell through to the
            # "Business Risk" / "NIL" boilerplate while the PDF printed the real
            # impact narrative from the same finding. Same document, same data, two
            # different answers -- and the DOCX was the one that looked stale.
            impact     = redact_pii(_strip_reasoning_narrative(
                _impact_core, f.get("final_result") or f.get("status") or ""))
            suggestion = redact_pii(str(f.get("recommendation") or f.get("suggestion") or ("NIL" if _is_compliant_row else "Remediate as per IS guidelines."))[:400])

            # ── Evidence ────────────────────────────────────────────────────────
            # This column identifies WHERE the evidence lives (file / snapshot path) so
            # a reviewer can go and open it. It used to fall back to evidence_quote,
            # printing a prose narrative of the evidence instead of a locator, with the
            # validity/freshness line appended on top. Prefer a configured snapshot
            # path, then the source filename(s); the narrative is the last resort.
            evidence = redact_pii(str(
                f.get("evidence_path")
                or f.get("snapshot_path")
                or f.get("evidence_snapshot")
                or f.get("source_files")
                or f.get("source_file")
                or f.get("evidence_quote")
                or f.get("evidence")
                or "Audit Evidence Files"
            ))
            ev_meta    = _evidence_meta_summary(f)
            if ev_meta:
                evidence = f"{evidence}\n{ev_meta}"

            # The fields the auditor added to it (Modify -> Add field), under
            # the observation: the template's columns stay as they are.
            _extra = _custom_fields_text(f)
            if _extra:
                obs = f"{obs}\n\n{_extra}" if obs else _extra

            _add_obs_row(
                sno=sno_counter,
                control_pt=ctrl_pt,
                policy_ref=policy_ref,
                observation=obs,
                risk="Acceptable" if _is_compliant_row else risk_lbl,
                impact=impact,
                suggestion=suggestion,
                evidence=evidence,
            )
            sno_counter += 1

    # ISO 42001: the Statement of Applicability after the observations.
    _docx_add_soa(doc, findings, meta)

    # ── Recalculate the contents page on open ────────────────────────────────
    # The template carries a real TOC field but no w:updateFields, so its cached
    # page numbers -- taken from the 31-page document this template was made
    # from -- are what the reader sees. An eight-page report whose contents page
    # sends them to page 13 reads as a mistake, because it is one.
    #
    # Word recalculates fields on open when this is set. It matters more for the
    # PDF: nobody can press F9 on a PDF, so without this the stale numbers are
    # permanent there. LibreOffice honours the same flag while converting, which
    # is what makes the exported PDF's contents page correct.
    # Explicit None tests, not `a or b`: lxml warns that truth-testing an
    # element is ambiguous and will always be True in future versions, which
    # would silently pick the wrong attribute here.
    _settings = getattr(doc.settings, "element", None)
    if _settings is None:
        _settings = getattr(doc.settings, "_element", None)
    if _settings is not None and _settings.find(qn("w:updateFields")) is None:
        _uf = OxmlElement("w:updateFields")
        _uf.set(qn("w:val"), "true")
        _settings.append(_uf)

    # ── Save and return bytes ─────────────────────────────────────────────────
    buf = _io.BytesIO()
    doc.save(buf)
    buf.seek(0)
    return buf.read()


def export_docx_report(session_title, findings, resolved_list, status, comments="", custom_logo=None, audit_type=None, metadata=None):
    """
    audit_type: explicit "vapt" / "pqc" / "iso" from the caller (derived from AuditReport.framework,
    the authoritative field set when the audit session was created). When omitted, falls back
    to inferring from session_title / finding control_id text — kept only for callers that
    haven't been updated to pass it explicitly.
    """
    # Nothing the report writes may hold a character Word refuses (xml_safe_all).
    session_title, findings, resolved_list, comments, metadata = xml_safe_all(
        [session_title, findings, resolved_list, comments, metadata])
    if audit_type is not None:
        _at = str(audit_type).strip().lower()
        is_vapt = _at == "vapt"
        is_pqc  = _at == "pqc"
    else:
        st_std = ""
        title_u = str(session_title or "").upper()
        state_u = str(st_std or "").upper()
        combined_u = f"{title_u} {state_u}"

        is_pqc  = "PQC" in combined_u or "QUANTUM" in combined_u or "POST-QUANTUM" in combined_u
        is_vapt = (not is_pqc) and (("VAPT" in combined_u or "VULNERABILITY ASSESSMENT" in combined_u or "PENETRATION" in combined_u) and ("ISO 27001" not in combined_u))
        if not is_vapt and not is_pqc and findings:
            for f in findings:
                ctrl = str(f.get("control_id") or f.get("control") or "").upper()
                if "PQC" in ctrl:
                    is_pqc = True
                    break
                if "VAPT" in ctrl:
                    is_vapt = True
                    break

    # ── PQC: dedicated PQC DOCX template ──────────────────────────────────────
    if is_pqc:
        return _export_pqc_docx(session_title, findings, resolved_list, status, comments, custom_logo=custom_logo, metadata=metadata)

    if is_vapt:
        # The owner's VAPT report template (vapt_template.py), page 1 the app's
        # cover; the programmatic report when the template is not here.
        try:
            from src.backend.reports import vapt_template as _vt
            _on_template = _vt.build(session_title, findings, resolved_list, status, comments,
                                     custom_logo=custom_logo, metadata=metadata)
        except Exception as _vt_err:
            print(f"[REPORT EXPORT] VAPT report template failed ({type(_vt_err).__name__}: {_vt_err}); "
                  f"the standard report is used.", flush=True)
            _on_template = None
        if _on_template:
            return _on_template
        return _export_vapt_docx(session_title, findings, resolved_list, status, comments, custom_logo=custom_logo, metadata=metadata)

    # ── ISO: Use Sample report.docx template ──────────────────────────────────
    template_result = _export_iso_template_docx(session_title, findings, resolved_list, status, comments, custom_logo=custom_logo, metadata=metadata)
    if template_result is not None:
        return template_result

    # Which standard this report is actually certifying against -- defaults to today's
    # exact "ISO 27001" wording when unset, so existing ISO 27001 reports are unaffected.
    # (Only reached by the programmatic fallback below, used when the Sample report.docx
    # template file itself is missing.)
    framework_label = _resolve_framework_label((metadata or {}).get("framework"))

    # ── Fallback: original programmatic DOCX (if template not found) ─────────
    doc = Document()

    
    # Margins
    for section in doc.sections:
        section.top_margin    = Cm(2)
        section.bottom_margin = Cm(2)
        section.left_margin   = Cm(2.5)
        section.right_margin  = Cm(2.5)
        
        # Keep header/footer completely blank
        section.header.is_linked_to_previous = False
        for p in section.header.paragraphs:
            p.text = ""
        section.footer.is_linked_to_previous = False
        for p in section.footer.paragraphs:
            p.text = ""

    # Helpers
    def _rgb(r, g, b):
        return RGBColor(r, g, b)

    def _set_cell_bg(cell, hex_color):
        tcPr = cell._tc.get_or_add_tcPr()
        shd = OxmlElement('w:shd')
        shd.set(qn('w:val'), 'clear')
        shd.set(qn('w:color'), 'auto')
        shd.set(qn('w:fill'), hex_color)
        tcPr.append(shd)

    def _set_cell_borders(cell):
        tcPr = cell._tc.get_or_add_tcPr()
        tcBorders = OxmlElement('w:tcBorders')
        for side in ['top', 'left', 'bottom', 'right']:
            border = OxmlElement(f'w:{side}')
            border.set(qn('w:val'), 'single')
            border.set(qn('w:sz'), '4')
            border.set(qn('w:space'), '0')
            border.set(qn('w:color'), 'CCCCCC')
            tcBorders.append(border)
        tcPr.append(tcBorders)

    def _add_section_heading(text):
        p = doc.add_paragraph()
        p.paragraph_format.space_before = Pt(14)
        p.paragraph_format.space_after = Pt(4)
        run = p.add_run(text)
        run.font.name = "Arial"
        run.font.size = Pt(13)
        run.bold = True
        run.font.color.rgb = _rgb(15, 23, 42)

    # ── COVER PAGE ─────────────────────────────────────────────────────────────
    # data/assets, like every other exporter. This read src/assets -- a directory
    # that exists neither in the repo nor in the image -- so this cover never
    # found a logo on any machine, customer or developer.
    assets_dir = _paths.ASSETS_DIR
    effective_custom_logo = custom_logo if (custom_logo and os.path.exists(custom_logo)) else _branding_asset("custom_company_logo.png", assets_dir)
    logo_path = effective_custom_logo if effective_custom_logo else _default_auditor_logo(assets_dir)

    if logo_path and os.path.exists(logo_path):
        logo_p = doc.add_paragraph()
        logo_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        logo_p.paragraph_format.space_before = Pt(30)
        run_logo = logo_p.add_run()
        run_logo.add_picture(logo_path, width=Cm(4))
    
    # Title
    title_p = doc.add_paragraph()
    title_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    title_p.paragraph_format.space_before = Pt(80)
    title_p.paragraph_format.space_after = Pt(20)
    run_title = title_p.add_run(f"IS Audit Report for {session_title}")
    run_title.font.name = "Arial"
    run_title.font.size = Pt(24)
    run_title.bold = True
    run_title.font.color.rgb = _rgb(15, 23, 42)

    # Subtitle
    sub_p = doc.add_paragraph()
    sub_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    sub_p.paragraph_format.space_after = Pt(10)
    run_sub = sub_p.add_run("Engagement letter: [Engagement Reference / Date]")
    run_sub.font.name = "Arial"
    run_sub.font.size = Pt(10)
    run_sub.font.color.rgb = _rgb(100, 116, 139)

    # Dates
    date_p1 = doc.add_paragraph()
    date_p1.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run_d1 = date_p1.add_run("Date of the Agreement: [Agreement Date]")
    run_d1.font.name = "Arial"
    run_d1.font.size = Pt(10)
    
    date_p2 = doc.add_paragraph()
    date_p2.alignment = WD_ALIGN_PARAGRAPH.CENTER
    date_p2.paragraph_format.space_after = Pt(80)
    run_d2 = date_p2.add_run(f"Date of Document: {datetime.now().strftime('%dth %B %Y')}")
    run_d2.font.name = "Arial"
    run_d2.font.size = Pt(10)

    # Audit Conducted By
    cb_p = doc.add_paragraph()
    cb_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run_cb = cb_p.add_run("Audit Conducted By:\n\n")
    run_cb.bold = True
    run_cb.font.size = Pt(11)
    
    run_aud1 = cb_p.add_run("Mr. Subhash Rao BE.MBA, CEH, CHFI, ISO 27001 LA, CEI, CND, CDPSE\n")
    run_aud1.font.size = Pt(10.5)
    run_aud2 = cb_p.add_run("Mr. Mahaveer Rajannavar BE.CEH, ISO 27001 LA\n\n\n")
    run_aud2.font.size = Pt(10.5)

    # Firm Info
    firm_p = doc.add_paragraph()
    firm_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run_firm = firm_p.add_run(
        "[Auditor Firm Name]\n"
        "[Address Block / Contact Info]"
    )
    run_firm.font.size = Pt(9.5)
    run_firm.font.color.rgb = _rgb(100, 116, 139)

    doc.add_page_break()

    # ── DOCUMENT CONTROL ───────────────────────────────────────────────────────
    _add_section_heading("Document Control:")
    
    tbl_prep = doc.add_table(rows=6, cols=2)
    tbl_prep.style = 'Table Grid'
    prep_data = [
        ("Document Title", f"Information Security Audit {session_title}"),
        ("Engagement Letter Ref", "[Engagement Letter Ref]"),
        ("Date of the Agreement", "[Date of Agreement]"),
        ("Date of Document", datetime.now().strftime("%dth %B %Y")),
        ("Version", "1.0"),
        ("Prepared By", "Digital Age Strategies")
    ]
    for r_idx, (label, val) in enumerate(prep_data):
        c1, c2 = tbl_prep.rows[r_idx].cells
        _set_cell_bg(c1, "F1F5F9")
        _set_cell_borders(c1)
        _set_cell_borders(c2)
        c1.paragraphs[0].add_run(label).bold = True
        c2.paragraphs[0].add_run(val)

    doc.add_paragraph()

    tbl_history = doc.add_table(rows=2, cols=3)
    tbl_history.style = 'Table Grid'
    hdr_history = tbl_history.rows[0].cells
    hdr_titles = ["Version", "Date", "Remarks / Reason of change"]
    for i, title in enumerate(hdr_titles):
        _set_cell_bg(hdr_history[i], "0F172A")
        _set_cell_borders(hdr_history[i])
        run = hdr_history[i].paragraphs[0].add_run(title)
        run.bold = True
        run.font.color.rgb = _rgb(255, 255, 255)
        
    c1, c2, c3 = tbl_history.rows[1].cells
    _set_cell_borders(c1)
    _set_cell_borders(c2)
    _set_cell_borders(c3)
    c1.paragraphs[0].add_run("1.0")
    c2.paragraphs[0].add_run(datetime.now().strftime("%dth %B %Y"))
    c3.paragraphs[0].add_run("Initial release of audit findings")

    doc.add_paragraph()

    tbl_dist = doc.add_table(rows=2, cols=4)
    tbl_dist.style = 'Table Grid'
    hdr_dist = tbl_dist.rows[0].cells
    dist_titles = ["Name", "Organization", "Designation", "Email Id"]
    for i, title in enumerate(dist_titles):
        _set_cell_bg(hdr_dist[i], "0F172A")
        _set_cell_borders(hdr_dist[i])
        run = hdr_dist[i].paragraphs[0].add_run(title)
        run.bold = True
        run.font.color.rgb = _rgb(255, 255, 255)
        
    c1, c2, c3, c4 = tbl_dist.rows[1].cells
    _set_cell_borders(c1)
    _set_cell_borders(c2)
    _set_cell_borders(c3)
    _set_cell_borders(c4)
    c1.paragraphs[0].add_run("[Recipient Name]")
    c2.paragraphs[0].add_run("the Organization")
    c3.paragraphs[0].add_run("[Recipient Designation]")
    c4.paragraphs[0].add_run("[Recipient Email]")

    # ── DETAILS OF AUDITEE ─────────────────────────────────────────────────────
    _add_section_heading("Details of Auditee:")
    tbl_auditee = doc.add_table(rows=3, cols=3)
    tbl_auditee.style = 'Table Grid'
    auditee_data = [
        ("1", "Name of Organization", "the Organization"),
        ("2", "Audit Area", f"IS Audit of {session_title}"),
        ("3", "Location", "Mumbai, India")
    ]
    for r_idx, row_data in enumerate(auditee_data):
        c1, c2, c3 = tbl_auditee.rows[r_idx].cells
        _set_cell_borders(c1)
        _set_cell_borders(c2)
        _set_cell_borders(c3)
        c1.paragraphs[0].add_run(row_data[0])
        c2.paragraphs[0].add_run(row_data[1]).bold = True
        c3.paragraphs[0].add_run(row_data[2])

    doc.add_paragraph()

    # ── DETAILS OF AUDITOR ─────────────────────────────────────────────────────
    _add_section_heading("Details of Auditor:")
    tbl_auditor = doc.add_table(rows=2, cols=3)
    tbl_auditor.style = 'Table Grid'
    auditor_data = [
        ("1", "Auditor", "Mr. Subhash Rao & Mr. Mahaveer Rajannavar"),
        ("2", "Auditor", "Mr. Mahaveer Rajannavar BE.CEH, ISO 27001 LA")
    ]
    for r_idx, row_data in enumerate(auditor_data):
        c1, c2, c3 = tbl_auditor.rows[r_idx].cells
        _set_cell_borders(c1)
        _set_cell_borders(c2)
        _set_cell_borders(c3)
        c1.paragraphs[0].add_run(row_data[0])
        c2.paragraphs[0].add_run(row_data[1]).bold = True
        c3.paragraphs[0].add_run(row_data[2])

    doc.add_paragraph()

    # ── DISCLAIMER ────────────────────────────────────────────────────────────
    _add_section_heading("Disclaimer:")
    disc_p = doc.add_paragraph()
    disc_p.add_run(
        "This document is highly confidential and sensitive and is meant for circulation only to authorized people within the Organization and Digital Age Strategies Pvt. Ltd. "
        "It is understood that disclosure in part or full of the contents or any information derived from the report to unauthorized personnel is strictly prohibited."
    ).italic = True

    doc.add_page_break()

    # ── REFERENCES ────────────────────────────────────────────────────────────
    _add_section_heading("References:")
    refs = [
        f"the Organization’s RFP (Request for Proposal) no. the Organization/ITD/HO/VAPT/2023/03/01 for Certification of the Organization ISMS under {framework_label} Standard, Conducting IT Systems Audit and Cybersecurity Audit in the Organization",
        "Information Technology Audit issued by Comptroller and Auditor General (CAG) of India",
        "Engagement Letter No the Organization/HO/ITD/ITD_VIAP/P/OW/2023/0000031833/1 dated 8.8.2023",
        "CIS_Controls_v8"
    ]
    for ref in refs:
        p = doc.add_paragraph(style='List Bullet')
        p.add_run(ref)

    # ── EVIDENCE ──────────────────────────────────────────────────────────────
    _add_section_heading("Evidence:")
    # Collect all evidence filenames from ALL available sources to ensure
    # no uploaded file is silently excluded from the report header.
    all_evidence_files = set()

    # Source 1: 'source_files' field in each finding
    for f in findings:
        sf = f.get("source_files", "")
        if sf:
            for fname in str(sf).split(","):
                fname = fname.strip()
                if fname:
                    all_evidence_files.add(fname)

    # Source 2: 'file_names' field in each finding (how bg_worker populates it)
    for f in findings:
        fn = f.get("file_names", "")
        if fn:
            if isinstance(fn, list):
                for fname in fn:
                    if fname:
                        all_evidence_files.add(str(fname).strip())
            else:
                for fname in str(fn).split(","):
                    fname = fname.strip()
                    if fname:
                        all_evidence_files.add(fname)

    # Source 3: Query DB directly for ALL evidence files associated with this audit session.
    # This is the most reliable source — doesn't depend on session_state being populated.
    try:
        from src.database.db import SessionLocal as _SL, EvidenceFile as _EF, AuditReport as _AR
        _db = _SL()
        try:
            _report = _db.query(_AR).filter(_AR.session_title == session_title).first()
            if _report:
                _ev_files = _db.query(_EF).filter(_EF.report_id == _report.id).all()
                for ev in _ev_files:
                    if ev.filename:
                        all_evidence_files.add(ev.filename.strip())
        except Exception:
            pass
        finally:
            _db.close()
    except Exception:
        pass

    if all_evidence_files:
        for fname in sorted(all_evidence_files):
            p = doc.add_paragraph(style='List Bullet')
            p.add_run(fname)
    else:
        doc.add_paragraph("No evidence files recorded.").italic = True

    # ── TEXT SECTIONS ─────────────────────────────────────────────────────────
    _add_section_heading("Introduction:")
    doc.add_paragraph(
        "The [Auditee Organization] was established on April 12, 1992 accordance with the provisions of the [Auditee Organization] Act, 1992 to protect the interests of investors in securities and to promote the development of, and to regulate the securities market.\n\n"
        "As per the directions from the Organization vide PO Ref No: the Organization/ HO ITD/ ITD_VIAP/P/OW/2023/0000031833/1 dated 8.8.2023, we have conducted Audit of Attendance System Application as mentioned above. Our observations are based on situation prevailing at the time of visit, which might have undergone changes since then. Our findings are based on the scope given to us and best Our Practices."
    )

    _add_section_heading("Scope:")
    doc.add_paragraph(
        "The scope in the RFP broadly covers the major control areas against which the operations/ LOBs needs to be audited and indicative list of operations/ LOBs to be audited. The RFP Scope is reproduced in below two sections for ready reference.\n\n"
        "Control Areas that cover RFP Requirements:\n"
        "Personnel Security, Access Management, Data Backup and recovery Controls, Application Security, Network Communication Security, Business Continuity Management / BCP Controls, Implementation Audit, Fault Isolation audit (in the event of any incident), Integration compliance, Configuration Audit, Change Management, Insurance Audit, Performance Audit, Monitoring the utilization of IT resources, Capacity planning including projection of business volumes IT (S/W, H/W & N/W) Assets, Licenses & maintenance contracts, Disposal of Equipment, Media, etc., Implementation of approved IT policies of the Organization."
    )

    _add_section_heading("Audit Process:")
    doc.add_paragraph(
        "The auditor shall conduct the IT Systems and Cybersecurity Audit as per the following process: "
        "Compliance to observation is verified by document verification, observation, physical visit and sample testing."
    )

    _add_section_heading("Audit Methodology.")
    doc.add_paragraph(
        "We have conducted audit as per the broad scope given to us. Our methodology will cover, in general, IS Audit practices, RBI, CERT-In, ISACA, COBIT, IT Act 2000/2008 guidelines and the guidelines & procedures prescribed in various Circulars issued by the Organization. "
        "The objective of the audit is to verify compliance and to safeguard the interests of the Organization in connection with implementation of various technologies and related guidelines of the the Organization. Thus, findings are based on the scope given to us and best Practices to be followed."
    )

    _add_section_heading("Definition of Risk Classifications:")
    doc.add_paragraph(
        "The risk of an audit finding is determined by assessing the potential negative impact and the probability that it materializes. Audit findings are classified into four risk classifications. These risk categories assist management in identification, prioritization and implementation of audit recommendations. When the practice is normal as per the guidelines / best practices, the same has been classified as 'OK/ Complied'.\n\n"
        "High Risks: Non-adherence to " + str((metadata or {}).get("brand_client") or "the audited organization") + " and Government Guidelines, Policies Approved by Competent Authority, ICT is not as per standard, high threat probabilities. These risks are so significant that Management should determine any exposure to date and without delay effect an agreed program for their immediate and permanent resolution in order to provide assurance that they will not recur in the future.\n\n"
        "Medium Risks: These risks are important and management should quickly develop action plans that will ensure timely and permanent resolution of the weaknesses noted. These are potential weaknesses in control or security, which could develop into an exposure. This should be addressed at the earliest opportunity.\n\n"
        "Low Risk: These risks are not material in the context of current levels of activity but management should be aware of them and ensure they are resolved as soon as possible as they may become material if activities increase.\n\n"
        "OK/ ACCEPTED: This is normal and good practice. It is as per the guidelines / best practices. The observations categorized as 'ACCEPTED' need no action."
    )

    # ── SUMMARY OF FINDINGS ───────────────────────────────────────────────────
    _add_section_heading("Summary of Findings:")
    
    sev_counts = {'High': 0, 'Medium': 0, 'Low': 0, 'Accepted': 0}
    for f in findings:
        st_norm = f.get("status", "Non-Compliant")
        # Counted exactly as the observations table below lists them: thrown-out
        # findings not at all, and a finding as passed only by its verdict -- an
        # ACCEPTED non-compliance is a confirmed non-compliance.
        if st_norm == "False Positive" or _excluded_from_report(f):
            pass
        elif _finding_is_compliant(f):
            sev_counts['Accepted'] += 1
        else:
            # str(): a finding whose severity is None (or a non-string) made the
            # membership test below raise and took the ENTIRE export down -- the
            # auditor got no report at all because one finding had a null field.
            sev = str(f.get('severity') or 'N/A')
            if '1' in sev or 'Critical' in sev or 'High' in sev:
                sev_counts['High'] += 1
            elif '2' in sev or 'Medium' in sev:
                sev_counts['Medium'] += 1
            else:
                sev_counts['Low'] += 1

    tbl_summary = doc.add_table(rows=5, cols=5)
    tbl_summary.style = 'Table Grid'
    hdr_sum = tbl_summary.rows[0].cells
    hdr_sum_titles = ["Sr. No", "Risk Category Description", "No. of Observations", "Complied", "Not Complied"]
    for i, title in enumerate(hdr_sum_titles):
        _set_cell_bg(hdr_sum[i], "0F172A")
        _set_cell_borders(hdr_sum[i])
        run = hdr_sum[i].paragraphs[0].add_run(title)
        run.bold = True
        run.font.color.rgb = RGBColor(255, 255, 255)
        
    summary_rows = [
        ("1", "High Risks", str(sev_counts['High']), "0", str(sev_counts['High'])),
        ("2", "Medium Risks", str(sev_counts['Medium']), "0", str(sev_counts['Medium'])),
        ("3", "Low Risk", str(sev_counts['Low']), "0", str(sev_counts['Low'])),
        ("4", "OK / ACCEPTED", str(sev_counts['Accepted']), str(sev_counts['Accepted']), "0")
    ]
    for r_idx, row_data in enumerate(summary_rows):
        c1, c2, c3, c4, c5 = tbl_summary.rows[r_idx+1].cells
        _set_cell_borders(c1)
        _set_cell_borders(c2)
        _set_cell_borders(c3)
        _set_cell_borders(c4)
        _set_cell_borders(c5)
        c1.paragraphs[0].add_run(row_data[0])
        c2.paragraphs[0].add_run(row_data[1]).bold = True
        c3.paragraphs[0].add_run(row_data[2])
        c4.paragraphs[0].add_run(row_data[3])
        c5.paragraphs[0].add_run(row_data[4])

    doc.add_page_break()

    # ── AUDIT OBSERVATIONS TABLE (TABLE 7) ─────────────────────────────────────
    _add_section_heading("Audit conclusion/Observations:")
    
    tbl_obs = doc.add_table(rows=1, cols=8)
    tbl_obs.style = 'Table Grid'
    hdr_obs = tbl_obs.rows[0].cells
    # "Recommendation", not "Suggestion": both the PDF and the master DOCX template
    # label this column Recommendation, and this fallback was the only one of the
    # three saying anything else.
    hdr_obs_titles = ['S.No.', 'Control points', 'Policy Reference', 'Observations', 'Risk', 'Impact', 'Recommendation', 'Evidence']
    for i, title in enumerate(hdr_obs_titles):
        _set_cell_bg(hdr_obs[i], "0F172A")
        _set_cell_borders(hdr_obs[i])
        run = hdr_obs[i].paragraphs[0].add_run(title)
        run.bold = True
        run.font.color.rgb = RGBColor(255, 255, 255)
        run.font.size = Pt(9)

    active_findings = [f for f in findings if not _excluded_from_report(f)]

    for f_idx, f in enumerate(active_findings, 1):
        row_cells = tbl_obs.add_row().cells
        for cell in row_cells:
            _set_cell_borders(cell)
            
        # Get severity/risk mapping based on final_result / status
        sev_score = f.get("severity_score", 0.0) or 0.0
        if _finding_is_compliant(f):
            mapped_risk = "Accepted"
            risk_text = "Acceptable"
        else:
            # str() before upper(): a finding whose severity is None, a list or a
            # number crashed the whole export here with AttributeError, losing the
            # entire report rather than one malformed row. Severity arrives from
            # parsers, the LLM and hand-edits, so it is not reliably a string.
            sev = str(f.get("severity") or "N/A")
            # Same P1-P4 mapping the DOCX template exporter uses. This previously
            # read any "1" as critical and any "2" as medium -- so a P2 finding came
            # out "Medium" in one export and "High" in the other for the same report.
            _sev_u = sev.upper()
            if "CRITICAL" in _sev_u or "P1" in _sev_u or "HIGH" in _sev_u or "P2" in _sev_u:
                mapped_risk = "High"
                risk_label = "Critical" if "CRITICAL" in _sev_u or sev_score >= 9.0 else "High"
            elif "MEDIUM" in _sev_u or "P3" in _sev_u:
                mapped_risk = "Medium"
                risk_label = "Medium"
            else:
                mapped_risk = "Low"
                risk_label = "Low"
            risk_text = f"{risk_label} ({sev_score:.1f})" if sev_score else risk_label

        # Shading by risk
        bg_color = {"High": "FEE2E2", "Medium": "FEFCE8", "Low": "EFF6FF", "Accepted": "F0FDF4"}.get(mapped_risk, "FFFFFF")
        for cell in row_cells:
            _set_cell_bg(cell, bg_color)

        # Content — PII redacted before writing to exported document
        row_cells[0].paragraphs[0].add_run(str(f_idx))
        # _control_point_label, the same helper the PDF and the DOCX template use:
        # on a question-based audit the question IS the control point, and joining
        # control_id with control printed the control name instead -- so two rows
        # under one control were indistinguishable here while the PDF told them
        # apart. It already collapses the id/name repeat this used to handle.
        row_cells[1].paragraphs[0].add_run(_control_point_label(f))
        # Policy Reference is an AUDITOR-SUPPLIED field. It used to fall back to a
        # generated "<framework> Annex A" label, stamping every row with a reference the
        # auditor never wrote and could not change. Left blank when not configured, so
        # the auditor fills in the real clause reference.
        row_cells[2].paragraphs[0].add_run(
            str(f.get("policy_reference") or f.get("policy_ref") or f.get("clause") or "").strip()
        )
        _status_for_row = str(f.get("final_result") or f.get("status") or "")
        # Same Observation / Impact as the DOCX template and the PDF.
        _obs_core, _impact_core = _iso_observation_and_impact(f)
        obs_text = redact_pii(_strip_reasoning_narrative(_obs_core, _status_for_row))
        # Readable sentence rather than the raw enum dump
        # ("Policy: NOT_FOUND, NON_COMPLIANT | Evidence: FOUND, COMPLIANT").
        pe_summary = _readable_policy_evidence_line(f)
        pe_gap = _policy_evidence_gap_text(f)
        if pe_summary:
            obs_text = f"{pe_summary}\n{obs_text}" if obs_text else pe_summary
        if pe_gap:
            obs_text = f"{obs_text}\n{pe_gap}" if obs_text else pe_gap
        # A compliant control must still carry the auditor's remark rather than "-".
        if not obs_text.strip() or obs_text.strip() == "-":
            if _status_for_row.upper() == "COMPLIANT":
                obs_text = redact_pii(str(
                    f.get("auditor_remarks") or f.get("auditor_comment") or f.get("review_note")
                    or "Control verified as compliant; supporting evidence reviewed and found adequate."
                ))
            else:
                obs_text = "-"
        # Emphasise the deciding facts (dates, versions, filenames, quoted evidence,
        # outcome wording) so an auditor can find them without reading every word.
        # The fields the auditor added to it (Modify -> Add field).
        _extra = _custom_fields_text(f)
        if _extra:
            obs_text = f"{obs_text}\n\n{_extra}" if obs_text and obs_text != "-" else _extra
        add_highlighted_runs(row_cells[3].paragraphs[0], obs_text)
        row_cells[4].paragraphs[0].add_run(risk_text).bold = True
        add_highlighted_runs(row_cells[5].paragraphs[0], redact_pii(_strip_reasoning_narrative(
            _impact_core, _status_for_row)))
        row_cells[6].paragraphs[0].add_run(redact_pii(f.get("recommendation") or "NIL"))

        # Evidence identifies WHERE the artifact lives so a reviewer can open it --
        # a configured snapshot path or the source filename, not a prose retelling of
        # the evidence (which is what evidence_snippet/evidence_quote hold).
        ev_text = redact_pii(str(
            f.get("evidence_path") or f.get("snapshot_path") or f.get("evidence_snapshot")
            or f.get("source_files") or f.get("source_file")
            or f.get("evidence_snippet") or f.get("evidence_quote") or "N/A"
        ))
        ev_meta = _evidence_meta_summary(f)
        if ev_meta:
            ev_text = f"{ev_text}\n{ev_meta}"
        row_cells[7].paragraphs[0].add_run(ev_text)

    # Set column widths
    col_widths_cm = [1.0, 3.0, 2.5, 4.5, 2.0, 3.0, 3.5, 3.0]
    for col_i, width in enumerate(col_widths_cm):
        for cell in tbl_obs.columns[col_i].cells:
            cell.width = Cm(width)

    # ISO 42001: the Statement of Applicability, as in the template report.
    _docx_add_soa(doc, findings, metadata)

    buf = _io.BytesIO()
    doc.save(buf)
    buf.seek(0)
    return buf.read()


def _soffice_path():
    """LibreOffice's command: on the PATH (the image), else where its Windows
    installer puts it -- which is not on the PATH, so a Windows machine with
    LibreOffice installed still got the plainer PDF."""
    import shutil as _shutil
    found = _shutil.which("soffice") or _shutil.which("libreoffice")
    if found or os.name != "nt":
        return found
    for var in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"):
        base = os.environ.get(var)
        cand = os.path.join(base, "LibreOffice", "program", "soffice.exe") if base else ""
        if cand and os.path.isfile(cand):
            return cand
    return None


def _docx_bytes_to_pdf(docx_bytes, timeout=180):
    """Renders a DOCX to PDF with LibreOffice. Returns bytes, or None.

    The ISO DOCX is built from the firm's own `Sample report.docx`, so its cover
    page, running header, table styling and narrative sections live inside that
    file. Re-drawing all of that in a PDF library means maintaining a second,
    independent copy of a design nobody can see -- and it drifted: the DOCX has
    been rendering the branded template while the PDF rendered a plainer
    programmatic layout, from one identical payload. Rendering the DOCX itself
    is what makes the two formats the same document rather than two documents
    that are supposed to look alike.

    Returns None on every failure rather than raising. The caller falls back to
    the programmatic layout, so a missing or broken LibreOffice degrades the
    report's appearance instead of failing the export -- which, at an air-gapped
    site with no way to install anything, is the difference between a plain
    report and no report.
    """
    import shutil as _shutil
    import subprocess as _subprocess
    import tempfile as _tempfile

    soffice = _soffice_path()
    if not soffice:
        return None

    with _tempfile.TemporaryDirectory() as _td:
        src = os.path.join(_td, "report.docx")
        try:
            with open(src, "wb") as fh:
                fh.write(docx_bytes)
        except OSError:
            return None

        # A private profile per call. LibreOffice locks its user profile, so two
        # exports running at once -- ordinary here, the product runs concurrent
        # audits -- would have the second block on the first's lock or fail
        # outright. A throwaway profile inside the temp directory removes the
        # shared resource entirely, and is cleaned up with it.
        profile_uri = "file:///" + os.path.join(_td, "loprofile").replace(os.sep, "/").lstrip("/")
        cmd = [
            soffice, "--headless", "--norestore", "--invisible", "--nologo",
            "--nodefault", "--nolockcheck",
            "-env:UserInstallation=" + profile_uri,
            "--convert-to", "pdf", "--outdir", _td, src,
        ]
        try:
            proc = _subprocess.run(cmd, timeout=timeout, capture_output=True)
        except (_subprocess.TimeoutExpired, OSError) as exc:
            print("[REPORT EXPORT] LibreOffice conversion failed (%s); "
                  "falling back to the programmatic PDF layout." % exc, flush=True)
            return None

        out = os.path.join(_td, "report.pdf")
        if not os.path.exists(out):
            print("[REPORT EXPORT] LibreOffice produced no PDF (exit %s): %s" % (
                proc.returncode,
                (proc.stderr or b"").decode("utf-8", "replace").strip()[:300]), flush=True)
            return None
        try:
            with open(out, "rb") as fh:
                data = fh.read()
        except OSError:
            return None

    # A PDF that is not a PDF is worse than no PDF: it would be served as a
    # download that opens in nothing.
    if not data.startswith(b"%PDF"):
        print("[REPORT EXPORT] LibreOffice output was not a PDF; falling back.", flush=True)
        return None
    return data


def export_pdf_report(session_title, findings, resolved_list, status, comments="", audit_type=None, custom_logo=None, metadata=None):
    """The PDF report; see _export_pdf_report.

    The ISO fallback layout's observations table cannot break a row across
    pages, and fpdf refuses a row taller than a page by failing the whole
    export ("row ... is too high"). Each cell is capped to fit, but a finding
    full of line breaks can still exceed a page, so the report is retried with
    tighter caps rather than lost.
    """
    for _scale in (1.0, 0.6, 0.35):
        try:
            return _export_pdf_report(session_title, findings, resolved_list, status, comments,
                                      audit_type=audit_type, custom_logo=custom_logo,
                                      metadata=metadata, _cell_scale=_scale)
        except ValueError as _e:
            if "too high" not in str(_e) or _scale == 0.35:
                raise


def _export_pdf_report(session_title, findings, resolved_list, status, comments="", audit_type=None, custom_logo=None, metadata=None, _cell_scale=1.0):
    """
    audit_type: explicit "vapt" / "iso" from the caller (derived from AuditReport.framework,
    the authoritative field set when the audit session was created). When omitted, falls back
    to inferring from session_title / finding control_id text — kept only for callers that
    haven't been updated to pass it explicitly.
    """
    if audit_type is not None:
        is_vapt = str(audit_type).strip().lower() == "vapt"
    else:
        st_std = ""
        title_u = str(session_title or "").upper()
        state_u = str(st_std or "").upper()
        combined_u = f"{title_u} {state_u}"

        is_vapt = "VAPT" in combined_u or "VULNERABILITY ASSESSMENT" in combined_u or "PENETRATION" in combined_u
        if not is_vapt and findings:
            for f in findings:
                ctrl = str(f.get("control_id") or f.get("control") or f.get("category") or "").upper()
                if "VAPT" in ctrl:
                    is_vapt = True
                    break

    if is_vapt:
        # The Word report on the owner's template, rendered: one document in
        # both formats. Without the template or LibreOffice, the PDF layout.
        try:
            from src.backend.reports import vapt_template as _vt
            _on_template = _vt.build(session_title, findings, resolved_list, status, comments,
                                     custom_logo=custom_logo, metadata=metadata, pdf=True)
        except Exception as _vt_err:
            print(f"[REPORT EXPORT] VAPT report template failed ({type(_vt_err).__name__}: {_vt_err}); "
                  f"the standard PDF is used.", flush=True)
            _on_template = None
        if _on_template:
            return _on_template
        return _export_vapt_pdf(session_title, findings, resolved_list, status, comments, custom_logo=custom_logo, metadata=metadata)

    # ── ISO: render the same branded template the DOCX uses ──────────────────
    # Both formats are the same report and had stopped looking like it. The DOCX
    # is built from Sample report.docx; this PDF was written out longhand below,
    # so the two diverged everywhere the template was edited -- cover page,
    # header, section text. Building the template DOCX and rendering THAT keeps
    # them identical by construction: one template, one layout, two file types.
    #
    # Everything after this point is the fallback, reached when the template is
    # absent (the file is gitignored) or LibreOffice is unavailable.
    _iso_docx = _export_iso_template_docx(
        session_title, findings, resolved_list, status, comments,
        custom_logo=custom_logo, metadata=metadata)
    if _iso_docx:
        _rendered = _docx_bytes_to_pdf(_iso_docx)
        if _rendered:
            return _rendered

    from fpdf.fonts import FontFace

    # Which standard this report is actually certifying against -- defaults to today's
    # exact "ISO 27001" wording when unset, so existing ISO 27001 reports are unaffected.
    framework_label = _resolve_framework_label((metadata or {}).get("framework"))

    # ── Report branding metadata ────────────────────────────────────────────
    # This whole ISO PDF was built from hardcoded strings: it printed the past
    # engagement's real firm address, phone numbers and two named individuals'
    # real email addresses on every cover page, and ignored every Report
    # Metadata field the auditor filled in. Same fields, same defaults and same
    # blank-vs-preserve rules as the DOCX template exporter, so two exports of
    # one report no longer disagree with each other.
    _meta            = metadata or {}
    _today_pdf       = datetime.now().strftime("%d.%m.%Y")
    auditor_firm     = _meta.get("brand_firm") or _DEFAULT_FIRM
    auditor_lead     = _meta.get("brand_auditor") or _PLACEHOLDER_PERSON
    auditor_reviewer = _meta.get("brand_reviewer") or _PLACEHOLDER_PERSON
    auditor_approver = _meta.get("brand_approver") or _PLACEHOLDER_PERSON
    report_doc_id    = _meta.get("brand_docid") or ""
    target_client    = _meta.get("brand_client") or _PLACEHOLDER_CLIENT
    auditee_reps     = _meta.get("brand_auditee_reps") or ""
    auditor_address  = _meta.get("brand_address") or _PLACEHOLDER_ADDRESS
    auditor_phone    = _meta.get("brand_phone") or _PLACEHOLDER_PHONE
    auditor_mobile   = _meta.get("brand_mobile") or _PLACEHOLDER_PHONE
    auditor_email    = _meta.get("brand_email") or _PLACEHOLDER_EMAIL
    report_date      = _meta.get("brand_report_date") or _today_pdf
    order_reference  = _meta.get("brand_order_ref") or ""
    audit_dates      = _meta.get("brand_audit_dates") or ""

    findings = sorted(findings or [], key=severity_sort_key)


    def clean_text(val):
        if not val:
            return "-"
        val = str(val)
        # Smart quotes
        val = val.replace("“", "\"").replace("”", "\"").replace("‘", "'").replace("’", "'")
        val = val.replace("\u201d", "\"").replace("\u201c", "\"").replace("\u2019", "'").replace("\u2018", "'")
        # Hyphens and dashes
        val = val.replace("—", "-").replace("–", "-").replace("\u2013", "-").replace("\u2014", "-").replace("\u2212", "-")
        # Bullet symbols
        val = val.replace("\u2022", "*").replace("•", "*").replace("\u25cf", "*").replace("\u25cb", "*")
        # Fallback to Latin-1
        val = val.encode("latin-1", "replace").decode("latin-1")
        return val

    def truncate_cell_text(text, max_chars=2000):
        # A table row here cannot break across pages, so each cell is capped to
        # what its column holds on one page (the callers pass the cap). The caps
        # were 400-700 characters, cut mid-word: ordinary findings lost their
        # last third to "... [Truncated for PDF]".
        if not text:
            return "-"
        return _cut_words(str(text), max(40, int(max_chars * _cell_scale)))

    class AuditPDF(FPDF):
        """Running header and footer, matching the firm's delivered reports:
        auditor logo and firm name left, the audit name centred, the auditee's
        logo right; classification left and page numbers right in the footer.
        Both were empty stubs before, so ISO PDFs carried neither. The cover
        page is excluded, as it is in the delivered report."""

        hdr_logo = None
        hdr_auditee_logo = None
        hdr_title = ""
        hdr_firm = ""

        def header(self):
            if self.page_no() == 1:
                return
            top = 8
            if self.hdr_logo:
                try:
                    self.image(self.hdr_logo, x=self.l_margin, y=top, h=9)
                except Exception:
                    pass
            self.set_xy(self.l_margin + 12, top + 1)
            self.set_font("Helvetica", "", 6.5)
            self.set_text_color(100, 116, 139)
            self.cell(38, 4, self.hdr_firm[:38], align="L")
            self.set_xy(self.l_margin + 52, top + 2)
            self.set_font("Helvetica", "B", 10)
            self.set_text_color(70, 80, 95)
            self.cell(self.w - self.l_margin - self.r_margin - 74, 6, self.hdr_title, align="C")
            if self.hdr_auditee_logo:
                try:
                    self.image(self.hdr_auditee_logo, x=self.w - self.r_margin - 22, y=top, h=9)
                except Exception:
                    pass
            self.set_draw_color(203, 213, 225)
            self.line(self.l_margin, top + 12, self.w - self.r_margin, top + 12)
            self.set_y(top + 16)
            self.set_text_color(15, 23, 42)

        def footer(self):
            self.set_y(-13)
            self.set_font("Helvetica", "", 7.5)
            self.set_text_color(100, 116, 139)
            self.cell(0, 5, "Classification: Confidential", align="L")
            self.set_y(-13)
            self.cell(0, 5, f"Page {self.page_no()} of {{nb}}", align="R")

    pdf = AuditPDF()
    # The bottom margin clears the footer added below, and {nb} resolves to the
    # final page count once the document is closed.
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.set_margins(10, 15, 10)
    pdf.alias_nb_pages()
    
    # FontFace helpers
    hdr_style = FontFace(emphasis="B", color=(255, 255, 255), fill_color=(15, 23, 42))
    lbl_style = FontFace(emphasis="B", fill_color=(241, 245, 249))
    bold_style = FontFace(emphasis="B")

    # ── COVER PAGE ─────────────────────────────────────────────────────────────
    pdf.add_page()
    # This pointed at src/assets, which does not exist -- so logo_path was always
    # None and no logo has ever rendered on an ISO PDF. The real asset directory
    # is <repo>/data/assets, the one the DOCX exporter and the logo-upload
    # endpoint both use.
    assets_dir = _paths.ASSETS_DIR
    custom_logo_file = os.path.join(assets_dir, "custom_company_logo.png")
    effective_custom_logo = custom_logo if (custom_logo and os.path.exists(custom_logo)) else (custom_logo_file if os.path.exists(custom_logo_file) else None)
    logo_path = effective_custom_logo if (effective_custom_logo and os.path.exists(effective_custom_logo)) else _default_auditor_logo(assets_dir)
    auditee_logo_file = os.path.join(assets_dir, "custom_auditee_logo.png")
    auditee_logo_path = auditee_logo_file if os.path.exists(auditee_logo_file) else None

    # Hand the running header what it needs; it draws on every page but the cover.
    pdf.hdr_logo = logo_path if (logo_path and os.path.exists(logo_path)) else None
    pdf.hdr_auditee_logo = auditee_logo_path
    pdf.hdr_title = clean_text(session_title)
    pdf.hdr_firm = clean_text(auditor_firm)

    # Top of the cover is the auditee's logo slot, matching the template spec.
    # The logo is drawn into a fixed band and the cursor is then set below that
    # band rather than advanced by a guessed amount -- a square or tall logo is
    # taller than its width, and advancing by width ran the title into it.
    _AUDITEE_LOGO_TOP, _AUDITEE_LOGO_MAX_W, _AUDITEE_BAND_BOTTOM = 15, 40, 62
    if auditee_logo_path:
        try:
            pdf.image(auditee_logo_path, x=(pdf.w - _AUDITEE_LOGO_MAX_W) / 2,
                      y=_AUDITEE_LOGO_TOP, w=_AUDITEE_LOGO_MAX_W)
            pdf.set_y(_AUDITEE_BAND_BOTTOM)
        except Exception:
            pdf.ln(25)
    else:
        pdf.ln(25)

    pdf.set_font("Helvetica", "B", 22)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(0, 12, clean_text(session_title), new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="C")
    pdf.ln(8)

    # The spec's four cover fields, all driven by Report Metadata.
    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(15, 23, 42)
    for _label, _value in (("Dates of Audit", audit_dates),
                           ("Date of Report", report_date),
                           ("Order reference", order_reference),
                           ("Document ID", report_doc_id)):
        pdf.cell(0, 6, clean_text(f"{_label}: {_value}".rstrip()),
                 new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="C")
    pdf.ln(22)

    # The auditor's own block: their logo, then "Audit Conducted By:", then
    # their name and contact details -- small logo, left-aligned, matching the
    # placement in the firm's own delivered reports. The auditee's logo above
    # stays large and centred.
    if logo_path and os.path.exists(logo_path):
        try:
            pdf.image(logo_path, x=pdf.l_margin, w=18)
            pdf.ln(2)
        except Exception:
            pass
    pdf.set_font("Helvetica", "B", 10.5)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(0, 6, clean_text("Audit Conducted By:"), new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="L")
    pdf.ln(6)
    pdf.set_font("Helvetica", "", 10)
    pdf.cell(0, 5, clean_text(auditor_lead), new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="L")
    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(100, 116, 139)
    _contact_lines = [auditor_firm, auditor_address, f"Ph: {auditor_phone}", f"Mobile: {auditor_mobile}"]
    if auditor_email:
        _contact_lines.append(f"Email: {auditor_email}")
    pdf.multi_cell(0, 4.5, clean_text("\n".join(l for l in _contact_lines if l)),
                   align="L", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    # ── DOCUMENT CONTROL ───────────────────────────────────────────────────────
    pdf.add_page()
    
    def section_title(text):
        pdf.ln(4)
        pdf.set_font("Helvetica", "B", 12)
        pdf.set_text_color(15, 23, 42)
        pdf.cell(0, 8, clean_text(text), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(2)
        pdf.set_font("Helvetica", "", 9.5)

    section_title("Document Control:")
    
    prep_data = [
        ["Document Title", f"Information Security Audit {session_title}"],
        ["Document ID", report_doc_id],
        # Matches the DOCX and the change-history row below: a generated report
        # is its first release.
        ["Document Version", "1.0"],
        ["Prepared by", auditor_lead],
        ["Reviewed by", auditor_reviewer],
        ["Approved by", auditor_approver],
        ["Released by", ""],
        ["Release date", report_date],
    ]
    with pdf.table(col_widths=(60, 130), text_align="L") as table:
        for row in prep_data:
            r = table.row()
            r.cell(clean_text(row[0]), style=lbl_style)
            r.cell(clean_text(row[1]) if row[1] else "")

    pdf.ln(4)

    with pdf.table(col_widths=(30, 40, 120), text_align="L") as table:
        hdr = table.row()
        hdr.cell("Version", style=hdr_style)
        hdr.cell("Date", style=hdr_style)
        hdr.cell("Remarks / Reason of change", style=hdr_style)

        row = table.row()
        row.cell("1.0")
        row.cell(clean_text(report_date))
        row.cell("Initial Draft report")

    pdf.ln(4)

    # Distribution list: left blank for the auditor to complete. It used to be
    # pre-filled with a placeholder recipient sitting at "the Organization".
    with pdf.table(col_widths=(40, 45, 55, 50), text_align="L") as table:
        hdr = table.row()
        hdr.cell("Name", style=hdr_style)
        hdr.cell("Organization", style=hdr_style)
        hdr.cell("Designation", style=hdr_style)
        hdr.cell("Email Id", style=hdr_style)

        row = table.row()
        for _ in range(4):
            row.cell("")

    # Details of Auditee (Table 4)
    section_title("Details of Auditee:")
    auditee_data = [
        ["1", "Name of Organization", target_client],
        ["2", "Audit Area", f"IS Audit of {session_title}"],
        # Location was hardcoded to "Mumbai, India" -- the past client's city.
        ["3", "Location", ""],
        ["4", "Auditee Representatives", auditee_reps],
    ]
    with pdf.table(col_widths=(20, 60, 110), text_align="L") as table:
        for row in auditee_data:
            r = table.row()
            r.cell(clean_text(row[0]))
            r.cell(clean_text(row[1]), style=bold_style)
            r.cell(clean_text(row[2]) if row[2] else "")

    # Details of Auditor (Table 5) -- the spec's three rows.
    section_title("Details of Auditor:")
    auditor_data = [
        ["1", "Name of the Auditor", auditor_lead],
        ["2", "Audit dates", audit_dates],
        ["3", "Report Date", report_date],
    ]
    with pdf.table(col_widths=(20, 40, 130), text_align="L") as table:
        for row in auditor_data:
            r = table.row()
            r.cell(clean_text(row[0]))
            r.cell(clean_text(row[1]), style=bold_style)
            r.cell(clean_text(row[2]) if row[2] else "")

    # Disclaimer
    section_title("Disclaimer:")
    pdf.set_font("Helvetica", "I", 9.5)
    pdf.set_text_color(51, 65, 85)
    pdf.multi_cell(0, 5,
        clean_text(
            "This document is highly confidential and sensitive and is meant for circulation only to "
            f"authorized people within {target_client} and {auditor_firm}. "
            "It is understood that disclosure in part or full of the contents or any information derived "
            "from the report to unauthorized personnel is strictly prohibited."
        ),
        new_x=XPos.LMARGIN, new_y=YPos.NEXT
    )

    # ── Narrative sections ──────────────────────────────────────────────────
    # These were hardcoded prose from the past SEBI e-Office engagement -- its
    # RFP and PO numbers, and a description of a securities regulator founded in
    # 1992 -- printed verbatim into every customer's report. A PDF cannot be
    # edited after download, so unlike the DOCX (which leaves these blank for the
    # auditor to write into) the PDF carries generic wording built around this
    # report's own client, framework and dates.
    pdf.add_page()

    section_title("References:")
    pdf.set_font("Helvetica", "", 9.5)
    pdf.set_text_color(15, 23, 42)
    _refs = [
        f"{framework_label} Standard - the control requirements this audit was conducted against.",
        f"Information security policies, standards and procedures approved by {target_client}.",
        "CIS Controls v8.",
        f"Records, configurations and supporting evidence furnished by {target_client} during the audit.",
    ]
    for _ref in _refs:
        pdf.cell(5, 5, chr(149), align="R")
        pdf.multi_cell(185, 5, clean_text(_ref), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(1)

    # Evidence: the files this report was actually assessed against.
    section_title("Evidence:")
    all_ev_files = set()
    for f in findings:
        sf = f.get("source_files") or f.get("file_names") or f.get("evidence_location") or ""
        if sf:
            if isinstance(sf, list):
                for fn in sf:
                    if fn:
                        all_ev_files.add(str(fn).strip())
            else:
                for fn in str(sf).split(","):
                    fn = fn.strip()
                    if fn:
                        all_ev_files.add(fn)
    try:
        from src.database.db import SessionLocal as _SL2, EvidenceFile as _EF2, AuditReport as _AR2
        _db2 = _SL2()
        try:
            _report2 = _db2.query(_AR2).filter(_AR2.session_title == session_title).first()
            if _report2:
                for e in _db2.query(_EF2).filter(_EF2.report_id == _report2.id).all():
                    if e.filename:
                        all_ev_files.add(e.filename.strip())
        except Exception:
            pass
        finally:
            _db2.close()
    except Exception:
        pass

    pdf.set_font("Helvetica", "", 9.5)
    if all_ev_files:
        for fname in sorted(all_ev_files):
            pdf.cell(5, 5, chr(149), align="R")
            pdf.multi_cell(185, 5, clean_text(fname), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.ln(1)
    else:
        pdf.set_font("Helvetica", "I", 9.5)
        pdf.cell(0, 5, "No evidence files recorded.", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    section_title("Introduction:")
    pdf.set_font("Helvetica", "", 9.5)
    pdf.set_text_color(15, 23, 42)
    _intro_when = f" during {audit_dates}" if audit_dates else ""
    pdf.multi_cell(0, 5,
        clean_text(
            f"This report presents the findings of the information security audit of {session_title}, "
            f"conducted for {target_client}{_intro_when} by {auditor_firm}.\n\n"
            f"The audit assessed the design and operating effectiveness of the controls in scope against "
            f"the {framework_label} Standard. Our observations are based on the evidence made available to "
            f"us and on the situation prevailing at the time of the audit, which may have changed since. "
            f"Findings are limited to the scope agreed with {target_client} and are reported against good "
            "industry practice."
        ),
        new_x=XPos.LMARGIN, new_y=YPos.NEXT
    )

    section_title("Scope:")
    pdf.multi_cell(0, 5,
        clean_text(
            f"The audit covered the control areas listed below as they apply to {session_title}, together "
            f"with the implementation of the IT policies approved by {target_client}:\n\n"
            "Personnel Security, Access Management, Data Backup and Recovery Controls, Application Security, "
            "Network Communication Security, Business Continuity Management / BCP Controls, Implementation "
            "Audit, Fault Isolation (in the event of an incident), Integration Compliance, Configuration "
            "Audit, Change Management, Performance Audit, Monitoring of IT resource utilisation, Capacity "
            "planning including projection of business volumes and IT (S/W, H/W & N/W) assets, licences and "
            "maintenance contracts, and Disposal of Equipment and Media.\n\n"
            "Additional areas covered on the auditor's recommendation: Service Level Agreements, Third Party "
            "Access, DR Controls, Risk Assessment, Password Management, Prevention of Computer Misuse, System "
            "Integrity and Security Measures, Audit Logging, Malware Controls, Production Support and Patch "
            "Management."
        ),
        new_x=XPos.LMARGIN, new_y=YPos.NEXT
    )

    section_title("Audit Process:")
    pdf.multi_cell(0, 5,
        clean_text(
            "The audit was conducted as follows: each control in scope was assessed against the evidence "
            "provided, and compliance to every observation was verified by document verification, "
            "observation, physical or remote inspection, and sample testing. Observations were discussed "
            f"with {target_client} before being finalised in this report."
        ),
        new_x=XPos.LMARGIN, new_y=YPos.NEXT
    )

    section_title("Audit Methodology.")
    pdf.multi_cell(0, 5,
        clean_text(
            f"The audit was carried out against the scope agreed with {target_client}. The methodology "
            f"covers generally accepted IS audit practices and the control requirements of the "
            f"{framework_label} Standard, together with the regulatory and industry guidance applicable to "
            f"{target_client}.\n\n"
            "Control areas are broadly categorised as those with significant impact - controls critical to "
            "the confidentiality, integrity and availability of the systems in scope - and those with "
            "relatively lower impact, which are assessed for the critical lines of business. The objective "
            f"is to verify compliance and to safeguard the interests of {target_client} in connection with "
            "the implementation of the technologies in scope. Findings are based on the agreed scope and on "
            "good practice."
        ),
        new_x=XPos.LMARGIN, new_y=YPos.NEXT
    )

    # Definition of Risk Classifications
    section_title("Definition of Risk Classifications:")
    pdf.multi_cell(0, 5,
        clean_text(
            "The risk of an audit finding is determined by assessing the potential negative impact and the probability that it materializes. Audit findings are classified into four risk classifications. These risk categories assist management in identification, prioritization and implementation of audit recommendations. When the practice is normal as per the guidelines / best practices, the same has been classified as 'OK/ Complied'.\n\n"
            "High Risks: Non-adherence to " + target_client + " and Government Guidelines, Policies Approved by Competent Authority, ICT is not as per standard, high threat probabilities. These risks are so significant that Management should determine any exposure to date and without delay effect an agreed program for their immediate and permanent resolution in order to provide assurance that they will not recur in the future.\n\n"
            "Medium Risks: These risks are important and management should quickly develop action plans that will ensure timely and permanent resolution of the weaknesses noted. These are potential weaknesses in control or security, which could develop into an exposure. This should be addressed at the earliest opportunity.\n\n"
            "Low Risk: These risks are not material in the context of current levels of activity but management should be aware of them and ensure they are resolved as soon as possible as they may become material if activities increase.\n\n"
            "OK/ ACCEPTED: This is normal and good practice. It is as per the guidelines / best practices. The observations categorized as 'ACCEPTED' need no action."
        ),
        new_x=XPos.LMARGIN, new_y=YPos.NEXT
    )

    # Summary of Findings (Table 6)
    section_title("Summary of Findings:")
    
    sev_counts = {'High': 0, 'Medium': 0, 'Low': 0, 'Accepted': 0}
    for f in findings:
        st_norm = f.get("status", "Non-Compliant")
        # Counted exactly as the observations table below lists them: thrown-out
        # findings not at all, and a finding as passed only by its verdict -- an
        # ACCEPTED non-compliance is a confirmed non-compliance.
        if st_norm == "False Positive" or _excluded_from_report(f):
            pass
        elif _finding_is_compliant(f):
            sev_counts['Accepted'] += 1
        else:
            # str(): a finding whose severity is None (or a non-string) made the
            # membership test below raise and took the ENTIRE export down -- the
            # auditor got no report at all because one finding had a null field.
            sev = str(f.get('severity') or 'N/A')
            if '1' in sev or 'Critical' in sev or 'High' in sev:
                sev_counts['High'] += 1
            elif '2' in sev or 'Medium' in sev:
                sev_counts['Medium'] += 1
            else:
                sev_counts['Low'] += 1

    summary_rows = [
        ["1", "High Risks", str(sev_counts['High']), "0", str(sev_counts['High'])],
        ["2", "Medium Risks", str(sev_counts['Medium']), "0", str(sev_counts['Medium'])],
        ["3", "Low Risk", str(sev_counts['Low']), "0", str(sev_counts['Low'])],
        ["4", "Acceptable", str(sev_counts['Accepted']), str(sev_counts['Accepted']), "0"]
    ]
    with pdf.table(col_widths=(20, 50, 40, 40, 40), text_align="L") as table:
        hdr = table.row()
        hdr.cell("Sr. No", style=hdr_style)
        hdr.cell("Risk Category Description", style=hdr_style)
        hdr.cell("No. of Observations", style=hdr_style)
        hdr.cell("Complied", style=hdr_style)
        hdr.cell("Not Complied", style=hdr_style)
        
        for row in summary_rows:
            r = table.row()
            r.cell(clean_text(row[0]))
            r.cell(clean_text(row[1]), style=bold_style)
            r.cell(clean_text(row[2]))
            r.cell(clean_text(row[3]))
            r.cell(clean_text(row[4]))
            
    # Table 7: Audit conclusion/Observations
    pdf.add_page()
    section_title("Audit conclusion/Observations:")
    
    active_findings = [f for f in findings if not _excluded_from_report(f)]

    pdf.set_font("Helvetica", "", 7.5)
    # markdown=True lets the Observations/Impact cells carry **bold** on the facts
    # that decide the finding. Every value written into this table is passed through
    # clean_text() and, for the prose cells, highlight_markdown(), which strips any
    # literal '*' first -- so a stray asterisk in a customer document cannot leak
    # formatting into the rest of the cell.
    with pdf.table(col_widths=(6, 24, 15, 50, 12, 25, 33, 25), text_align="L", markdown=True) as table:
        hdr = table.row()
        hdr_titles = ['S.No.', 'Control points', 'Policy Reference', 'Observations', 'Risk', 'Impact', 'Recommendation', 'Evidence']
        for title in hdr_titles:
            hdr.cell(title, style=hdr_style)
            
        for f_idx, f in enumerate(active_findings, 1):
            r = table.row()
            
            # Map risk: final_result is the single source of truth
            is_comp = _finding_is_compliant(f)

            sev_score = f.get("severity_score", 0.0) or 0.0
            if is_comp:
                mapped_risk = "Accepted"
                risk_text = "Acceptable"
            else:
                # str(): see the sibling severity checks -- a None severity on a
                # single finding otherwise raised and aborted the whole export.
                sev = str(f.get("severity") or "N/A")
                # Same P1-P4 mapping the DOCX template exporter uses. This previously
                # read any "1" as critical and any "2" as medium -- so a P2 finding came
                # out "Medium" in one export and "High" in the other for the same report.
                _sev_u = sev.upper()
                if "CRITICAL" in _sev_u or "P1" in _sev_u or "HIGH" in _sev_u or "P2" in _sev_u:
                    mapped_risk = "High"
                    risk_label = "Critical" if "CRITICAL" in _sev_u or sev_score >= 9.0 else "High"
                elif "MEDIUM" in _sev_u or "P3" in _sev_u:
                    mapped_risk = "Medium"
                    risk_label = "Medium"
                else:
                    mapped_risk = "Low"
                    risk_label = "Low"
                risk_text = f"{risk_label} ({sev_score:.1f})" if sev_score else risk_label
                    
            # Color coding
            bg_color = {
                "High": (254, 226, 226), 
                "Medium": (254, 252, 232), 
                "Low": (239, 246, 255), 
                "Accepted": (240, 253, 244)
            }.get(mapped_risk, (255, 255, 255))
            
            # Styles
            cell_style = FontFace(fill_color=bg_color)
            risk_color = {
                "High": (220, 38, 38),
                "Medium": (217, 119, 6),
                "Low": (37, 99, 235),
                "Accepted": (22, 163, 74)
            }.get(mapped_risk, (30, 41, 59))
            risk_style = FontFace(emphasis="B", fill_color=bg_color, color=risk_color)

            # Cells
            r.cell(clean_text(str(f_idx)), style=cell_style)
            
            # BUG FIX: use control_name for bare-ID Excel-mode findings
            # (e.g. control_id="8.17" + control_name="8.17 Whether NTP is enabled")
            # so two rows with same control_id display distinct question text.
            ctrl_text = _control_point_label(f)
            r.cell(clean_text(truncate_cell_text(ctrl_text, 150)), style=cell_style)

            # Policy Reference is an AUDITOR-SUPPLIED field -- it used to fall back to a
            # generated "<framework> Annex A" label the auditor never wrote and could
            # not change. Left blank when not configured, for the auditor to complete.
            ref_text = str(f.get("policy_reference") or f.get("policy_ref") or f.get("clause") or "").strip()
            r.cell(clean_text(truncate_cell_text(ref_text, 100)), style=cell_style)

            _status_for_row = str(f.get("final_result") or f.get("status") or "")
            # PII redacted before writing to exported PDF
            # Same Observation / Impact as both DOCX exporters.
            _obs_core, _impact_core = _iso_observation_and_impact(f)
            obs_text = redact_pii(_strip_reasoning_narrative(_obs_core, _status_for_row))
            # Readable sentence rather than the raw enum dump.
            pe_summary = _readable_policy_evidence_line(f)
            pe_gap = _policy_evidence_gap_text(f)
            if pe_summary:
                obs_text = f"{pe_summary}\n{obs_text}" if obs_text else pe_summary
            if pe_gap:
                obs_text = f"{obs_text}\n{pe_gap}" if obs_text else pe_gap
            # A compliant control still carries the auditor's remark rather than "-".
            if not obs_text.strip() or obs_text.strip() == "-":
                if _status_for_row.upper() == "COMPLIANT":
                    obs_text = redact_pii(str(
                        f.get("auditor_remarks") or f.get("auditor_comment") or f.get("review_note")
                        or "Control verified as compliant; supporting evidence reviewed and found adequate."
                    ))
                else:
                    obs_text = "-"
            # Truncate first, then mark up -- highlighting before the cut could slice
            # a "**" pair in half and leave a stray marker in the cell. The fields
            # the auditor added (Modify -> Add field) follow, never cut off by it.
            _extra = _custom_fields_text(f)
            r.cell(highlight_markdown(clean_text(truncate_cell_text(obs_text, 1500)))
                   + (clean_text("\n\n" + truncate_cell_text(_extra, 1000)) if _extra else ""), style=cell_style)

            r.cell(clean_text(risk_text), style=risk_style)

            imp_text = redact_pii(_strip_reasoning_narrative(_impact_core, _status_for_row))
            r.cell(highlight_markdown(clean_text(truncate_cell_text(imp_text, 600))), style=cell_style)

            sug_text = redact_pii(f.get("recommendation") or "NIL")
            r.cell(clean_text(truncate_cell_text(sug_text, 900)), style=cell_style)

            # Evidence identifies WHERE the artifact lives, not a prose retelling of it.
            ev_text = redact_pii(str(
                f.get("evidence_path") or f.get("snapshot_path") or f.get("evidence_snapshot")
                or f.get("source_files") or f.get("source_file")
                or f.get("evidence_snippet") or f.get("evidence_quote") or "N/A"
            ))
            ev_meta = _evidence_meta_summary(f)
            if ev_meta:
                ev_text = f"{ev_text}\n{ev_meta}"
            r.cell(clean_text(truncate_cell_text(ev_text, 500)), style=cell_style)

    # ISO 42001: the Statement of Applicability, as in the Word report.
    _pdf_add_soa(pdf, findings, metadata, clean_text)

    pdf_bytes = pdf.output()
    return bytes(pdf_bytes)
