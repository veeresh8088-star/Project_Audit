# -*- coding: utf-8 -*-
"""The VAPT report on the owner's report template, "VAPT report Sample.docx".

Every page but the first is the template's own, line for line and in its own
design: Document Control, Contents, Introduction, Scope, About VAPT, the
methodology and flowcharts, Classification of Threats, Engagement Scope, the
auditing team, Audit Activities, Audit Methodology, Tools used, Executive
Summary, List of Vulnerable Points, Detailed Observations (one "Vulnerability
No. n" table each), Exclusion, Best Practices. Page 1 -- the template's own
cover, another organisation's -- is the app's VAPT cover (export._vapt_docx_cover).

What the template leaves blank is filled where the app knows it: the firm and
client (Report Exporter), the document's ID, people and dates, the tools the
findings came from, the scanned URLs and IP addresses, and each finding. What
the app does not know stays as the template has it. A retest's report adds one
"Status" row (Open / Closed) to each vulnerability's table; so does a finding
recorded as closed.

The Executive Summary, a heading only in the template, is the app's: the
findings in one sentence, the overall risk, the count by severity as a table and
as bars (the programmatic PDF's), the key findings and the recommended actions,
and a retest's status (_fill_executive_summary).

The Word report is this document, Word numbering its Contents on opening; the
PDF is the same document rendered by LibreOffice (export._docx_bytes_to_pdf),
the Contents' page numbers read off a first rendering. With no template, the
caller falls back to the programmatic report.
"""
import copy
import html
import io
import ipaddress
import os
import re
from datetime import datetime

# The template's own colours for a severity's cell (its Risk Rating table and
# its sample observations); it rates no CRITICAL, shown in a darker red.
_SEV_FILL = {"CRITICAL": "C00000", "HIGH": "FF0000", "MEDIUM": "ED7D31", "LOW": "FFFF00", "INFO": "8EAADB"}
_SEV_WORD = {"CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low", "INFO": "Informational"}

# Whether a tool is licensed or open source, for the Tools / Software used table.
_LICENSED = ("nessus", "tenable", "burp", "appscan", "qualys", "acunetix", "nexpose", "invicti", "netsparker",
             "insightappsec", "webinspect", "fortify", "checkmarx")
_OPEN_SOURCE = ("nmap", "nikto", "sqlmap", "gobuster", "ffuf", "hydra", "wpscan", "masscan", "openvas", "greenbone",
                "zap", "nuclei", "trivy", "grype", "testssl", "sslscan", "kali", "metasploit", "dirb", "feroxbuster",
                "medusa", "enum4linux", "semgrep", "bandit", "gitleaks", "npm audit", "dependency-check", "wapiti")


def template_path():
    """The template, beside the app (the repository's root, or /app in the
    image: shared/paths.py), or None."""
    from src.backend.shared import paths
    p = paths.VAPT_REPORT_TEMPLATE
    return p if os.path.isfile(p) else None


# ── XML helpers ──────────────────────────────────────────────────────────────
def _q(tag):
    from docx.oxml.ns import qn
    return qn(tag)


def _text_of(el):
    return "".join(t.text or "" for t in el.iter(_q("w:t")))


def _run_props(p_el):
    """The run properties new text in this paragraph should carry: its first
    run's, else its paragraph mark's."""
    r = p_el.find(_q("w:r"))
    rpr = r.find(_q("w:rPr")) if r is not None else None
    if rpr is not None:
        return copy.deepcopy(rpr)
    ppr = p_el.find(_q("w:pPr"))
    rpr = ppr.find(_q("w:rPr")) if ppr is not None else None
    if rpr is None:
        return None
    # An empty paragraph's mark can carry a highlight no one saw (the
    # template's URL cell is marked blue): text written there must not.
    rpr = copy.deepcopy(rpr)
    for h in rpr.findall(_q("w:highlight")):
        rpr.remove(h)
    return rpr


def _make_run(text, rpr=None, bold=None, font=None, size_half_points=None):
    from docx.oxml import OxmlElement
    r = OxmlElement("w:r")
    props = copy.deepcopy(rpr) if rpr is not None else OxmlElement("w:rPr")
    if bold is not None:
        for b in props.findall(_q("w:b")):
            props.remove(b)
        if bold:
            props.insert(0, OxmlElement("w:b"))
    if font:
        for f in props.findall(_q("w:rFonts")):
            props.remove(f)
        rf = OxmlElement("w:rFonts")
        for k in ("w:ascii", "w:hAnsi", "w:cs"):
            rf.set(_q(k), font)
        props.insert(0, rf)
    if size_half_points:
        for tag in ("w:sz", "w:szCs"):
            for s in props.findall(_q(tag)):
                props.remove(s)
            s = OxmlElement(tag)
            s.set(_q("w:val"), str(size_half_points))
            props.append(s)
    if len(props):
        r.append(props)
    t = OxmlElement("w:t")
    t.set("{http://www.w3.org/XML/1998/namespace}space", "preserve")
    t.text = text
    r.append(t)
    return r


def _clear_paragraph(p_el):
    for child in list(p_el):
        if child.tag != _q("w:pPr"):
            p_el.remove(child)


def _set_paragraph_text(p_el, text, rpr=None, **kw):
    rpr = rpr if rpr is not None else _run_props(p_el)
    _clear_paragraph(p_el)
    p_el.append(_make_run(text, rpr, **kw))


def _cell_paragraph(tc):
    return tc.find(_q("w:p"))


def _set_cell_text(tc, lines, keep_rpr=None, **kw):
    """The cell holds these lines, one paragraph each, in the cell's own
    formatting (its first paragraph's)."""
    if isinstance(lines, str):
        lines = [lines]
    lines = [str(x) for x in lines] or [""]
    first = _cell_paragraph(tc)
    rpr = keep_rpr if keep_rpr is not None else _run_props(first)
    for extra in tc.findall(_q("w:p"))[1:]:
        tc.remove(extra)
    _set_paragraph_text(first, lines[0], rpr, **kw)
    for line in lines[1:]:
        p = copy.deepcopy(first)
        _set_paragraph_text(p, line, rpr, **kw)
        tc.append(p)
    return rpr


def _set_fill(tc, hex_color):
    from docx.oxml import OxmlElement
    tcpr = tc.find(_q("w:tcPr"))
    if tcpr is None:
        tcpr = OxmlElement("w:tcPr")
        tc.insert(0, tcpr)
    shd = tcpr.find(_q("w:shd"))
    if shd is None:
        shd = OxmlElement("w:shd")
        tcpr.append(shd)
    shd.set(_q("w:val"), "clear")
    shd.set(_q("w:color"), "auto")
    shd.set(_q("w:fill"), hex_color)


def _cells(tr):
    return tr.findall(_q("w:tc"))


def _rows(tbl):
    return tbl.findall(_q("w:tr"))


def _label(tr):
    return " ".join(_text_of(_cells(tr)[0]).split())


# The Burp reader names a finding it read from a screenshot "Visual PoC: <its
# class>". The report names the vulnerability; the screenshot is its proof.
_VISUAL_POC_RE = re.compile(r"^\s*visual\s+poc\s*:\s*", re.I)


def _vuln_name(f, n=None):
    """The vulnerability's name in the report: the auditor's heading, else the
    finding's title, without the screenshot reader's "Visual PoC:"."""
    name = (f.get("custom_heading") or "").strip() or html.unescape(
        str(f.get("title") or f.get("control") or f.get("finding") or ""))
    name = _VISUAL_POC_RE.sub("", name).strip()
    return name or (f"Finding {n}" if n else "Finding")


def _page_break_paragraph():
    from docx.oxml import OxmlElement
    p = OxmlElement("w:p")
    r = OxmlElement("w:r")
    br = OxmlElement("w:br")
    br.set(_q("w:type"), "page")
    r.append(br)
    p.append(r)
    return p


def _replace_run_text(doc_el, old, new, whole=True, within=None):
    """Each run whose text is `old` (or holds it, whole=False) takes `new`;
    `within`: only in paragraphs whose text holds it."""
    n = 0
    for p in doc_el.iter(_q("w:p")):
        if within and within not in _text_of(p):
            continue
        for t in p.iter(_q("w:t")):
            if (t.text or "") == old if whole else old in (t.text or ""):
                t.text = new if whole else t.text.replace(old, new)
                n += 1
    return n


# ── What the report says about the findings ──────────────────────────────────
_PARAM_RE = re.compile(r"\s*\[([^\]]+)\]\s*$")


_TITLE_PARAM_RE = re.compile(r"\[([^\[\]]+)\]\)?\s*$")


def _place_and_parameter(target, title=""):
    """("https://shop.test/login", "password (Parameter)") from a target
    "https://shop.test/login [password (Parameter)]"; or the parameter a
    title names last: Burp's "SQL injection (/catalog/filter [category
    parameter])"."""
    t = str(target or "").strip()
    m = _PARAM_RE.search(t)
    if m:
        return t[:m.start()].strip() or t, m.group(1).strip()
    m = _TITLE_PARAM_RE.search(str(title or ""))
    return t, (m.group(1).strip() if m else "-")


def _impact(f, desc):
    """The finding's impact: as the source states it (its business impact, an
    "Impact:" or "Risk:" part of its description), else what it puts at risk."""
    bi = str(f.get("business_impact") or "").strip()
    if bi and bi.upper() not in ("NIL", "N/A", "NONE", "-"):
        return bi
    m = re.search(r"(?im)^\s*(?:Impact|Risk)\s*:\s*(.+)$", str(desc or ""))
    if m:
        return m.group(1).strip()
    bits = []
    cia = str(f.get("cia_impact") or "").strip()
    if cia:
        bits.append(cia)
    if f.get("is_pii_exposed"):
        bits.append("Personal data may be exposed.")
    if f.get("category"):
        bits.append(f"Risk category: {f.get('category')}")
    return " | ".join(bits) or "-"


def _addresses(targets):
    """(URLs, internal IPs, public IPs, other hosts) among the report's targets."""
    urls, internal, public, hosts = [], [], [], []
    for t in targets:
        t = str(t).strip()
        if re.match(r"[a-z][a-z0-9+.-]*://", t, re.I):
            (urls.append(t) if t not in urls else None)
            continue
        ips = re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", t)
        if not ips:
            (hosts.append(t) if t not in hosts else None)
        for ip in ips:
            try:
                a = ipaddress.ip_address(ip)
            except ValueError:
                continue
            bucket = internal if (a.is_private or a.is_loopback or a.is_link_local) else public
            if ip not in bucket:
                bucket.append(ip)
    return urls, internal, public, hosts


def _shown(items, limit=12):
    items = [i for i in items if i]
    if not items:
        return ""
    more = len(items) - limit
    return ", ".join(items[:limit]) + (f" (and {more} more)" if more > 0 else "")


def _licence(tool):
    low = tool.lower()
    if any(k in low for k in _LICENSED):
        return "Licensed"
    if any(k in low for k in _OPEN_SOURCE):
        return "Open Source"
    return "-"


def _known(value, placeholders):
    v = str(value or "").strip()
    return v if v and v not in placeholders else ""


# ── The report ───────────────────────────────────────────────────────────────
def build_docx(session_title, findings, resolved_list, status, comments="", custom_logo=None, metadata=None,
               update_fields=False):
    """The VAPT report as Word bytes on the template, or None without it.
    update_fields: Word refreshes the Contents' page numbers on opening."""
    path = template_path()
    if not path:
        return None
    from docx import Document
    from docx.shared import Cm, Emu
    from docx.table import Table
    from src.backend.reports import export as X

    meta = metadata or {}
    findings = X._vapt_severity_order(X._vapt_plain_severities(findings))
    active = X._get_all_parsed_findings_from_registry() or [f for f in findings if not X._excluded_from_report(f)]
    rounds = X._vapt_retest_rounds(meta)
    try:
        version = max(1, int(meta.get("vapt_report_round") or (rounds[-1].get("round") if rounds else 1) or 1))
    except (TypeError, ValueError):
        version = 1

    people = (X._PLACEHOLDER_PERSON,)
    firm = _known(meta.get("brand_firm"), ()) or X._DEFAULT_FIRM
    client = _known(meta.get("brand_client"), (X._PLACEHOLDER_CLIENT,))
    lead = _known(meta.get("brand_auditor"), people)
    reviewer = _known(meta.get("brand_reviewer"), people)
    approver = _known(meta.get("brand_approver"), people)
    doc_id = _known(meta.get("brand_docid"), ())
    dates = _known(meta.get("brand_audit_dates"), ("Not specified",))
    release_date = _known(meta.get("brand_report_date"), ()) or datetime.now().strftime("%d-%B-%Y")
    try:
        targets = X._vapt_scope_targets(active)
    except Exception:
        targets = []
    urls, internal, public, hosts = _addresses(targets)
    # The engagement's web applications: each site once, not every page.
    sites = list(dict.fromkeys(re.match(r"([a-z][a-z0-9+.-]*://[^/\s]+)", u, re.I).group(1) + "/"
                               for u in urls if re.match(r"[a-z][a-z0-9+.-]*://[^/\s]+", u, re.I)))

    doc = Document(path)
    body = doc.element.body
    sect = body.find(_q("w:sectPr"))

    # ── Page 1: the app's cover, in place of the template's ───────────────────
    kids = [k for k in body if k.tag != _q("w:sectPr")]
    start = next((i for i, k in enumerate(kids) if " ".join(_text_of(k).split()) == "Document Control"), None)
    for k in kids[:start or 0]:
        body.remove(k)
    before = set(id(k) for k in body)
    assets_dir = X._paths.ASSETS_DIR
    custom_file = os.path.join(assets_dir, "custom_company_logo.png")
    logo = custom_logo if (custom_logo and os.path.exists(custom_logo)) else (
        custom_file if os.path.exists(custom_file) else X._default_auditor_logo(assets_dir))
    _scope_type, doc_title = X._vapt_scope(active, session_title)
    X._vapt_docx_cover(doc, doc_title, client or X._PLACEHOLDER_CLIENT, firm,
                       meta.get("brand_address") or X._PLACEHOLDER_ADDRESS,
                       meta.get("brand_email") or X._PLACEHOLDER_EMAIL, logo)
    added = [k for k in body if id(k) not in before and k is not sect]
    for i, k in enumerate(added):
        body.remove(k)
        body.insert(i, k)

    # ── The template's own text: who audited whom ────────────────────────────
    _replace_run_text(body, "<Company>", firm)
    if client:
        _replace_run_text(body, "<Client Details>", client)
        _replace_run_text(body, "<Client>", client)
    app_details = _shown(sites or hosts or internal + public, limit=3)
    if app_details:
        _replace_run_text(body, "Details of web App", app_details)
        _replace_run_text(body, "Application details", app_details)
    if dates:
        _replace_run_text(body, "Dates", dates, within="external VAPT test from")
    _replace_run_text(body, "STPI aids", f"{firm} aids", whole=False)
    _replace_run_text(body, "STPI rigorously", f"{firm} rigorously", whole=False)

    tables = body.findall(_q("w:tbl"))

    def table_titled(*words):
        for t in tables:
            head = " ".join(_text_of(_rows(t)[0]).split()).lower()
            if all(w.lower() in head for w in words):
                return t
        return None

    # ── Document Control ─────────────────────────────────────────────────────
    t = table_titled("Document Preparation")
    if t is not None:
        values = {"Document ID": doc_id, "Document Version": f"{version}.0", "Prepared by": lead,
                  "Reviewed & Approved by": " / ".join(dict.fromkeys(x for x in (reviewer, approver) if x)),
                  "Released by": approver, "Release date": release_date}
        for tr in _rows(t)[1:]:
            v = values.get(_label(tr))
            if v:
                _set_cell_text(_cells(tr)[-1], v)
    t = table_titled("Document Change History")
    if t is not None:
        rows = _rows(t)
        proto = copy.deepcopy(rows[-1])
        # The template's own words for the first round; a retest's in kind.
        first_words = " ".join(_text_of(_cells(rows[-1])[-1]).split()) or "Round-I Report - First submission to customer"
        romans = ("I", "II", "III", "IV", "V", "VI", "VII", "VIII", "IX", "X")

        def why(n):
            return first_words if n == 1 else (
                f"Round-{romans[n - 1] if n <= len(romans) else n} Report - Retest submission to customer")
        for tr in rows[2:]:
            t.remove(tr)
        history = [(f"{int(r.get('round') or n)}.0", str(r.get("date") or "")[:10] or release_date, why(n))
                   for n, r in enumerate(rounds, 1)] or [("1.0", release_date, why(1))]
        for ver, date, why in history:
            tr = copy.deepcopy(proto)
            for tc, val in zip(_cells(tr), (ver, date, why)):
                _set_cell_text(tc, val)
            t.append(tr)

    # ── Engagement Scope ─────────────────────────────────────────────────────
    t = table_titled("Asset Description")
    if t is not None:
        scope = {"Internal IP Address": _shown(internal), "URL": _shown(sites or hosts),
                 "Public IP Address": _shown(public)}
        for tr in _rows(t)[1:]:
            v = scope.get(" ".join(_text_of(_cells(tr)[1]).split()))
            if v:
                _set_cell_text(_cells(tr)[-1], v)

    # ── Details of the Auditing team ────────────────────────────────────────
    t = table_titled("Designation", "Email")
    if t is not None:
        team = {}
        for name, role in ((lead, "Lead Auditor"), (reviewer, "Reviewer"), (approver, "Approver")):
            if name:
                team.setdefault(name, []).append(role)
        for tr, (name, roles) in zip(_rows(t)[1:], team.items()):
            c = _cells(tr)
            _set_cell_text(c[1], name)
            _set_cell_text(c[2], " / ".join(roles))

    # ── Tools / Software used ────────────────────────────────────────────────
    t = table_titled("Name of Tool")
    if t is not None:
        typed = str(meta.get("brand_tools_used") or "").strip()
        tools = [x.strip() for x in re.split(r"[,;\n]+", typed) if x.strip()] if typed else X._vapt_tools(active)
        rows = _rows(t)
        proto = copy.deepcopy(rows[1]) if len(rows) > 1 else None
        if tools and proto is not None:
            for tr in rows[1:]:
                t.remove(tr)
            for n, tool in enumerate(tools, 1):
                manual = tool == X._MANUAL_TOOL_SHOWN
                tr = copy.deepcopy(proto)
                for tc, val in zip(_cells(tr), (str(n), "Manual Audit" if manual else tool, "-",
                                                "-" if manual else _licence(tool))):
                    _set_cell_text(tc, val)
                t.append(tr)

    # ── Executive Summary ────────────────────────────────────────────────────
    _fill_executive_summary(body, X, active, meta, rounds)

    # ── List of Vulnerable Points ────────────────────────────────────────────
    t = table_titled("Vulnerable location")
    facts = []
    for n, f in enumerate(active, 1):
        title = _vuln_name(f, n)
        target = X._vapt_target_shown(html.unescape(str(f.get("target") or "Not recorded")))
        place, param = _place_and_parameter(target, title)
        desc = html.unescape(X.redact_pii(str(f.get("description") or f.get("gap_description") or f.get("finding")
                                              or "-"), redact_ip=False))
        cves, cwes = X._vapt_refs(f, desc)
        facts.append((n, f, title, place, param, desc, cves, cwes))
    if t is not None:
        rows = _rows(t)
        proto = copy.deepcopy(rows[1]) if len(rows) > 1 else None
        for tr in rows[1:]:
            t.remove(tr)
        if proto is not None:
            for n, f, title, place, param, desc, cves, cwes in facts or [(1, {}, "No vulnerabilities were found", "-",
                                                                         "-", "", [], [])]:
                tr = copy.deepcopy(proto)
                refs = ", ".join(list(cwes) + list(cves)) or "-"
                for tc, val in zip(_cells(tr), (str(n) if facts else "-", place, param, title, refs)):
                    _set_cell_text(tc, val)
                t.append(tr)

    # ── Detailed Observations: one table each ────────────────────────────────
    vuln_tables = [x for x in tables if _label(_rows(x)[0]).lower().startswith("vulnerability no")]
    if vuln_tables:
        proto = copy.deepcopy(vuln_tables[0])
        first = vuln_tables[0]
        # The template's observations and the page breaks between them go.
        end = next((p for p in body.iter(_q("w:p")) if " ".join(_text_of(p).split()) == "Observation"), None)
        node = first.getnext()
        while node is not None and node is not end:
            nxt = node.getnext()
            if node.tag in (_q("w:tbl"), _q("w:p")):
                body.remove(node)
            node = nxt
        anchor = first
        grid = [int(g.get(_q("w:w")) or 0) for g in proto.find(_q("w:tblGrid"))]
        pic_width = Emu(max(Cm(4), min(Cm(15), Emu(int((grid[-1] if grid else 8000) * 635)) - Cm(0.4))))
        if not facts:
            tbl = copy.deepcopy(proto)
            _set_cell_text(_cells(_rows(tbl)[0])[0], "No vulnerabilities were found")
            for tr in _rows(tbl)[1:]:
                _set_cell_text(_cells(tr)[-1], "-")
            anchor.addnext(tbl)
            body.remove(first)
        quoted = False
        for k, (n, f, title, place, param, desc, cves, cwes) in enumerate(facts):
            tbl = copy.deepcopy(proto)
            anchor.addnext(tbl)
            if k == 0:
                body.remove(first)
            else:
                brk = _page_break_paragraph()
                anchor.addnext(brk)
                brk.addnext(tbl)
            anchor = tbl
            quoted = _fill_observation(doc, Table(tbl, doc._body), X, f, n, title, place, param, desc, cves, cwes,
                                       show_status=bool(rounds) or X._vapt_is_closed(f),
                                       pic_width=pic_width) or quoted
        # OWASP's sentences are CC BY-SA 4.0: quoted, the report says so, once, at its end.
        if quoted:
            from src.backend.vapt import owasp2025
            proto_p = next((p for p in body.iter(_q("w:p")) if _text_of(p).startswith("The Security Team of")), None)
            credit = copy.deepcopy(proto_p) if proto_p is not None else _page_break_paragraph()
            _set_paragraph_text(credit, owasp2025.credit(), size_half_points=16)
            # Before the template's "=====End of Report=====" line, else last.
            end_line = next((p for p in body.iter(_q("w:p")) if "End of Report" in _text_of(p)), None)
            sect_pr = body.find(_q("w:sectPr"))
            if end_line is not None:
                end_line.addprevious(credit)
            elif sect_pr is not None:
                sect_pr.addprevious(credit)
            else:
                body.append(credit)

    # The template's own cover pictures are no longer shown: they leave the
    # file too, not only the page.
    xml = doc.element.xml
    for rid, rel in list(doc.part.rels.items()):
        if "image" in rel.reltype and f'"{rid}"' not in xml:
            doc.part.drop_rel(rid)

    if update_fields:
        X._docx_update_fields_on_open(doc)
    out = io.BytesIO()
    doc.save(out)
    return out.getvalue()


# ── Executive Summary ────────────────────────────────────────────────────────
# Open, Closed and Total in the programmatic PDF's colours; the severities in the
# template's (_SEV_FILL), as each vulnerability's Severity cell shows them.
_OPEN_FILL, _CLOSED_FILL, _TOTAL_FILL, _LABEL_FILL = "B91C1C", "475569", "7F7F7F", "D9D9D9"
_DARK_ON = {"FFFF00", "8EAADB", "D9D9D9", "F2F2F2"}     # fills that take black text, not white
_SUMMARY_WIDTH = 10620          # the template's List of Vulnerable Points table, centred
_KEY_MAX = 5                    # findings named under Key Findings and Recommended Actions
_BAR_CHARS = 48                 # the longest bar, in Courier New spaces
_NBSP = " "


def _summary_run(text, bold=False, color=None, size=19, shade=None, font=None):
    """A run in the template's table text (9.5 pt); `shade` fills its background."""
    from docx.oxml import OxmlElement
    rpr = OxmlElement("w:rPr")
    if font:
        rf = OxmlElement("w:rFonts")
        for k in ("w:ascii", "w:hAnsi", "w:cs"):
            rf.set(_q(k), font)
        rpr.append(rf)
    if bold:
        rpr.append(OxmlElement("w:b"))
    if color:
        c = OxmlElement("w:color")
        c.set(_q("w:val"), color)
        rpr.append(c)
    for tag in ("w:sz", "w:szCs"):
        s = OxmlElement(tag)
        s.set(_q("w:val"), str(size))
        rpr.append(s)
    if shade:
        shd = OxmlElement("w:shd")
        for k, v in (("val", "clear"), ("color", "auto"), ("fill", shade)):
            shd.set(_q(f"w:{k}"), v)
        rpr.append(shd)
    r = OxmlElement("w:r")
    r.append(rpr)
    t = OxmlElement("w:t")
    t.set("{http://www.w3.org/XML/1998/namespace}space", "preserve")
    t.text = text
    r.append(t)
    return r


def _summary_cell(width, runs, fill=None, align="center"):
    from docx.oxml import OxmlElement
    tc = OxmlElement("w:tc")
    pr = OxmlElement("w:tcPr")
    w = OxmlElement("w:tcW")
    w.set(_q("w:w"), str(width))
    w.set(_q("w:type"), "dxa")
    pr.append(w)
    if fill:
        shd = OxmlElement("w:shd")
        for k, v in (("val", "clear"), ("color", "auto"), ("fill", fill)):
            shd.set(_q(f"w:{k}"), v)
        pr.append(shd)
    va = OxmlElement("w:vAlign")
    va.set(_q("w:val"), "center")
    pr.append(va)
    tc.append(pr)
    p = OxmlElement("w:p")
    ppr = OxmlElement("w:pPr")
    sp = OxmlElement("w:spacing")
    sp.set(_q("w:before"), "40")
    sp.set(_q("w:after"), "40")
    ppr.append(sp)
    jc = OxmlElement("w:jc")
    jc.set(_q("w:val"), align)
    ppr.append(jc)
    p.append(ppr)
    for r in runs:
        p.append(r)
    tc.append(p)
    return tc


def _summary_table(widths, rows, borders=True):
    """A table in the template's manner (single borders, fixed widths, centred);
    `rows`: lists of cells (_summary_cell)."""
    from docx.oxml import OxmlElement
    tbl = OxmlElement("w:tbl")
    pr = OxmlElement("w:tblPr")
    w = OxmlElement("w:tblW")
    w.set(_q("w:w"), str(sum(widths)))
    w.set(_q("w:type"), "dxa")
    pr.append(w)
    jc = OxmlElement("w:jc")
    jc.set(_q("w:val"), "center")
    pr.append(jc)
    b = OxmlElement("w:tblBorders")
    for side in ("top", "left", "bottom", "right", "insideH", "insideV"):
        e = OxmlElement(f"w:{side}")
        if borders:
            for k, v in (("val", "single"), ("sz", "4"), ("space", "0"), ("color", "auto")):
                e.set(_q(f"w:{k}"), v)
        else:
            e.set(_q("w:val"), "nil")
        b.append(e)
    pr.append(b)
    lay = OxmlElement("w:tblLayout")
    lay.set(_q("w:type"), "fixed")
    pr.append(lay)
    tbl.append(pr)
    grid = OxmlElement("w:tblGrid")
    for x in widths:
        g = OxmlElement("w:gridCol")
        g.set(_q("w:w"), str(x))
        grid.append(g)
    tbl.append(grid)
    for cells in rows:
        tr = OxmlElement("w:tr")
        for tc in cells:
            tr.append(tc)
        tbl.append(tr)
    return tbl


def _on(fill):
    """The text colour on a fill: black on the light ones, else white."""
    return None if (not fill or fill in _DARK_ON) else "FFFFFF"


def _fill_executive_summary(body, X, active, meta, rounds):
    """Under the template's "Executive Summary" heading: the findings in one
    sentence (and the scan's own overview, when AI recommendations wrote one),
    then Overall Risk Rating, Findings by Severity (a table), Graphical Summary
    (bars), Key Findings, Recommended Actions and, after a retest, Retest
    Status. The labels are bold lines, not headings: the Contents stay the
    template's. Counted as the programmatic report counts: an informational
    result or a closed finding is not an open vulnerability."""
    from docx.shared import Twips
    from docx.text.paragraph import Paragraph
    exec_p = next((p for p in body.iter(_q("w:p")) if " ".join(_text_of(p).split()) == "Executive Summary"), None)
    para_proto = next((p for p in body.iter(_q("w:p")) if _text_of(p).startswith("The Security Team of")), None)
    if exec_p is None or para_proto is None:
        return
    out = []

    def para(text, label=False):
        p = copy.deepcopy(para_proto)
        _set_paragraph_text(p, text, bold=True if label else None)
        if label:           # air above each part; its label stays with what follows
            fmt = Paragraph(p, None).paragraph_format
            fmt.space_before, fmt.space_after, fmt.keep_with_next = Twips(200), Twips(60), True
        out.append(p)

    sev_of = lambda f: str(X._vapt_plain_severity(f.get("severity")) or "").strip().upper()  # noqa: E731
    open_f = [f for f in active if not X._vapt_is_closed(f)]
    count = {s: sum(1 for f in open_f if sev_of(f) == s) for s in _SEV_WORD}
    closed_cnt = len(active) - len(open_f)
    narrative = meta.get("report_narrative") or {}

    para(X._vapt_overview_sentence(sum(count[s] for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")),
                                   count["INFO"], closed_cnt, retest=bool(rounds)))
    overview = str(narrative.get("overview") or "").strip()
    if overview:
        para(overview)

    # Overall Risk Rating: the worst open severity, the highest CVSS a scanner gave it.
    score, worst = X._vapt_overall(open_f)
    fill = _SEV_FILL.get(worst)
    para("Overall Risk Rating", label=True)
    widths = [3000, 2310, 3000, 2310]
    out.append(_summary_table(widths, [[
        _summary_cell(widths[0], [_summary_run("Overall risk", bold=True)], fill=_LABEL_FILL),
        _summary_cell(widths[1], [_summary_run(_SEV_WORD.get(worst, "None"), bold=True, color=_on(fill))], fill=fill),
        _summary_cell(widths[2], [_summary_run("Highest CVSS score", bold=True)], fill=_LABEL_FILL),
        _summary_cell(widths[3], [_summary_run(f"{score:.1f}" if score is not None else "Not scored")]),
    ]]))

    # Findings by Severity: the programmatic PDF's Tabular Summary.
    para("Findings by Severity", label=True)
    heads = [("Critical", _SEV_FILL["CRITICAL"]), ("High", _SEV_FILL["HIGH"]), ("Medium", _SEV_FILL["MEDIUM"]),
             ("Low", _SEV_FILL["LOW"]), ("Informational", _SEV_FILL["INFO"]), ("Open", _OPEN_FILL),
             ("Closed", _CLOSED_FILL), ("Total", _TOTAL_FILL)]
    vals = [count["CRITICAL"], count["HIGH"], count["MEDIUM"], count["LOW"], count["INFO"],
            len(open_f), closed_cnt, len(active)]
    widths = [1250, 1250, 1250, 1250, 1620, 1250, 1250, 1300]
    out.append(_summary_table(widths, [
        [_summary_cell(w, [_summary_run(h, bold=True, color=_on(f))], fill=f) for w, (h, f) in zip(widths, heads)],
        [_summary_cell(w, [_summary_run(str(v), bold=(i == len(vals) - 1))],
                       fill="F2F2F2" if i == len(vals) - 1 else None)
         for i, (w, v) in enumerate(zip(widths, vals))],
    ]))

    # Graphical Summary: the programmatic PDF's bars, each a run of shaded
    # spaces as long as its count -- text, so Word and LibreOffice draw it alike.
    para("Graphical Summary", label=True)
    bars = [(head, val, f) for (head, f), val in zip(heads[:7], vals[:7])]
    top = max([v for _, v, _ in bars] + [1])
    rows = []
    for head, val, colour in bars:
        n = max(1, round(_BAR_CHARS * val / top)) if val else 0
        runs = ([_summary_run(_NBSP * n, size=22, shade=colour, font="Courier New"),
                 _summary_run("  " + str(val), bold=True)] if n else [_summary_run("0")])
        rows.append([_summary_cell(2000, [_summary_run(head, bold=True)], align="left"),
                     _summary_cell(7360, runs, align="left")])
    out.append(_summary_table([2000, 7360], rows, borders=False))

    # Key Findings and Recommended Actions: the open vulnerabilities, worst first,
    # by their number in Detailed Observations.
    vulns = [(n, f) for n, f in enumerate(active, 1)
             if not X._vapt_is_closed(f) and sev_of(f) in X._VAPT_PRIORITY]
    vulns.sort(key=lambda nf: -X._VAPT_SEVERITY_RANK.get(sev_of(nf[1]), 0))

    para("Key Findings", label=True)
    if not vulns:
        para("No open vulnerability was found in this assessment.")
    for k, (n, f) in enumerate(vulns[:_KEY_MAX], 1):
        para(f"{k}. {_vuln_name(f, n)} - {_SEV_WORD[sev_of(f)]} (Vulnerability No. {n})")
    if len(vulns) > _KEY_MAX:
        more = len(vulns) - _KEY_MAX
        para(f"{more} more open vulnerabilit{'y is' if more == 1 else 'ies are'} listed under "
             f"List of Vulnerable Points.")

    para("Recommended Actions", label=True)
    written = str(narrative.get("recommendations") or "").strip()
    if written:
        for line in [x.strip() for x in written.splitlines() if x.strip()]:
            para(line)
    elif not vulns:
        para("No open vulnerability needs remediation in this assessment.")
    else:
        for k, (n, f) in enumerate(vulns[:_KEY_MAX], 1):
            sev = sev_of(f)
            action = X._vapt_first_action(f)
            para(f"{k}. {X._VAPT_PRIORITY[sev].split(',')[0]} ({_SEV_WORD[sev]}) - Vulnerability No. {n}"
                 + (f": {action}" if action else ""))
        if len(vulns) > _KEY_MAX:
            para("The remaining open vulnerabilities as each one's Recommendation says.")

    if rounds:
        para("Retest Status", label=True)
        para(X._vapt_retest_status_line(active, rounds))

    anchor = exec_p
    for el in out:
        anchor.addnext(el)
        anchor = el


def _fill_observation(doc, table, X, f, n, title, place, param, desc, cves, cwes, show_status, pic_width):
    """One "Vulnerability No. n" table, as the template lays it out. Its name
    carries its OWASP Top 10:2025 category and, under it, OWASP's sentence
    describing that category (src/backend/vapt/owasp2025.py). True when it
    quoted OWASP."""
    from src.backend.vapt import owasp2025
    generic = owasp2025.classify(cwes, title)
    tbl = table._tbl
    rows = _rows(tbl)
    _set_cell_text(_cells(rows[0])[0], f"Vulnerability No. {n}")
    sev = X._vapt_severity(f)
    score = X._vapt_score(f)
    sev_text = _SEV_WORD.get(sev, str(sev).title()) + (f" (CVSS {score:.1f})" if score is not None else "")
    poc = X._vapt_manual_poc(X._vapt_poc_ids(html.unescape(X.redact_pii(X.full_poc(str(
        f.get("evidence_snippet") or f.get("evidence") or f.get("evidence_quote") or f.get("poc") or "-")),
        redact_ip=False))), f)
    _head, remed, steps = X._vapt_remediation_parts(f)
    remed = html.unescape(X.redact_pii(remed, redact_ip=False))
    refs = []
    if cves:
        refs.append("CVE: " + ", ".join(cves))
    if cwes:
        refs.append("CWE: " + ", ".join(cwes))
    try:
        refs.append("OWASP: " + X._vapt_owasp(f, title, desc) + (f"; {generic['label']}" if generic else ""))
    except Exception:
        pass
    detail, background = X._vapt_desc_parts(desc)
    values = {
        "vulnerability name": [f"{title} ({generic['label']})", generic["definition"]] if generic else [title],
        "severity": [sev_text],
        "description": [x for x in re.split(r"\n\s*\n", (detail or desc) + ("\n\n" + background if background else ""))
                        if x.strip()] or ["-"],
        "location": [place or "-"],
        "impact": [_impact(f, desc)],
        "vulnerable parameter": [param or "-"],
        "references": refs or ["-"],
        "recommendation": [x for x in re.split(r"\n\s*\n", remed) if x.strip()] or ["-"],
    }
    if steps:
        values["recommendation"] += ["Steps:"] + [x for x in str(steps).splitlines() if x.strip()]
    sev_row = None
    for tr in rows[1:]:
        label = _label(tr).lower()
        cell = _cells(tr)[-1]
        if label.startswith("severity"):
            sev_row = tr
            _set_cell_text(cell, values["severity"])
            _set_fill(cell, _SEV_FILL.get(sev, "FFFFFF"))
        elif label.startswith("proof of concept"):
            _fill_poc(table, tr, X, f, poc, pic_width)
        else:
            key = next((k for k in values if label.startswith(k)), None)
            if key:
                _set_cell_text(cell, values[key])
    # A retest's report, or a closed finding: its status, under its severity.
    plain = copy.deepcopy(rows[1]) if len(rows) > 1 else None
    if show_status and sev_row is not None and plain is not None:
        tr = copy.deepcopy(plain)
        _set_cell_text(_cells(tr)[0], "Status")
        _set_cell_text(_cells(tr)[-1], X._vapt_final_status(f))
        sev_row.addnext(tr)
    # The fields the auditor added to it (Modify -> Add field), at its end.
    last = _rows(tbl)[-1]
    for name, value in (X._custom_fields(f) if plain is not None else []):
        tr = copy.deepcopy(plain)
        _set_cell_text(_cells(tr)[0], name)
        _set_cell_text(_cells(tr)[-1], value)
        last.addnext(tr)
        last = tr
    return bool(generic)


def _fill_poc(table, tr, X, f, poc, pic_width):
    """The proof: each part of the request / response / detail under its label,
    the raw traffic small and monospaced, then the screenshots, captioned."""
    from docx.text.paragraph import Paragraph
    tc = _cells(tr)[-1]
    first = _cell_paragraph(tc)
    rpr = _run_props(first)
    for extra in tc.findall(_q("w:p"))[1:]:
        tc.remove(extra)
    _clear_paragraph(first)
    paras = []
    for label, body_text in (X._poc_sections(poc) or [("", poc)]):
        if label:
            paras.append((label, True, False))
        for line in str(body_text or "").splitlines() or [""]:
            paras.append((line, False, True))
    if not paras:
        paras = [("-", False, False)]
    for k, (text, bold, code) in enumerate(paras):
        p = first if k == 0 else copy.deepcopy(first)
        _clear_paragraph(p)
        p.append(_make_run(text, rpr, bold=bold or None, font="Consolas" if code else None,
                           size_half_points=16 if code else None))
        if k:
            tc.append(p)
    cell = table.cell(list(table._tbl.findall(_q("w:tr"))).index(tr), len(_cells(tr)) - 1)
    for img_path, caption in X._vapt_screenshots(f, _images_of(f)):
        try:
            p = cell.add_paragraph()
            p.add_run().add_picture(X._embeddable_image(img_path), width=pic_width)
            cap = cell.add_paragraph()
            cap.add_run(caption).italic = True
        except Exception:
            cell.add_paragraph(f"[{caption} -- could not be embedded]")


def _images_of(f):
    """A finding's uploaded screenshots, as the Word report resolves them."""
    found = []
    candidates = [f.get("poc_image"), f.get("image_path"), f.get("extra_image")]
    for part in str(f.get("source_files") or f.get("evidence_source_file") or "").split(","):
        part = part.strip()
        if part.lower().endswith((".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".tif", ".tiff")):
            candidates.append(part)
    for p in candidates:
        if p and isinstance(p, str) and p not in found and os.path.exists(p):
            found.append(p)
    return found


# ── Contents: the page each heading is on ────────────────────────────────────
def set_toc_pages(docx_bytes, pdf_bytes):
    """The Contents page's numbers, read off a rendering of the document: each
    entry's heading, found on a page after the Contents page."""
    from docx import Document
    from pypdf import PdfReader
    try:
        raw = [pg.extract_text() or "" for pg in PdfReader(io.BytesIO(pdf_bytes)).pages]
    except Exception:
        return docx_bytes
    pages = [" ".join(t.split()).lower() for t in raw]
    # A heading is a line of its own. Found anywhere in a page's text, it was
    # also found in a sentence naming it: the Executive Summary's "... listed
    # under List of Vulnerable Points." put that entry a page early, and a
    # finding's text that says "exclusion" would have moved Exclusion's.
    lines = [{" ".join(x.split()).lower() for x in t.splitlines() if x.strip()} for t in raw]
    doc = Document(io.BytesIO(docx_bytes))
    sdt = doc.element.body.find(_q("w:sdt"))
    if sdt is None:
        return docx_bytes
    contents_page = next((i for i, t in enumerate(pages) if t.startswith("contents") or " contents " in t[:80]), 0)
    at = contents_page + 1
    changed = False
    for p in sdt.iter(_q("w:p")):
        instr = " ".join((x.text or "") for x in p.iter(_q("w:instrText")))
        if "PAGEREF" not in instr:
            continue
        # The entry's title: its text up to the field's result.
        runs = list(p.iter(_q("w:r")))
        title, in_result, result_ts = [], False, []
        depth = 0
        for r in runs:
            fc = r.find(_q("w:fldChar"))
            if fc is not None:
                kind = fc.get(_q("w:fldCharType"))
                if kind == "begin":
                    depth += 1
                elif kind == "separate" and "PAGEREF" in instr:
                    in_result = True
                elif kind == "end":
                    depth -= 1
                    in_result = False
                continue
            for t in r.findall(_q("w:t")):
                (result_ts if in_result else title).append(t)
        head = " ".join("".join(t.text or "" for t in title).split()).strip().lower()
        if not head or not result_ts:
            continue
        page = next((i for i in range(at, len(pages)) if head in lines[i]), None)
        if page is None:    # a heading the rendering wrapped onto two lines
            page = next((i for i in range(at, len(pages)) if head in pages[i]), None)
        if page is None:
            continue
        at = page
        result_ts[0].text = str(page + 1)
        for t in result_ts[1:]:
            t.text = ""
        changed = True
    if not changed:
        return docx_bytes
    out = io.BytesIO()
    doc.save(out)
    return out.getvalue()


def build(session_title, findings, resolved_list, status, comments="", custom_logo=None, metadata=None, pdf=False):
    """The report as Word bytes (pdf=False) or PDF bytes, on the template;
    None when there is no template, or (for a PDF) no LibreOffice.

    The Word report asks Word to number its Contents when it is opened (as
    the standard report does): Word's own pages, and no rendering here. The
    PDF is rendered twice: once to read each heading's page, once with them."""
    from src.backend.reports import export as X
    docx_bytes = build_docx(session_title, findings, resolved_list, status, comments, custom_logo, metadata,
                            update_fields=not pdf)
    if docx_bytes is None or not pdf:
        return docx_bytes
    first = X._docx_bytes_to_pdf(docx_bytes)
    if not first:
        return None
    return X._docx_bytes_to_pdf(set_toc_pages(docx_bytes, first)) or first
