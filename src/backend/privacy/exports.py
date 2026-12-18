# -*- coding: utf-8 -*-
"""Reports of the privacy modules: an assessment or DPIA as PDF, Word or CSV; a policy as PDF or Word;
a policy's change notice as HTML or PDF.

Each takes a plain dict the API builds (api/privacy.py: _assessment_report_data), so what a report
says is what the page shows. PDF text uses the standard Helvetica font, as the other reports do
(reports/export.py), so characters outside Windows-1252 are replaced.
"""
import csv
import io
from typing import Dict, List

from . import policies as pol

_KIND_TITLE = {"assessment": "Assessment report", "dpia": "Data Protection Impact Assessment report",
               "vendor": "Vendor (Data Processor) assessment report"}
_NAVY = "#1F4E79"


def _t(s) -> str:
    """Text the PDF's standard font can draw."""
    s = "" if s is None else str(s)
    s = (s.replace("\u2192", "->").replace("\u2264", "<=").replace("\u2265", ">=").replace("\u20b9", "Rs ")
         .replace("\u2713", "v").replace("\u2715", "x"))
    return s.encode("cp1252", "replace").decode("cp1252")


def _x(s) -> str:
    """Escaped for a reportlab Paragraph."""
    return _t(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


# ── PDF ──────────────────────────────────────────────────────────────────────
def _pdf_kit():
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import cm
    st = {
        "title": ParagraphStyle("t", fontName="Helvetica-Bold", fontSize=16, leading=20, spaceAfter=4,
                                textColor=colors.HexColor(_NAVY)),
        "sub": ParagraphStyle("s", fontName="Helvetica", fontSize=9.5, leading=13, textColor=colors.HexColor("#444444"),
                              spaceAfter=8),
        "h1": ParagraphStyle("h1", fontName="Helvetica-Bold", fontSize=12.5, leading=16, spaceBefore=12, spaceAfter=5,
                             textColor=colors.HexColor(_NAVY)),
        "h2": ParagraphStyle("h2", fontName="Helvetica-Bold", fontSize=10.5, leading=14, spaceBefore=8, spaceAfter=3),
        "p": ParagraphStyle("p", fontName="Helvetica", fontSize=9, leading=12, spaceAfter=4),
        "li": ParagraphStyle("li", fontName="Helvetica", fontSize=9, leading=12, leftIndent=12, firstLineIndent=-8,
                             spaceAfter=2),
        "cell": ParagraphStyle("c", fontName="Helvetica", fontSize=7.8, leading=9.6),
        "cellb": ParagraphStyle("cb", fontName="Helvetica-Bold", fontSize=7.8, leading=9.6),
        "small": ParagraphStyle("sm", fontName="Helvetica", fontSize=7.5, leading=9.5, textColor=colors.HexColor("#555555")),
    }
    return colors, A4, cm, st


def _table(rows: List[List[str]], widths, st, colors, header=True, fills=None):
    from reportlab.platypus import Paragraph, Table, TableStyle
    data = []
    for i, r in enumerate(rows):
        style = st["cellb"] if (header and i == 0) else st["cell"]
        data.append([Paragraph(_x(c), style) for c in r])
    t = Table(data, colWidths=widths, repeatRows=1 if header else 0)
    ts = [("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#999999")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
          ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3)]
    if header:
        ts.append(("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#DCE6F1")))
    for (c, r, col) in (fills or []):
        ts.append(("BACKGROUND", (c, r), (c, r), colors.HexColor(col)))
    t.setStyle(TableStyle(ts))
    return t


def _heat_rows(grid, cfg, colors_list):
    """5x5 table rows (impact 5 at the top) and the fill of each cell from its level."""
    from .risk import level
    rows = [["Impact \\ Likelihood"] + [f"{i} {cfg['likelihood_labels'][i - 1]}" for i in range(1, 6)]]
    fills = []
    for ri, im in enumerate(range(5, 0, -1), 1):
        row = [f"{im} {cfg['impact_labels'][im - 1]}"]
        for li in range(1, 6):
            n = grid[im - 1][li - 1]
            row.append(str(n) if n else "")
            fills.append((li, ri, level(li * im, cfg)["color"]))
        rows.append(row)
    return rows, fills


def _footer(org_name: str):
    def draw(c, d):
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.units import cm
        c.saveState()
        c.setFont("Helvetica", 7)
        c.setFillGray(0.4)
        c.drawString(1.6 * cm, 0.9 * cm, _t(f"{org_name} | AISecurityAuditOps privacy module"))
        c.drawRightString(A4[0] - 1.6 * cm, 0.9 * cm, f"Page {d.page}")
        c.restoreState()
    return draw


def assessment_pdf(d: Dict) -> bytes:
    from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer
    colors, A4, cm, st = _pdf_kit()
    W = A4[0] - 3.2 * cm
    f = [Paragraph(_x(_KIND_TITLE.get(d["kind"], "Assessment report")), st["sub"]),
         Paragraph(_x(d["title"]), st["title"]),
         Paragraph(_x(f"{d['template_name']} (version {d['template_version']}) | Status: {d['status_label']} | "
                      f"Generated {d['generated_at']}"), st["sub"])]
    meta = [["Field", "Value"],
            ["Owner", d.get("owner") or "-"], ["Approver", d.get("approver") or "-"],
            ["Reviewers", ", ".join(f"{r['username']} ({r['role']})" for r in d.get("reviewers", [])) or "-"],
            ["Due date", d.get("due_date") or "-"], ["Recurrence", d.get("recurrence_label") or "None"],
            ["Created", d.get("created_at") or "-"],
            ["Submitted", f"{d.get('submitted_at') or '-'} {('by ' + d['submitted_by']) if d.get('submitted_by') else ''}"],
            ["Approved", d.get("approved_at") or "-"],
            ["Answered", f"{d['progress']['answered']} of {d['progress']['total']} questions shown"],
            ["Questionnaire risk score", (f"{d['score']:g} / 100 ({d['score_level']})" if d.get("score") is not None else "-")]]
    if d.get("consent_ref"):
        meta.append(["Consent reference", d["consent_ref"]])
    if d.get("needs_review"):
        meta.append(["Re-assessment needed", d.get("review_reason") or "yes"])
    f.append(_table(meta, [4.2 * cm, W - 4.2 * cm], st, colors))

    if d.get("links"):
        f.append(Paragraph("Processing covered", st["h1"]))
        rows = [["Linked to", "Entries"]]
        for label, names in d["links"]:
            rows.append([label, "; ".join(names) or "-"])
        f.append(_table(rows, [4.2 * cm, W - 4.2 * cm], st, colors))

    if d.get("approvals") or d.get("reviewers"):
        f.append(Paragraph("Reviews and approvals", st["h1"]))
        rows = [["Reviewer", "Role", "Decision", "When"]]
        done = {a["username"]: a for a in d.get("approvals", [])}
        for r in d.get("reviewers", []) or [{"username": d.get("approver") or "-", "role": "Approver"}]:
            a = done.get(r["username"])
            rows.append([r["username"], r.get("role", ""), "Approved" if a else "Pending", a["at"] if a else ""])
        f.append(_table(rows, [4.5 * cm, 4 * cm, 3 * cm, W - 11.5 * cm], st, colors))

    f.append(Paragraph("Questions and answers", st["h1"]))
    for s in d["sections"]:
        rows = [["#", "Question", "Answer", "Status"]]
        for i, q in enumerate(s["questions"], 1):
            qtext = q["text"] + (f"  [{q['reference']}]" if q.get("reference") else "")
            ans = q["answer_text"] or ("-" if q["visible"] else "(not shown for these answers)")
            extra = []
            if q.get("attachments"):
                extra.append("Files: " + ", ".join(q["attachments"]))
            if q.get("comments"):
                extra.append(f"{q['comments']} comment(s)")
            if extra:
                ans += "\n" + "; ".join(extra)
            who = q["status_label"] + (f" ({q['answered_by']})" if q.get("answered_by") else "")
            rows.append([str(i), qtext, ans, who])
        f.append(KeepTogether([Paragraph(_x(s["title"]), st["h2"]),
                               _table(rows, [0.7 * cm, 7.6 * cm, 5.4 * cm, W - 13.7 * cm], st, colors)]))

    f.append(Paragraph("Risk register", st["h1"]))
    if d["risks"]:
        rows = [["Risk", "Category", "Inherent", "Treatment", "Residual", "Status"]]
        fills = []
        for ri, r in enumerate(d["risks"], 1):
            rows.append([r["title"], r.get("category") or "-",
                         f"L{r['likelihood']} x I{r['impact']} = {r['inherent']} ({r['inherent_level']})",
                         (r.get("mitigation") or "-") + (f"\nOwner: {r['owner']}" if r.get("owner") else "")
                         + (f", due {r['due_date']}" if r.get("due_date") else ""),
                         f"{r['residual']} ({r['residual_level']})" if r.get("residual") else "not set",
                         r["status_label"]])
            fills.append((2, ri, r["inherent_color"]))
            if r.get("residual"):
                fills.append((4, ri, r["residual_color"]))
        f.append(_table(rows, [4.6 * cm, 2.6 * cm, 2.6 * cm, 4.2 * cm, 2.0 * cm, W - 16.0 * cm], st, colors,
                        fills=fills))
        s = d["risk_summary"]
        f.append(Paragraph(_x("Before treatment: " + ", ".join(f"{k} {v}" for k, v in s["inherent"].items())
                              + ". After treatment: " + ", ".join(f"{k} {v}" for k, v in s["residual"].items()) + "."),
                           st["small"]))
        for label, grid in (("Heat map - inherent risk", d["heat_inherent"]), ("Heat map - residual risk", d["heat_residual"])):
            rows, fills = _heat_rows(grid, d["config"], colors)
            f.append(KeepTogether([Paragraph(label, st["h2"]),
                                   _table(rows, [3.4 * cm] + [(W - 3.4 * cm) / 5] * 5, st, colors, fills=fills)]))
    else:
        f.append(Paragraph("No risks recorded.", st["p"]))

    if d.get("events"):
        f.append(Paragraph("Audit trail", st["h1"]))
        rows = [["When (UTC)", "Who", "What"]] + [[e["at"], e["actor"] or "-", e["text"]] for e in d["events"]]
        f.append(_table(rows, [3.4 * cm, 3.6 * cm, W - 7.0 * cm], st, colors))

    buf = io.BytesIO()
    SimpleDocTemplate(buf, pagesize=A4, leftMargin=1.6 * cm, rightMargin=1.6 * cm, topMargin=1.4 * cm,
                      bottomMargin=1.5 * cm, title=_t(d["title"]), author=_t(d.get("org") or "")).build(
        f, onFirstPage=_footer(d.get("org") or ""), onLaterPages=_footer(d.get("org") or ""))
    return buf.getvalue()


# ── Word ─────────────────────────────────────────────────────────────────────
def _docx_table(doc, rows, widths_cm=None, fills=None):
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Cm, Pt
    t = doc.add_table(rows=len(rows), cols=len(rows[0]))
    t.style = "Table Grid"
    for i, r in enumerate(rows):
        for j, val in enumerate(r):
            cell = t.cell(i, j)
            cell.text = str(val if val is not None else "")
            for p in cell.paragraphs:
                for run in p.runs:
                    run.font.size = Pt(8.5)
                    run.font.bold = (i == 0)
            if i == 0 or (fills and (j, i) in fills):
                shd = OxmlElement("w:shd")
                shd.set(qn("w:val"), "clear")
                shd.set(qn("w:color"), "auto")
                shd.set(qn("w:fill"), ("DCE6F1" if i == 0 else fills[(j, i)].lstrip("#")))
                cell._tc.get_or_add_tcPr().append(shd)
            if widths_cm:
                cell.width = Cm(widths_cm[j])
    return t


def _docx_base():
    from docx import Document
    from docx.shared import Pt
    doc = Document()
    st = doc.styles["Normal"]
    st.font.name = "Calibri"
    st.font.size = Pt(10)
    return doc


def assessment_docx(d: Dict) -> bytes:
    doc = _docx_base()
    doc.add_paragraph(_KIND_TITLE.get(d["kind"], "Assessment report"))
    doc.add_heading(d["title"], level=0)
    doc.add_paragraph(f"{d['template_name']} (version {d['template_version']}) | Status: {d['status_label']} | "
                      f"Generated {d['generated_at']}")
    meta = [["Field", "Value"], ["Owner", d.get("owner") or "-"], ["Approver", d.get("approver") or "-"],
            ["Reviewers", ", ".join(f"{r['username']} ({r['role']})" for r in d.get("reviewers", [])) or "-"],
            ["Due date", d.get("due_date") or "-"], ["Recurrence", d.get("recurrence_label") or "None"],
            ["Submitted", f"{d.get('submitted_at') or '-'} {('by ' + d['submitted_by']) if d.get('submitted_by') else ''}"],
            ["Approved", d.get("approved_at") or "-"],
            ["Answered", f"{d['progress']['answered']} of {d['progress']['total']} questions shown"],
            ["Questionnaire risk score", (f"{d['score']:g} / 100 ({d['score_level']})" if d.get("score") is not None else "-")]]
    if d.get("consent_ref"):
        meta.append(["Consent reference", d["consent_ref"]])
    _docx_table(doc, meta, [4.5, 12])
    if d.get("links"):
        doc.add_heading("Processing covered", level=1)
        _docx_table(doc, [["Linked to", "Entries"]] + [[l, "; ".join(n) or "-"] for l, n in d["links"]], [4.5, 12])
    if d.get("approvals") or d.get("reviewers"):
        doc.add_heading("Reviews and approvals", level=1)
        done = {a["username"]: a for a in d.get("approvals", [])}
        rows = [["Reviewer", "Role", "Decision", "When"]]
        for r in d.get("reviewers", []) or [{"username": d.get("approver") or "-", "role": "Approver"}]:
            a = done.get(r["username"])
            rows.append([r["username"], r.get("role", ""), "Approved" if a else "Pending", a["at"] if a else ""])
        _docx_table(doc, rows)
    doc.add_heading("Questions and answers", level=1)
    for s in d["sections"]:
        doc.add_heading(s["title"], level=2)
        rows = [["#", "Question", "Answer", "Status"]]
        for i, q in enumerate(s["questions"], 1):
            ans = q["answer_text"] or ("-" if q["visible"] else "(not shown for these answers)")
            if q.get("attachments"):
                ans += "\nFiles: " + ", ".join(q["attachments"])
            rows.append([str(i), q["text"] + (f"  [{q['reference']}]" if q.get("reference") else ""), ans,
                         q["status_label"] + (f" ({q['answered_by']})" if q.get("answered_by") else "")])
        _docx_table(doc, rows, [0.8, 7.5, 5.5, 3])
    doc.add_heading("Risk register", level=1)
    if d["risks"]:
        rows, fills = [["Risk", "Category", "Inherent", "Treatment", "Residual", "Status"]], {}
        for ri, r in enumerate(d["risks"], 1):
            rows.append([r["title"], r.get("category") or "-",
                         f"L{r['likelihood']} x I{r['impact']} = {r['inherent']} ({r['inherent_level']})",
                         (r.get("mitigation") or "-") + (f"\nOwner: {r['owner']}" if r.get("owner") else ""),
                         f"{r['residual']} ({r['residual_level']})" if r.get("residual") else "not set",
                         r["status_label"]])
            fills[(2, ri)] = r["inherent_color"]
            if r.get("residual"):
                fills[(4, ri)] = r["residual_color"]
        _docx_table(doc, rows, fills=fills)
        for label, grid in (("Heat map - inherent risk", d["heat_inherent"]), ("Heat map - residual risk", d["heat_residual"])):
            doc.add_heading(label, level=2)
            rows, f = _heat_rows(grid, d["config"], None)
            _docx_table(doc, rows, fills={(c, r): col for c, r, col in f})
    else:
        doc.add_paragraph("No risks recorded.")
    if d.get("events"):
        doc.add_heading("Audit trail", level=1)
        _docx_table(doc, [["When (UTC)", "Who", "What"]] + [[e["at"], e["actor"] or "-", e["text"]] for e in d["events"]],
                    [3.5, 3.5, 9.5])
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


# ── CSV ──────────────────────────────────────────────────────────────────────
CSV_COLUMNS = ["Record", "Section / category", "Key", "Question / risk", "Reference", "Answer", "Status",
               "Assigned to / owner", "Answered by", "Answered at", "Comments", "Attachments", "Likelihood",
               "Impact", "Inherent score", "Inherent level", "Mitigation", "Residual score", "Residual level"]


def assessment_csv(d: Dict) -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(CSV_COLUMNS)
    for s in d["sections"]:
        for q in s["questions"]:
            w.writerow(["answer", s["title"], q["key"], q["text"], q.get("reference", ""),
                        q["answer_text"] if q["visible"] else "(not shown)", q["status_label"],
                        q.get("assignee", ""), q.get("answered_by", ""), q.get("answered_at", ""),
                        q.get("comments", 0), "; ".join(q.get("attachments", [])), "", "", "", "", "", "", ""])
    for r in d["risks"]:
        w.writerow(["risk", r.get("category", ""), r["id"], r["title"], "", "", r["status_label"], r.get("owner", ""),
                    "", "", "", "", r["likelihood"], r["impact"], r["inherent"], r["inherent_level"],
                    r.get("mitigation", ""), r.get("residual") or "", r.get("residual_level") or ""])
    return ("\ufeff" + buf.getvalue()).encode("utf-8")


# ── Policies ─────────────────────────────────────────────────────────────────
def policy_pdf(title: str, body: str, footer: str, org_name: str = "") -> bytes:
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer
    colors, A4, cm, st = _pdf_kit()
    f = []
    for kind, text in pol.blocks(body):
        if kind == "h1":
            f.append(Paragraph(_x(text), st["title"]))
        elif kind == "h2":
            f.append(Paragraph(_x(text), st["h1"]))
        elif kind == "li":
            f.append(Paragraph("&bull;&nbsp;" + _x(text), st["li"]))
        else:
            f.append(Paragraph(_x(text), st["p"]))
    f += [Spacer(1, 10), Paragraph(_x(footer), st["small"])]
    buf = io.BytesIO()
    SimpleDocTemplate(buf, pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm, topMargin=1.6 * cm,
                      bottomMargin=1.6 * cm, title=_t(title), author=_t(org_name)).build(
        f, onFirstPage=_footer(org_name), onLaterPages=_footer(org_name))
    return buf.getvalue()


def policy_docx(title: str, body: str, footer: str) -> bytes:
    doc = _docx_base()
    for kind, text in pol.blocks(body):
        if kind == "h1":
            doc.add_heading(text, level=0)
        elif kind == "h2":
            doc.add_heading(text, level=1)
        elif kind == "li":
            doc.add_paragraph(text, style="List Bullet")
        else:
            doc.add_paragraph(text)
    doc.add_paragraph(footer).runs[0].italic = True
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


def change_notice_text(title: str, new_v: int, old_v, published_at: str, summary: str, blocks_: List[dict]) -> str:
    """The change notice in the policy text format (exported as HTML or PDF)."""
    added, removed = pol.diff_counts(blocks_)
    lines = [f"# Changes to {title}", "",
             f"Version {new_v} was published on {published_at}" + (f" and replaces version {old_v}." if old_v else "."),
             ""]
    if summary:
        lines += ["## Summary of the changes", "", summary, ""]
    lines += ["## What changed", "", f"{added} line(s) added or changed, {removed} line(s) removed or replaced.", ""]
    for b in blocks_:
        if b["op"] == "equal":
            continue
        for ln in b["old"]:
            if ln.strip():
                lines.append(f"- Removed: {ln.strip().lstrip('#- ').strip()}")
        for ln in b["new"]:
            if ln.strip():
                lines.append(f"- Added: {ln.strip().lstrip('#- ').strip()}")
    return "\n".join(lines)
