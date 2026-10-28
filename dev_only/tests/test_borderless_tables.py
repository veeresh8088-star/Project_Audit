# -*- coding: utf-8 -*-
"""A findings table set out in columns with no ruling lines, in every file type.

    pytest dev_only/tests/test_borderless_tables.py -v

A PDF's tables were found by their lines (pdfplumber), so a table drawn
without any came back as running text -- "SQL injection in login High
https://shop.test/login.php The user ..." -- and the report gave no finding.
The same table typed with spaces or tabs in a text file, a Word document or a
slide was not read either. Now: file_reader.extract_pdf_aligned_rows (PDF, by
each word's position) and generic_report_parser._aligned_groups (text).
"""
import io

import pytest
from docx import Document
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table

from src.backend.shared.file_reader import extract_pdf_aligned_rows
from src.backend.vapt.parsers import parse_tool_file
from test_vapt_generic_report import S, _scan  # noqa: F401  (S is a fixture)

ROWS = [("SQL injection in login", "High", "https://shop.test/login.php",
         "The user parameter of the login form is injectable and returns database errors."),
        ("Directory listing", "Low", "https://shop.test/backup/", "The folder lists its files."),
        ("Outdated Apache 2.4.29", "Medium", "https://shop.test/", "Apache 2.4.29 is end of life. CVE-2019-0211")]
HEAD = ("Vulnerability", "Severity", "URL", "Description")


def _pdf(rows, wrap=True, valign="BOTTOM", before="Scan report", after="The tester confirmed each finding by hand."):
    """`valign`: where a cell's text sits in a taller row -- ReportLab's default
    is the bottom, a word processor's the top."""
    st = getSampleStyleSheet()
    cell = (lambda t: Paragraph(t, st["Normal"])) if wrap else (lambda t: t)
    data = [list(HEAD)] + [[cell(c) for c in r] for r in rows]
    b = io.BytesIO()
    SimpleDocTemplate(b, pagesize=A4).build([
        Paragraph(before, st["Title"]),
        # No grid: no lines at all.
        Table(data, colWidths=[150, 55, 120, 160], style=[("VALIGN", (0, 0), (-1, -1), valign)]),
        Spacer(1, 24), Paragraph(after, st["Normal"])])
    return b.getvalue()


def _check(rows, want=ROWS):
    got = {r.control_name: r for r in rows}
    for title, sev, url, desc in want:
        r = got.get(title)
        assert r is not None, (title, sorted(got))
        assert r.severity == sev.upper(), (title, r.severity)
        assert url in (r.evidence_snippet or ""), (title, (r.evidence_snippet or "")[:200])
        assert desc.split(".")[0] in (r.description or ""), (title, r.description)
    assert len(got) == len(want), sorted(got)


@pytest.mark.parametrize("valign", ["BOTTOM", "TOP", "MIDDLE"])
def test_pdf_rows_are_cut_at_the_header_columns(valign):
    rows = extract_pdf_aligned_rows(_pdf(ROWS, valign=valign))
    assert rows[0] == "Vulnerability | Severity | URL | Description"
    assert rows[1] == ("SQL injection in login | High | https://shop.test/login.php | "
                       "The user parameter of the login form is injectable and returns database errors.")
    assert rows[2] == "Directory listing | Low | https://shop.test/backup/ | The folder lists its files."
    assert len(rows) == 4                                              # not the prose after it


@pytest.mark.parametrize("valign", ["BOTTOM", "TOP"])
def test_import_manual_findings_reads_the_same_table(valign):
    from src.backend.vapt import manual_report
    got = {f["title"]: f for f in manual_report.read_report("findings.pdf", _pdf(ROWS, valign=valign))["findings"]}
    assert sorted(got) == sorted(r[0] for r in ROWS)
    for title, sev, url, desc in ROWS:
        assert (got[title]["severity"], got[title]["target"]) == (sev.upper(), url)
        assert got[title]["description"].startswith(desc.split(".")[0])


@pytest.mark.parametrize("valign", ["BOTTOM", "TOP"])
def test_a_pdf_table_without_lines_through_the_scan(S, tmp_path, valign):
    result, rows = _scan(S, tmp_path, "nolines-pdf-" + valign, [("report.pdf", _pdf(ROWS, valign=valign))])
    _check(rows)
    assert result["notice"] == ""


def test_a_long_table_over_several_pages(S, tmp_path):
    many = [(f"Weak cipher suite {n}", ("High", "Medium", "Low")[n % 3], f"https://h{n}.test/",
             f"Cipher suite {n} is weak.") for n in range(1, 61)]
    result, rows = _scan(S, tmp_path, "nolines-long", [("long.pdf", _pdf(many, wrap=False))])
    _check(rows, many)


def _text_table(sep):
    if sep == "\t":
        lines = ["\t".join(HEAD)] + ["\t".join(r) for r in ROWS]
    else:
        w = [26, 10, 30]
        fmt = lambda cells: "".join(c.ljust(w[i]) for i, c in enumerate(cells[:3])) + cells[3]
        lines = [fmt(HEAD)] + [fmt(r) for r in ROWS]
    return "Findings\n\n" + "\n".join(lines) + "\n\nThe tester confirmed each finding by hand.\n"


@pytest.mark.parametrize("sep", ["  ", "\t"], ids=["spaces", "tabs"])
def test_a_text_file_table(S, tmp_path, sep):
    result, rows = _scan(S, tmp_path, "nolines-txt-" + str(len(sep)), [("findings.txt", _text_table(sep).encode())])
    _check(rows)


@pytest.mark.parametrize("sep", ["  ", "\t"], ids=["spaces", "tabs"])
def test_a_word_document_table_typed_in_paragraphs(S, tmp_path, sep):
    d = Document()
    for line in _text_table(sep).splitlines():
        d.add_paragraph(line)
    b = io.BytesIO()
    d.save(b)
    result, rows = _scan(S, tmp_path, "nolines-docx-" + str(len(sep)), [("findings.docx", b.getvalue())])
    _check(rows)


def test_a_slide_table_typed_with_tabs(S, tmp_path):
    from pptx import Presentation
    from pptx.util import Inches
    p = Presentation()
    tf = p.slides.add_slide(p.slide_layouts[6]).shapes.add_textbox(Inches(0.3), Inches(0.3), Inches(9), Inches(6)).text_frame
    lines = _text_table("\t").splitlines()
    tf.text = lines[0]
    for line in lines[1:]:
        tf.add_paragraph().text = line
    b = io.BytesIO()
    p.save(b)
    result, rows = _scan(S, tmp_path, "nolines-pptx", [("findings.pptx", b.getvalue())])
    _check(rows)


@pytest.mark.parametrize("text", [
    # A host list: no issue column.
    "Host            IP              Owner\nweb01           10.0.0.5        Ops\ndb01            10.0.0.6        DBA\n",
    # Prose with wide spaces, no header.
    "The scan ran on Monday.    Nothing was found.\nIt ended at noon.    See the ticket.\n",
])
def test_not_a_findings_table_is_not_read(text):
    a, i = parse_tool_file("notes.txt", text, framework="vapt")
    assert not a and not (i or [])


def test_a_pdf_without_a_findings_table_gives_no_rows():
    st = getSampleStyleSheet()
    b = io.BytesIO()
    SimpleDocTemplate(b, pagesize=A4).build([Paragraph("Meeting notes", st["Title"]),
                                             Table([["Name", "Role", "Phone"], ["A. Rao", "Tester", "123"]])])
    assert extract_pdf_aligned_rows(b.getvalue()) == []
