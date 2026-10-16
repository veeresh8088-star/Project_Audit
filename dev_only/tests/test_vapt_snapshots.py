# -*- coding: utf-8 -*-
"""Screenshots as a VAPT finding's proof of concept (src/backend/vapt/snapshots.py).

A pentest report proves a finding with a screenshot and a caption. Each
picture of a Word, PDF or HTML report goes to the finding whose section it is
in, with the report's caption (else its alt text) as its description; logos
and icons are left out.
"""
import base64
import io

from PIL import Image

from src.backend.vapt import snapshots as snap

XSS = "Reflected Cross-Site Scripting"
SQLI = "SQL Injection in login"


def png(w, h, colour=(200, 30, 30)):
    buf = io.BytesIO()
    Image.new("RGB", (w, h), colour).save(buf, "PNG")
    return buf.getvalue()


def make_docx():
    """A pentest report: a logo, a findings table, then one section per finding
    with screenshots -- one captioned below, one described only by alt text."""
    import docx
    from docx.shared import Cm
    d = docx.Document()
    d.add_picture(io.BytesIO(png(60, 30, (0, 0, 200))), width=Cm(1.5))      # a logo: too small
    d.add_heading("Findings Summary", 1)
    t = d.add_table(rows=3, cols=5)
    for r, row in enumerate([("Sr. No", "Vulnerability", "Severity", "CVE/CWE", "Affected Host"),
                             ("1", XSS, "High", "CWE-79", "https://shop.test/search"),
                             ("2", SQLI, "Critical", "CWE-89", "https://shop.test/login")]):
        for c, v in enumerate(row):
            t.cell(r, c).text = v
    d.add_heading("1. " + XSS, 2)
    d.add_paragraph("The q parameter of /search is reflected without encoding. " * 3)
    d.add_picture(io.BytesIO(png(640, 360)), width=Cm(14))
    d.add_paragraph("Figure 1: Alert box after injecting <script>alert(1)</script> in q")
    d.add_heading("2. " + SQLI, 2)
    d.add_paragraph("The username field is concatenated into the SQL query. " * 3)
    shape = d.add_picture(io.BytesIO(png(640, 360, (30, 120, 30))), width=Cm(14))
    shape._inline.docPr.set("descr", "Login bypassed with ' OR 1=1--")
    d.add_paragraph("A second request confirms it.")
    d.add_picture(io.BytesIO(png(500, 300, (30, 30, 120))), width=Cm(12))
    d.add_paragraph("Screenshot 3: Users table dumped with UNION SELECT")
    out = io.BytesIO()
    d.save(out)
    return out.getvalue()


def make_pdf():
    from fpdf import FPDF
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Helvetica", size=12)
    pdf.cell(0, 8, "1. " + XSS, new_x="LMARGIN", new_y="NEXT")
    pdf.multi_cell(0, 6, "The q parameter of /search is reflected without encoding.", new_x="LMARGIN", new_y="NEXT")
    pdf.image(io.BytesIO(png(640, 360)), w=120)
    pdf.cell(0, 8, "Figure 1: Alert box after injecting a script in q", new_x="LMARGIN", new_y="NEXT")
    pdf.add_page()
    pdf.cell(0, 8, "2. " + SQLI, new_x="LMARGIN", new_y="NEXT")
    pdf.image(io.BytesIO(png(640, 360, (30, 120, 30))), w=120)
    pdf.cell(0, 8, "Figure 2: Login bypassed", new_x="LMARGIN", new_y="NEXT")
    return bytes(pdf.output())


FINDINGS = [{"title": XSS}, {"title": SQLI}]


def _by_title(result):
    return {f["title"]: result.get(id(f), []) for f in FINDINGS}


def test_a_word_report_gives_each_finding_its_screenshots_and_captions():
    got = _by_title(snap.from_report("report.docx", make_docx(), FINDINGS))
    assert [s["description"] for s in got[XSS]] == [
        "Alert box after injecting <script>alert(1)</script> in q"]
    assert [s["description"] for s in got[SQLI]] == [
        "Login bypassed with ' OR 1=1--", "Users table dumped with UNION SELECT"]
    assert all(s["ext"] == "png" and s["data"][:4] == b"\x89PNG" for s in got[XSS] + got[SQLI])


def test_the_logo_and_pictures_before_any_finding_are_left_out():
    got = _by_title(snap.from_report("report.docx", make_docx(), FINDINGS))
    assert len(got[XSS]) == 1 and len(got[SQLI]) == 2


def test_a_pdf_report_page_by_page():
    got = _by_title(snap.from_report("report.pdf", make_pdf(), FINDINGS))
    assert [s["description"] for s in got[XSS]] == ["Alert box after injecting a script in q"]
    assert [s["description"] for s in got[SQLI]] == ["Login bypassed"]
    assert got[XSS][0]["page"] == 1 and got[SQLI][0]["page"] == 2


def test_an_html_report_with_figures():
    b64 = base64.b64encode(png(400, 220)).decode()
    html = (f"<html><body><h2>{XSS}</h2><p>Reflected.</p>"
            f"<figure><img src='data:image/png;base64,{b64}'><figcaption>Alert box in Chrome</figcaption></figure>"
            f"<h2>{SQLI}</h2><p>No screenshot here.</p></body></html>")
    got = _by_title(snap.from_report("burp.html", html.encode(), FINDINGS))
    assert [s["description"] for s in got[XSS]] == ["Alert box in Chrome"] and got[SQLI] == []


def test_a_paragraph_that_mentions_another_finding_does_not_move_the_picture():
    items = [("text", XSS, None),
             ("text", "Unlike the " + SQLI + " finding, this one needs a victim to open a crafted link sent by the attacker.", None),
             ("image", png(400, 200), None, ""), ("text", "Figure 1: Alert", None)]
    got = snap.assign(items, FINDINGS)
    assert len(got.get(id(FINDINGS[0]), [])) == 1 and id(FINDINGS[1]) not in got


def test_other_image_formats_are_stored_as_png():
    buf = io.BytesIO()
    Image.new("RGB", (300, 200), (10, 10, 10)).save(buf, "BMP")
    data, ext, size = snap.as_png_or_jpeg(buf.getvalue())
    assert ext == "png" and data[:4] == b"\x89PNG" and size == (300, 200)
    assert snap.as_png_or_jpeg(b"not an image") is None


def test_an_unreadable_document_gives_none():
    assert snap.from_report("broken.docx", b"PK\x03\x04 nonsense", FINDINGS) == {}
