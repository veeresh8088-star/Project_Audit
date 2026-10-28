# -*- coding: utf-8 -*-
"""A VAPT finding read from a screenshot shows the screenshot, not the words
OCR read in it -- and a screenshot works in every file type it arrives in.

    pytest dev_only/tests/test_vapt_screenshot_poc.py -v

Found on a throwaway server, 25 uploads and 3 imports (2026-10-26):
  - an nmap screenshot (.png .jpg .jpeg .webp .bmp .tiff .tif, or in a .zip)
    gave its finding with the screenshot, and beside it "Plugin Output: 23/tcp
    open telnet Linux telnetd" -- the words OCR read -- and the same words in
    the description, on the card and in both reports. A Burp screenshot no
    scanner wrote: all its OCR text, misread ("admin'--" as "admin' =");
  - a .gif was not read; a screenshot pasted on its own into Word, PDF,
    PowerPoint or HTML gave nothing, while the same picture as .png gave the
    finding;
  - a PowerPoint report: its last table row ran on into the slides after it,
    words from its screenshots included, and no screenshot was attached; an
    HTML report gave nothing; an Excel report's screenshots were dropped (scan
    and Import); a .zip of a .png, a .webp and a .nessus kept only the .png.

The OCR itself is stubbed here (the screenshots are plain colours); the live
run reads real ones.
"""
import base64
import io
import os

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from PIL import Image
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import src.backend.api.audit as audit_ep
import src.backend.jobs.runner as worker
from src.backend.shared import file_reader
from src.backend.vapt import snapshots as snap
from src.backend.vapt.parsers import ocr_text
from src.backend.vapt.parsers.finding_schema import Finding as ParsedFinding
from src.database.db import AuditReport, Base, EvidenceFile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
XSS, SQLI = "Reflected Cross-Site Scripting", "SQL Injection in login"
NMAP = (200, 30, 30)            # the colour of the "nmap console" screenshot
BURP = (30, 30, 160)            # a Burp screenshot no scanner wrote
NMAP_LINE = "23/tcp open telnet Linux telnetd"
BURP_WORDS = "Burp Suite Professional - Repeater\nPOST /login HTTP/1.1\nSigned in as administrator Ref QZX7731"
HEAD = ["Sr. No", "Vulnerability", "Severity", "CVE/CWE", "Affected Host"]
ROWS = [["1", XSS, "High", "CWE-79", "https://shop.test/search"],
        ["2", SQLI, "Critical", "CWE-89", "https://shop.test/login"]]


def png(colour, size=(640, 360), fmt="PNG"):
    buf = io.BytesIO()
    Image.new("RGB", size, colour).save(buf, fmt)
    return buf.getvalue()


# ── the screenshots, read: stubbed OCR ──────────────────────────────────────

def _fake_findings_from_image(image_bytes, fname, framework="", first_text=None):
    """The nmap colour gives the Telnet finding; anything else is a Burp
    screenshot no parser recognises."""
    _fake_findings_from_image.seen.append((fname, image_bytes[:8]))
    r, _g, b = Image.open(io.BytesIO(image_bytes)).convert("RGB").getpixel((5, 5))
    if r > 150 and b < 100:                           # the nmap red, however the format stored it
        return [ParsedFinding(title="Nmap: Cleartext Remote Login Service (Telnet) (23/tcp)", severity="HIGH",
                              target="10.20.30.40", source_tool="Nmap", evidence=NMAP_LINE,
                              description=f"Nmap detection on target 10.20.30.40 port 23/tcp: {NMAP_LINE}")], NMAP_LINE
    return [], BURP_WORDS


_fake_findings_from_image.seen = []


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)                       # screenshots go under ./data/evidence
    eng = create_engine("sqlite:///" + str(tmp_path / "shots.db"))
    Base.metadata.create_all(eng)
    S = sessionmaker(bind=eng)
    monkeypatch.setattr(worker, "SessionLocal", S)
    monkeypatch.setattr(audit_ep, "SessionLocal", S)
    monkeypatch.setattr(audit_ep, "_require_auth", lambda _r: {"username": "lead.auditor", "role": "admin"})
    monkeypatch.setattr(audit_ep, "_assert_session_access", lambda *a, **k: None)
    monkeypatch.setattr(audit_ep, "log_system_event", lambda *a, **k: None)
    monkeypatch.setattr(worker, "log_system_event", lambda *a, **k: None)
    _fake_findings_from_image.seen = []
    monkeypatch.setattr(ocr_text, "findings_from_image", _fake_findings_from_image)
    real = worker.extract_text
    # An uploaded image's first OCR reading: the stub reads it instead.
    monkeypatch.setattr(worker, "extract_text", lambda f, **kw: "" if f.name.lower().endswith(
        (".png", ".jpg", ".jpeg", ".webp", ".bmp", ".tif", ".tiff")) else real(f, **kw))
    app = FastAPI()
    app.include_router(audit_ep.router, prefix="/api")
    return {"S": S, "client": TestClient(app), "tmp": tmp_path}


def scan(env, files, sid="vapt-shots", framework="VAPT Framework Controls"):
    """Uploads `files` [(name, bytes)] to a new session, scans them; returns
    (findings as the page gets them, the notice)."""
    s = env["S"]()
    rep = AuditReport(session_id=sid, session_title=sid, framework=framework, created_by="a")
    s.add(rep)
    s.flush()
    for name, data in files:
        path = env["tmp"] / name
        path.write_bytes(data)
        s.add(EvidenceFile(report_id=rep.id, filename=name, file_path=str(path), is_deleted=False))
    s.commit()
    s.close()
    worker._run_fast_technical_vapt_bg(sid, [{"name": n, "bytes": d, "text": None} for n, d in files],
                                       set(), {}, framework=framework, ai_recommendations=False)
    with worker._bg_lock:
        res = worker._bg_results.pop(sid, {}) or {}
    found = env["client"].get(f"/api/audit/findings?session_id={sid}&include_info=true").json()["findings"]
    return found, res.get("notice") or ""


def words_of(f):
    return "\n".join(str(f.get(k) or "") for k in ("evidence_snippet", "description", "control_name"))


# ── a screenshot uploaded on its own ────────────────────────────────────────

def test_the_screenshot_is_the_proof_not_the_words_read_from_it(env):
    found, _ = scan(env, [("nmap_console.png", png(NMAP))])
    [f] = found
    assert f["control_name"].startswith("Nmap: Cleartext Remote Login Service (Telnet)")
    assert NMAP_LINE not in f["evidence_snippet"] and "Plugin Output" not in f["evidence_snippet"]
    assert "Target Host: 10.20.30.40" in f["evidence_snippet"] and "Nmap" in f["evidence_snippet"]
    assert f["description"] == "Nmap detection on target 10.20.30.40 port 23/tcp."
    assert [(s["id"], s["source"]) for s in f["poc_snapshots"]] == [("source", "scan")]


def test_the_ai_assistant_is_told_what_the_screenshot_says(env):
    """Shown nowhere, the words read from the screenshot are kept for the AI
    Assistant, which cannot see the picture."""
    from src.backend.api.audit import _chat_finding_line
    from src.database.db import Finding
    found, _ = scan(env, [("nmap_console.png", png(NMAP))])
    assert "poc_screenshot_text" not in found[0], "the page is not sent them"
    s = env["S"]()
    row = s.get(Finding, found[0]["id"])
    s.close()
    assert row.poc_screenshot_text == NMAP_LINE
    line = _chat_finding_line(row, is_scan=True)
    assert f"Screenshot text (read by OCR, may hold misreadings): {NMAP_LINE}" in line
    # A finding no screenshot proves carries no such line.
    row.poc_screenshot_text = None
    assert "Screenshot text" not in _chat_finding_line(row, is_scan=True)


def test_a_screenshot_no_scanner_wrote_is_shown_without_its_words(env):
    found, _ = scan(env, [("burp_repeater.png", png(BURP))])
    [f] = found
    assert f["control_name"].startswith("Screenshot for auditor review (burp_repeater.png)")
    assert "QZX7731" not in words_of(f) and "Plugin Output" not in f["evidence_snippet"]
    assert f["evidence_snippet"].count("Scanner:") == 1
    assert [s["source"] for s in f["poc_snapshots"]] == ["scan"]


@pytest.mark.parametrize("ext,fmt", [("jpg", "JPEG"), ("webp", "WEBP"), ("bmp", "BMP"), ("tif", "TIFF"),
                                     ("gif", "GIF")])
def test_every_image_format(env, ext, fmt):
    found, _ = scan(env, [(f"nmap_console.{ext}", png(NMAP, fmt=fmt))])
    assert len(found) == 1 and found[0]["control_name"].startswith("Nmap: Cleartext Remote Login Service (Telnet)")
    assert NMAP_LINE not in words_of(found[0])
    if ext == "gif":                                  # read as PNG: OCR reads a GIF's palette numbers
        assert _fake_findings_from_image.seen[-1][1][:4] == b"\x89PNG"
    # The card gets a picture every browser shows: a TIFF is sent as PNG.
    r = env["client"].get(f"/api/audit/findings/{found[0]['id']}/snapshots/source")
    assert r.status_code == 200
    assert r.content[:4] == b"\x89PNG" or r.content[:3] in (b"\xff\xd8\xff", b"GIF")


@pytest.mark.parametrize("ext,fmt", [("webp", "WEBP"), ("tif", "TIFF"), ("gif", "GIF"), ("bmp", "BMP")])
def test_both_reports_print_a_scan_image_of_any_format(env, ext, fmt):
    """Only a .png / .jpg scan image reached the reports: the others were left
    out without a word."""
    from docx import Document
    from pypdf import PdfReader
    scan(env, [(f"nmap_console.{ext}", png(NMAP, fmt=fmt))])
    c = env["client"]
    word = Document(io.BytesIO(c.get("/api/audit/export/docx?session_id=vapt-shots").content))
    text = "\n".join(p.text for p in word.paragraphs)
    assert "Figure 1: Proof of concept screenshot" in text and "could not be embedded" not in text
    plain = Document(io.BytesIO(c.get("/api/audit/export/docx?session_id=vapt-shots").content))
    assert len(plain.inline_shapes) >= 1
    pdf = PdfReader(io.BytesIO(c.get("/api/audit/export/pdf?session_id=vapt-shots").content))
    pdf_text = "\n".join(p.extract_text() or "" for p in pdf.pages)
    assert "Proof of Concept Screenshots" in pdf_text and "could not be embedded" not in pdf_text
    assert NMAP_LINE not in text and NMAP_LINE not in pdf_text


def test_a_pqc_scan_keeps_what_it_showed(env):
    found, _ = scan(env, [("tls_console.png", png(NMAP))], sid="pqc-shots", framework="PQC Readiness")
    assert found and all("Plugin Output" in f["evidence_snippet"] for f in found)


# ── a document that is only screenshots ─────────────────────────────────────

def docx_pasted(colour=NMAP):
    import docx
    from docx.shared import Cm
    d = docx.Document()
    d.add_heading("Network scan evidence", 1)
    d.add_picture(io.BytesIO(png(colour)), width=Cm(15))
    out = io.BytesIO()
    d.save(out)
    return out.getvalue()


def pdf_with(picture_size_mm):
    from fpdf import FPDF
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Helvetica", size=12)
    pdf.cell(0, 8, "Network scan evidence", new_x="LMARGIN", new_y="NEXT")
    pdf.image(io.BytesIO(png(NMAP)), x=10, y=20, w=picture_size_mm[0], h=picture_size_mm[1])
    return bytes(pdf.output())


def test_a_screenshot_pasted_into_word_is_read_and_is_the_proof(env):
    found, _ = scan(env, [("evidence.docx", docx_pasted())])
    [f] = found
    assert f["control_name"].startswith("Nmap: Cleartext Remote Login Service (Telnet)")
    assert NMAP_LINE not in words_of(f)
    [shot] = f["poc_snapshots"]
    assert (shot["source"], shot["source_file"]) == ("report", "evidence.docx")
    r = env["client"].get(f"/api/audit/findings/{f['id']}/snapshots/{shot['id']}")
    assert r.status_code == 200 and r.content[:4] == b"\x89PNG"


def test_an_unrecognised_pasted_screenshot_is_for_review_with_its_picture(env):
    found, _ = scan(env, [("burp.docx", docx_pasted(BURP))])
    [f] = found
    assert f["control_name"].startswith("Screenshot for auditor review (burp.docx, picture 1)")
    assert "QZX7731" not in words_of(f) and len(f["poc_snapshots"]) == 1


def test_a_pdf_of_screenshots_is_read_picture_by_picture_a_scan_whole(env, monkeypatch):
    assert snap.pdf_picture_kinds(pdf_with((120, 70))) == (1, 0)
    assert snap.pdf_picture_kinds(pdf_with((190, 270))) == (0, 1)
    found, _ = scan(env, [("evidence.pdf", pdf_with((120, 70)))])
    [f] = found
    assert NMAP_LINE not in words_of(f) and [s["source_file"] for s in f["poc_snapshots"]] == ["evidence.pdf"]


def test_a_written_report_is_read_as_written_never_from_its_screenshots(env):
    """A written report -- here HTML, a section per vulnerability -- gives its
    vulnerabilities as Import manual findings reads them, each with its own
    screenshot; the screenshots prove them and are not read as findings
    (guessed from, they gave "Visual PoC" findings)."""
    sections = "".join(f"<h2>{t}</h2><p>Severity: {sev}</p><p>What {t} is.</p>"
                       f"<figure><img src='data:image/png;base64,{base64.b64encode(png(BURP)).decode()}'>"
                       f"<figcaption>Figure {n}: proof of {t}</figcaption></figure>"
                       for n, (t, sev) in enumerate(((XSS, "High"), (SQLI, "Critical")), 1))
    found, notice = scan(env, [("writeup.html", f"<html><body>{sections}</body></html>".encode())])
    by = {f["control_name"]: f for f in found}
    assert set(by) == {XSS, SQLI} and by[SQLI]["severity"] == "CRITICAL" and notice == ""
    assert by[XSS]["description"] == f"What {XSS} is."
    assert [s["description"] for s in by[SQLI]["poc_snapshots"]] == [f"proof of {SQLI}"]
    assert not _fake_findings_from_image.seen, "a report's screenshots are not read as findings"


def test_a_written_report_nothing_can_be_read_from_is_told_to_the_page(env):
    """Its findings table's header and no row under it -- the template, not
    filled in: nothing is guessed from its screenshot, and the page says what
    each vulnerability needs."""
    html = (f"<html><body><h1>Penetration Test Report</h1><table><tr>{''.join(f'<th>{h}</th>' for h in HEAD)}</tr>"
            f"</table><img src='data:image/png;base64,{base64.b64encode(png(BURP)).decode()}'></body></html>")
    found, notice = scan(env, [("template.html", html.encode())])
    assert found == [] and not _fake_findings_from_image.seen
    assert "template.html looks like a written pentest report" in notice and "a severity" in notice
    assert worker._looks_like_written_report(" | ".join(HEAD))
    assert worker._looks_like_written_report("Severity: Critical")
    assert not worker._looks_like_written_report("Network scan evidence\nFigure 1: nmap of 10.20.30.40")


# ── a report: its own words, its screenshots ────────────────────────────────

def pptx_report():
    from pptx import Presentation
    from pptx.util import Inches
    prs = Presentation()
    s = prs.slides.add_slide(prs.slide_layouts[0])
    s.shapes.title.text = "Penetration Test Report"
    s = prs.slides.add_slide(prs.slide_layouts[5])
    s.shapes.title.text = "Findings Summary"
    t = s.shapes.add_table(3, 5, Inches(0.3), Inches(1.6), Inches(9.4), Inches(1.5)).table
    for r, row in enumerate([HEAD] + ROWS):
        for c, v in enumerate(row):
            t.cell(r, c).text = v
    for n, (title, colour, cap) in enumerate([(XSS, (200, 120, 30), "Alert box in Firefox"),
                                              (SQLI, (30, 120, 60), "Signed in as administrator")], 1):
        s = prs.slides.add_slide(prs.slide_layouts[5])
        s.shapes.title.text = f"{n}. {title}"
        s.shapes.add_textbox(Inches(0.4), Inches(1.4), Inches(9), Inches(0.6)).text_frame.text = f"How {title} works."
        s.shapes.add_picture(io.BytesIO(png(colour)), Inches(0.6), Inches(2.2), width=Inches(7))
        s.shapes.add_textbox(Inches(0.6), Inches(6.3), Inches(8), Inches(0.5)).text_frame.text = f"Figure {n}: {cap}"
    out = io.BytesIO()
    prs.save(out)
    return out.getvalue()


def test_a_powerpoint_report_is_read_as_written_with_each_slides_screenshot(env):
    found, _ = scan(env, [("report.pptx", pptx_report())])
    by = {f["control_name"]: f for f in found}
    assert set(by) == {XSS, SQLI}
    assert by[SQLI]["severity"] == "CRITICAL" and by[SQLI]["target"] == "https://shop.test/login"
    assert by[XSS]["description"] == f"How {XSS} works."
    assert [s["description"] for s in by[XSS]["poc_snapshots"]] == ["Alert box in Firefox"]
    assert [s["description"] for s in by[SQLI]["poc_snapshots"]] == ["Signed in as administrator"]
    assert not _fake_findings_from_image.seen, "a report's screenshots are not read as findings"


def html_report():
    b64 = lambda c: base64.b64encode(png(c)).decode()
    rows = "".join("<tr>" + "".join(f"<td>{v}</td>" for v in r) + "</tr>" for r in ROWS)
    return (f"<html><body><h1>Penetration Test Report</h1><table><tr>{''.join(f'<th>{h}</th>' for h in HEAD)}</tr>"
            f"{rows}</table><h2>1. {XSS}</h2><p>The q parameter is reflected.</p>"
            f"<figure><img src='data:image/png;base64,{b64((200, 120, 30))}'><figcaption>Figure 1: Alert box</figcaption>"
            f"</figure><h2>2. {SQLI}</h2><p>The username is concatenated.</p>"
            f"<figure><img src='data:image/png;base64,{b64((30, 120, 60))}'><figcaption>Figure 2: Admin login"
            f"</figcaption></figure></body></html>")


def test_an_html_report_is_read_from_its_table_with_its_figures(env):
    html = html_report()
    assert file_reader.extract_html_table_rows(html.encode())[1].startswith("1 | " + XSS)
    found, _ = scan(env, [("report.html", html.encode())])
    by = {f["control_name"]: f for f in found}
    assert set(by) == {XSS, SQLI} and by[SQLI]["severity"] == "CRITICAL"
    assert by[XSS]["description"] == "The q parameter is reflected."
    assert [s["description"] for s in by[XSS]["poc_snapshots"]] == ["Alert box"], "the figure's own number is kept"
    assert [s["description"] for s in by[SQLI]["poc_snapshots"]] == ["Admin login"]


def xlsx_report():
    import openpyxl
    from openpyxl.drawing.image import Image as XlImage
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Findings"
    ws.append(HEAD + ["Description"])
    for r in ROWS:
        ws.append(r + ["What it is."])
    for row, colour in ((2, (200, 120, 30)), (3, (30, 120, 60))):
        ws.add_image(XlImage(io.BytesIO(png(colour))), f"G{row}")
    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()


def test_an_excel_reports_screenshots_go_to_the_rows_they_are_in(env):
    found, _ = scan(env, [("tracker.xlsx", xlsx_report())])
    by = {f["control_name"]: f for f in found}
    assert set(by) == {XSS, SQLI}
    colours = {}
    for title, f in by.items():
        [shot] = f["poc_snapshots"]
        assert shot["source_file"] == "tracker.xlsx"
        img = env["client"].get(f"/api/audit/findings/{f['id']}/snapshots/{shot['id']}").content
        colours[title] = Image.open(io.BytesIO(img)).convert("RGB").getpixel((5, 5))
    assert colours == {XSS: (200, 120, 30), SQLI: (30, 120, 60)}


def test_import_reads_a_powerpoint_and_an_html_report_with_their_screenshots():
    """Import manual findings took Word, PDF, Excel and CSV only: a report as a
    PowerPoint deck or a web page could not be imported at all."""
    from src.backend.vapt import manual_report
    deck = {f["title"]: f for f in manual_report.read_report("report.pptx", pptx_report())["findings"]}
    assert set(deck) == {XSS, SQLI} and deck[SQLI]["severity"] == "CRITICAL"
    assert [i["description"] for i in deck[XSS]["images"]] == ["Alert box in Firefox"]
    assert deck[XSS]["description"] == f"How {XSS} works."
    page = {f["title"]: f for f in manual_report.read_report("report.html", html_report().encode())["findings"]}
    assert set(page) == {XSS, SQLI} and page[XSS]["description"] == "The q parameter is reflected."
    assert [i["description"] for i in page[SQLI]["images"]] == ["Admin login"]
    with pytest.raises(ValueError, match="save it as .pptx"):
        manual_report.read_report("old.ppt", b"\xd0\xcf\x11\xe0")


def test_import_manual_findings_keeps_an_excel_reports_screenshots():
    from src.backend.vapt import manual_report
    got = {f["title"]: f for f in manual_report.read_report("tracker.xlsx", xlsx_report())["findings"]}
    assert set(got) == {XSS, SQLI}
    assert all(len(f["images"]) == 1 and f["images"][0]["data"][:4] == b"\x89PNG" for f in got.values())


# ── reading without the pictures' words ─────────────────────────────────────

class _Reader:
    def readtext(self, img, detail=0):
        return ["Signed in as administrator Ref QZX7731"]


def test_a_document_is_read_without_its_pictures_words_only_when_asked(monkeypatch):
    monkeypatch.setattr(file_reader, "get_ocr_reader", lambda: _Reader())
    for name, data in (("report.docx", docx_pasted()), ("report.pptx", pptx_report())):
        def text(**kw):
            buf = io.BytesIO(data)
            buf.name = name
            return file_reader.extract_text(buf, **kw)
        assert "QZX7731" in text(), "everything else still reads them"
        assert "QZX7731" not in text(picture_ocr=False)
    rows = file_reader.extract_pptx_table_rows(pptx_report())
    assert rows == [" | ".join(HEAD)] + [" | ".join(r) for r in ROWS]


def test_both_reports_embed_a_webp_or_tiff_screenshot():
    from src.backend.reports.export import _embeddable_image
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        for fmt, ext in (("WEBP", "webp"), ("TIFF", "tif")):
            path = os.path.join(d, f"shot.{ext}")
            with open(path, "wb") as fh:
                fh.write(png(NMAP, fmt=fmt))
            out = _embeddable_image(path)
            assert out.getvalue()[:4] == b"\x89PNG"
        assert _embeddable_image(os.path.join(d, "x.png")) == os.path.join(d, "x.png")


def test_a_zip_keeps_every_type_a_file_can_be_uploaded_as():
    src = open(os.path.join(ROOT, "src", "backend", "api", "audit.py"), encoding="utf-8").read()
    unpack = src[src.index("ZIP Auto-Unpack"):]
    unpack = unpack[:unpack.index("if not sub_files:")]
    for ext in (".png", ".jpg", ".webp", ".bmp", ".tif", ".tiff", ".gif", ".nessus", ".xml", ".gnmap", ".log"):
        assert f'"{ext}"' in unpack, ext
