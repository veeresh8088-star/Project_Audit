# -*- coding: utf-8 -*-
"""Each uploaded VAPT file says which reader will read it, before the scan.

    pytest dev_only/tests/test_vapt_readers.py -v

A file no reader knows was named only when the scan finished. Now the Scan
Workspace asks /audit/vapt/readers right after the upload (vapt/readers.py)
and shows, under each file, its reader -- or "No reader for this file's tool
yet", with a banner, before Run.
"""
import io
import os
import re
import zipfile

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import src.backend.api.audit as audit_ep
from src.backend.vapt.readers import GENERAL, NO_READER, reader_status
from src.database.db import AuditReport, Base, EvidenceFile
import test_vapt_appscan as AS
from test_vapt_generic_report import ACUNETIX, LABELLED, METASPLOIT

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
NESSUS = (b'<?xml version="1.0" ?><NessusClientData_v2><Report name="s"><ReportHost name="10.0.0.5">'
          b'<ReportItem port="443" svc_name="www" protocol="tcp" severity="2" pluginID="104743" '
          b'pluginName="TLS Version 1.0 Protocol Detection" pluginFamily="General"><risk_factor>Medium</risk_factor>'
          b'<description>TLS 1.0.</description><solution>Disable it.</solution></ReportItem></ReportHost></Report>'
          b'</NessusClientData_v2>')


def _png():
    from PIL import Image
    b = io.BytesIO()
    Image.new("RGB", (300, 200), "white").save(b, "PNG")
    return b.getvalue()


def _locked_pdf():
    from pypdf import PdfReader, PdfWriter
    w = PdfWriter()
    for page in PdfReader(io.BytesIO(AS._pdf())).pages:
        w.add_page(page)
    w.encrypt(user_password="secret", owner_password="owner")
    b = io.BytesIO()
    w.write(b)
    return b.getvalue()


def _zip(files):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for n, d in files:
            z.writestr(n, d)
    return b.getvalue()


@pytest.mark.parametrize("name, data, kind, reader", [
    ("scan.nessus", NESSUS, "tool", "Nessus"),
    ("appscan.pdf", AS._pdf(), "tool", "HCL AppScan"),
    ("appscan.xml", AS._xml().encode(), "tool", "HCL AppScan"),
    ("acunetix.xml", ACUNETIX.encode(), "general", "General reader"),
    # Read by the scan's "Severity:"-line reading, which files it as a pentest report.
    ("invicti.txt", LABELLED.encode(), "report", "Findings table / written report"),
    ("tracker.csv", b"Vulnerability,Severity,Host\nWeak TLS,Medium,10.0.0.5\nOpen redirect,Low,10.0.0.6\n",
     "report", "Findings table / written report"),
    ("ms17_check.txt", METASPLOIT.encode(), "none", ""),
    ("shot.png", _png(), "ocr", "Screenshot, read by OCR"),
], ids=["nessus", "appscan-pdf", "appscan-xml", "acunetix", "labelled", "tracker-csv", "metasploit", "png"])
def test_each_file_says_what_will_read_it(name, data, kind, reader):
    st = reader_status(name, data)
    assert st["kind"] == kind, st
    if reader is not None:
        assert st["reader"] == reader, st
    if kind == "none":
        assert st["warning"] == NO_READER
    elif kind == "general":
        assert st["warning"] == GENERAL
    else:
        assert st["warning"] == ""


def test_a_word_file_of_pasted_screenshots_is_read_by_ocr():
    """No words of its own, only pictures: the scan reads each picture."""
    from docx import Document
    from docx.shared import Inches
    from PIL import Image, ImageDraw
    im = Image.new("RGB", (900, 400), "white")
    ImageDraw.Draw(im).text((20, 20), "PORT STATE SERVICE\n21/tcp open ftp vsftpd 2.3.4", fill="black")
    pic = io.BytesIO()
    im.save(pic, "PNG")
    pic.seek(0)
    d = Document()
    d.add_picture(pic, width=Inches(5))
    b = io.BytesIO()
    d.save(b)
    st = reader_status("pasted.docx", b.getvalue())
    assert (st["kind"], st["warning"]) == ("ocr", ""), st


def test_a_password_protected_pdf_says_so():
    st = reader_status("locked.pdf", _locked_pdf())
    assert st["kind"] == "none" and "password-protected" in st["warning"]


def test_a_zip_names_the_member_no_reader_knows():
    st = reader_status("bundle.zip", _zip([("scan.nessus", NESSUS), ("notes/ms17.txt", METASPLOIT)]))
    assert st["kind"] == "none" and "ms17.txt" in st["warning"]
    assert {p["kind"] for p in st["parts"]} == {"tool", "none"}


@pytest.fixture
def env(tmp_path, monkeypatch):
    eng = create_engine("sqlite:///" + str(tmp_path / "readers.db"))
    Base.metadata.create_all(eng)
    S = sessionmaker(bind=eng)
    monkeypatch.setattr(audit_ep, "SessionLocal", S)
    monkeypatch.setattr(audit_ep, "_require_auth", lambda _r: {"username": "a", "role": "admin"})
    monkeypatch.setattr(audit_ep, "_assert_session_access", lambda *a, **k: None)
    app = FastAPI()
    app.include_router(audit_ep.router, prefix="/api")
    return S, TestClient(app), tmp_path


def _session(S, tmp_path, sid, framework, files):
    s = S()
    rep = AuditReport(session_id=sid, session_title=sid, framework=framework, created_by="a")
    s.add(rep)
    s.commit()
    for name, data in files:
        (tmp_path / name).write_bytes(data)
        s.add(EvidenceFile(report_id=rep.id, filename=name, file_path=str(tmp_path / name), is_deleted=False))
    s.commit()
    s.close()


def test_the_scan_workspace_asks_after_the_upload(env):
    S, client, tmp = env
    _session(S, tmp, "rd-1", "VAPT Framework Controls", [("scan.nessus", NESSUS), ("ms17.txt", METASPLOIT.encode())])
    body = client.get("/api/audit/vapt/readers", params={"session_id": "rd-1"}).json()
    got = {f["name"]: (f["kind"], f["reader"]) for f in body["files"]}
    assert body["vapt"] is True and got == {"scan.nessus": ("tool", "Nessus"), "ms17.txt": ("none", "")}
    _session(S, tmp, "rd-iso", "ISO 27001", [("policy.txt", b"Backup policy.")])
    assert client.get("/api/audit/vapt/readers", params={"session_id": "rd-iso"}).json() == {"vapt": False}


def test_the_page_shows_it_under_each_file_and_warns_once():
    js = open(os.path.join(ROOT, "src", "frontend", "app.js"), encoding="utf-8").read()
    load = js[js.index("async function loadEvidenceFileList"):js.index("async function refreshVaptReaderNotes")]
    assert "card.dataset.evidenceId = f.id;" in load and 'class="vapt-reader-note"' in load
    assert "refreshVaptReaderNotes(requestSessionId);" in load
    fetch = js[js.index("async function fetchVaptReaderInfo"):js.index("async function refreshVaptReaderNotes")]
    assert "/audit/vapt/readers?session_id=" in fetch
    notes = js[js.index("async function refreshVaptReaderNotes"):][:2500]
    assert "fetchVaptReaderInfo(sid)" in notes
    assert "No reader for this file's tool yet" in notes and "_vaptReaderWarned" in notes
    assert re.search(r'showToastBanner\(.*"warning"\)', notes)


# ── Its findings by severity, before the scan ────────────────────────────────
# The upload check reads each file as the scan does, so it counts the findings
# the scan would keep, by the severity pop-up's ticks: under each file, and as
# "High (5)" next to each tick, before anything goes to the LLM.

def _nonzero(counts):
    return {k: v for k, v in (counts or {}).items() if v}


@pytest.mark.parametrize("name, data, want", [
    ("scan.nessus", NESSUS, {"MEDIUM": 1}),
    ("appscan.pdf", AS._pdf(), {"HIGH": 1, "MEDIUM": 2, "LOW": 1}),
    ("acunetix.xml", ACUNETIX.encode(), {"HIGH": 1, "LOW": 1}),
    # "None" under a Severity column: kept, and counted under Others.
    ("tracker.csv", b"Vulnerability,Severity,Host\nWeak TLS,Medium,10.0.0.5\nOpen redirect,Low,10.0.0.6\n"
                    b"Old jQuery,None,10.0.0.7\n", {"MEDIUM": 1, "LOW": 1, "OTHERS": 1}),
    ("ms17_check.txt", METASPLOIT.encode(), {}),
], ids=["nessus", "appscan-pdf", "acunetix", "tracker-none", "metasploit"])
def test_each_file_counts_its_findings_by_severity(name, data, want):
    st = reader_status(name, data)
    assert _nonzero(st["counts"]) == want and st["ocr"] is False, st


def test_a_screenshot_is_counted_during_the_scan():
    st = reader_status("shot.png", _png())
    assert st["ocr"] is True and not _nonzero(st["counts"])


def test_a_finding_listed_twice_in_a_file_counts_once_at_its_highest():
    """The scan keeps one of each (Finding.dedup_key), the most severe."""
    csv = (b"Vulnerability,Severity,Host\nWeak TLS,Low,10.0.0.5\nWeak TLS,High,10.0.0.5\n"
           b"Open redirect,Low,10.0.0.6\n")
    assert _nonzero(reader_status("tracker.csv", csv)["counts"]) == {"HIGH": 1, "LOW": 1}


def test_the_session_counts_a_finding_in_two_files_once():
    from src.backend.vapt.readers import session_counts
    one, two = reader_status("scan.nessus", NESSUS), reader_status("again.nessus", NESSUS)
    assert _nonzero(session_counts([one, two])) == {"MEDIUM": 1}
    assert _nonzero(session_counts([one, reader_status("appscan.xml", AS._xml().encode())])) == {
        "HIGH": 1, "MEDIUM": 3, "LOW": 1}


def test_the_endpoint_gives_the_counts_and_a_retests_own(env, monkeypatch):
    S, client, tmp = env
    _session(S, tmp, "rd-c", "VAPT Framework Controls", [("scan.nessus", NESSUS), ("appscan.xml", AS._xml().encode()),
                                                         ("shot.png", _png())])
    body = client.get("/api/audit/vapt/readers", params={"session_id": "rd-c"}).json()
    by = {f["name"]: f for f in body["files"]}
    assert _nonzero(by["scan.nessus"]["counts"]) == {"MEDIUM": 1} and by["shot.png"]["ocr"] is True
    assert _nonzero(body["counts"]) == {"HIGH": 1, "MEDIUM": 3, "LOW": 1} and body["ocr"] is True
    assert all("kept" not in f for f in body["files"])
    # No findings yet: nothing is a retest's.
    assert body["new"] == {"counts": {t: 0 for t in body["counts"]}, "ocr": False, "files": []}
    # Scanned already but appscan.xml: a retest scans only it.
    from src.database.db import Finding
    s = S()
    rep = s.query(AuditReport).filter(AuditReport.session_id == "rd-c").first()
    s.add(Finding(report_id=rep.id, control_id="VAPT-1", severity="MEDIUM"))
    s.commit()
    s.close()
    monkeypatch.setattr(audit_ep, "_vapt_unscanned_files",
                        lambda db, report, ev: [e for e in ev if e.filename == "appscan.xml"])
    body = client.get("/api/audit/vapt/readers", params={"session_id": "rd-c"}).json()
    assert body["new"]["files"] == ["appscan.xml"] and body["new"]["ocr"] is False
    assert _nonzero(body["new"]["counts"]) == {"HIGH": 1, "MEDIUM": 2, "LOW": 1}


def test_the_page_shows_the_counts_under_each_file_and_by_each_tick():
    js = open(os.path.join(ROOT, "src", "frontend", "app.js"), encoding="utf-8").read()
    notes = js[js.index("async function refreshVaptReaderNotes"):][:2500]
    assert "vaptCountsText(f.counts)" in notes and "counted during the scan" in notes
    modal = js[js.index("function openVaptSeverityModal"):js.index("function setAllVaptSeverities")]
    assert 'class="vapt-severity-count"' in modal and "fillVaptSeverityCounts(kind);" in modal
    fill = js[js.index("async function fillVaptSeverityCounts"):][:2200]
    assert 'kind === "retest" && data.new ? data.new : data' in fill
    assert "these counts may grow" in fill
    html = open(os.path.join(ROOT, "src", "frontend", "index.html"), encoding="utf-8").read()
    assert 'id="vapt-severity-count-note"' in html and 'id="vapt-severity-empty-hint"' in html


def test_two_tools_in_one_text_are_each_counted():
    """nmap, then Nikto, in one file: the scan reads each part by its own
    reader (parse_tool_file's tool segments); the count is of both."""
    from test_scanner_parser_accuracy import NIKTO
    from test_vapt_severity_runs import NMAP
    from src.backend.vapt.parsers import parse_tool_file
    text = NMAP + "\n\n" + NIKTO
    a, i = parse_tool_file("two_tools.txt", text, framework="vapt")
    want = len({f.dedup_key() for f in list(a) + (i if isinstance(i, list) else [])})
    st = reader_status("two_tools.txt", text.encode())
    assert st["kind"] == "tool" and {"Nmap", "Nikto"} <= set(st["reader"].split(", ")), st
    assert sum(st["counts"].values()) == want > 2


# ── A file read only in part is said at the upload ───────────────────────────
# A reader reads the layout it knows. A newer version of the tool can lay its
# export out otherwise, and the reader then reads part of it and still names
# the tool: real reports of 44 OpenVAS results, 301 Qualys results and 60
# AppScan issues read as 1, 1 and 0, with nothing said. vapt/expected.py
# counts the file's own items; fewer read than counted is a warning.

def _appscan_xml(n_known, n_unknown):
    """AppScan on Cloud XML: issues the reader knows, and issues whose type sits
    in a tag it does not know (as a newer export might write it)."""
    known = "".join(
        f"<item id='k{i}'><severity>High</severity><issue-type-name>Unencrypted Login Request</issue-type-name>"
        f"<location>http://shop.test/p{i}</location><element>password</element><element-type>Parameter</element-type>"
        f"</item>" for i in range(n_known))
    unknown = "".join(
        f"<item id='u{i}'><severity>High</severity><issue-kind>Cross-Site Scripting</issue-kind>"
        f"<location>http://shop.test/q{i}</location></item>" for i in range(n_unknown))
    return (f"<?xml version='1.0'?><xml-report name='AppScan Report' AsocXmlExportVersion='1.7'>"
            f"<issue-group>{known}{unknown}</issue-group></xml-report>")


def test_a_file_read_in_full_is_not_flagged():
    st = reader_status("asoc.xml", _appscan_xml(3, 0).encode())
    assert st["reader"] == "HCL AppScan" and sum(st["counts"].values()) == 3
    assert st["short"] == [] and st["warning"] == ""


def test_a_file_read_only_in_part_is_flagged_with_both_counts():
    st = reader_status("asoc.xml", _appscan_xml(2, 1).encode())
    assert sum(st["counts"].values()) == 2
    assert st["short"] == [{"name": "asoc.xml", "read": 2, "expected": 3, "basis": "AppScan issues"}]
    assert st["warning"].startswith("Read 2 of about 3 findings in this file (AppScan issues)")


def test_a_zip_names_the_member_read_in_part():
    st = reader_status("bundle.zip", _zip([("scan.nessus", NESSUS), ("asoc.xml", _appscan_xml(1, 2))]))
    assert [(s["name"], s["read"], s["expected"]) for s in st["short"]] == [("bundle.zip/asoc.xml", 1, 3)]
    assert "asoc.xml: 1 of about 3" in st["warning"]


@pytest.mark.parametrize("name, text, count, basis", [
    ("scan.nessus", NESSUS.decode(), 1, "Nessus report items"),
    ("gvm.xml", '<report id="r" format_id="f"><task id="t"/><report id="r2"><results>'
                + "".join(f'<result id="x"><name>N{i}</name><host>10.0.0.{i}</host><port>22/tcp</port>'
                          f'<nvt oid="1.3.6.1.4.1.25623.1.0.{i}"/><threat>High</threat></result>' for i in range(4))
                + '<result id="fp"><name>FP</name><host>h</host><nvt oid="o"/><threat>False Positive</threat></result>'
                + "</results></report></report>", 4, "OpenVAS results"),
    ("nmap.xml", '<?xml version="1.0"?><nmaprun><host><address addr="10.0.0.9" addrtype="ipv4"/><ports>'
                 '<port protocol="tcp" portid="21"><state state="open"/></port>'
                 '<port protocol="tcp" portid="23"><state state="open"/></port>'
                 '<port protocol="tcp" portid="80"><state state="closed"/></port></ports></host></nmaprun>',
     2, "Nmap open ports"),
    ("issues.csv", "Plugin ID,CVE,CVSS,Risk,Host,Protocol,Port,Name\n"
                   "10001,CVE-2020-0001,5.0,Medium,10.0.0.1,tcp,443,A\n"
                   "10001,CVE-2020-0002,5.0,Medium,10.0.0.1,tcp,443,A\n"
                   "10002,,7.5,High,10.0.0.1,tcp,22,B\n", 2, "Nessus result rows"),
    ("findings.txt", "Title: A\nSeverity: High\n\nTitle: B\nSeverity: Low\n\nOverall risk rating: High\n",
     2, "findings labelled with a severity"),
], ids=["nessus", "openvas-false-positive-left-out", "nmap-open-ports", "nessus-csv-one-row-per-cve", "labelled"])
def test_the_count_follows_the_scans_own_idea_of_one_finding(name, text, count, basis):
    from src.backend.vapt.expected import expected
    assert expected(name, text) == (count, basis)


def test_a_written_report_gives_no_count_by_its_labels():
    """A report repeats a finding's rating (per host, in a summary): a real one of
    14 findings held 48 "Risk:" lines. Its labels are no count."""
    from src.backend.vapt.expected import expected
    text = "Observation: SSH weak.\nRisk: Medium\n" * 6
    assert expected("report.pdf", text) == (None, "")
    assert expected("report.txt", text)[0] == 6


def test_the_page_says_a_file_was_read_only_in_part():
    js = open(os.path.join(ROOT, "src", "frontend", "app.js"), encoding="utf-8").read()
    notes = js[js.index("async function refreshVaptReaderNotes"):][:3200]
    assert "const short = (f.short || [])[0];" in notes
    assert "⚠ Read ${short.read} of about ${short.expected} findings: check this file" in notes
    assert '(f.kind === "none" || short) && !_vaptReaderWarned.has(key)' in notes
