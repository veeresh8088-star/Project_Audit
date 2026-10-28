# -*- coding: utf-8 -*-
"""Any tool's raw report, read by its fields' names; a file nothing reads is named.

    pytest dev_only/tests/test_vapt_generic_report.py -v

The scan read only the layouts it had a parser for (Nessus, Burp, ZAP ...).
An export from any other tool -- Acunetix or Nexpose XML, a Wapiti HTML
report, a team's own CSV -- gave no finding, and the page did not say so.
GenericReportParser (src/backend/vapt/parsers/generic_report_parser.py) reads
such a file's repeated records by their fields' names, after every other
parser and only when they read nothing; a file nothing reads at all is named
on the page.
"""
import io

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import src.backend.jobs.runner as worker
from src.backend.vapt import severities as sv
from src.backend.vapt.parsers import parse_tool_file
from src.backend.vapt.parsers.generic_report_parser import GenericReportParser
from src.database.db import AuditReport, Base, EvidenceFile, Finding

ACUNETIX = """<?xml version="1.0"?>
<ScanGroup ExportedOn="01/10/2026"><Scan><Name>web01</Name><StartURL>https://web01.example.local</StartURL>
<ReportItems>
<ReportItem id="1"><Name>SQL injection</Name><Severity>high</Severity><Affects>/login.php</Affects>
<Parameter>user</Parameter><Description>SQL injection may be possible.</Description>
<Recommendation>Use parameterised queries.</Recommendation><CWE>CWE-89</CWE></ReportItem>
<ReportItem id="2"><Name>Clickjacking: X-Frame-Options header missing</Name><Severity>low</Severity>
<Affects>Web Server</Affects><Description>No X-Frame-Options header.</Description>
<Recommendation>Set X-Frame-Options.</Recommendation></ReportItem>
</ReportItems></Scan></ScanGroup>"""

# Nexpose rates 1-10 and gives a CVSS score beside it.
NEXPOSE = """<?xml version="1.0"?>
<NexposeReport version="2.0"><nodes><node address="10.0.0.5"><tests><test id="smb-v1-enabled"/></tests></node></nodes>
<VulnerabilityDefinitions>
<vulnerability id="ssl-weak-ciphers" title="TLS/SSL Server Supports Weak Cipher Algorithms" severity="5" cvssScore="5.3">
<description><Paragraph>Weak ciphers are enabled.</Paragraph></description><solution><Paragraph>Disable them.</Paragraph></solution></vulnerability>
<vulnerability id="smb-v1-enabled" title="SMBv1 enabled" severity="8" cvssScore="8.1">
<description><Paragraph>SMB version 1 is enabled.</Paragraph></description><solution><Paragraph>Disable SMBv1.</Paragraph></solution></vulnerability>
</VulnerabilityDefinitions></NexposeReport>"""

NO_SEVERITY_CSV = ("Host,Port,Issue,Description\n"
                   "10.0.0.5,445,SMB signing not required,Signing is not enforced on the SMB server.\n"
                   "10.0.0.7,21,Anonymous FTP login,The FTP server accepts anonymous logins.\n")

WAPITI = """<html><head><title>Wapiti scan report</title></head><body><h1>Wapiti vulnerability report</h1>
<h2>Summary</h2><table><tr><th>Severity</th><th>Count</th></tr><tr><td>High</td><td>1</td></tr><tr><td>Low</td><td>1</td></tr></table>
<h2>Cross Site Scripting</h2><table><tr><th>Level</th><th>URL</th><th>Parameter</th></tr>
<tr><td>High</td><td>http://web01/search.php</td><td>q</td></tr></table>
<h2>Content Security Policy Configuration</h2><table><tr><th>Level</th><th>URL</th></tr><tr><td>Low</td><td>http://web01/</td></tr></table>
</body></html>"""

# One label | value table per finding, its name in the heading above it.
LABELLED_HTML = """<html><body><h3>Open redirect</h3><table>
<tr><td>Severity:</td><td>Medium</td></tr><tr><td>URL</td><td>https://app.example.test/go?to=</td></tr>
<tr><td>Description</td><td>The parameter redirects anywhere.</td></tr><tr><td>Solution</td><td>Allow-list targets.</td></tr>
</table><h3>Scan information</h3><table><tr><td>Target</td><td>https://app.example.test</td></tr>
<tr><td>Started</td><td>2026-10-01</td></tr></table></body></html>"""

JSON_NUMERIC = """{"tool": {"name": "Intruder"}, "targets": [{"host": "10.0.0.9", "issues": [
 {"name": "Outdated nginx", "risk": 3, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  "description": "nginx 1.14 is end of life.", "cve": ["CVE-2019-20372"]},
 {"name": "Weak TLS cipher", "risk": 2, "description": "3DES offered.", "fix": "Drop 3DES."}]}]}"""

METASPLOIT = """msf6 auxiliary(scanner/smb/smb_ms17_010) > run
[+] 10.0.0.5:445 - Host is likely VULNERABLE to MS17-010! - Windows Server 2016 Standard 14393 x64 (64-bit)
[*] Scanned 1 of 1 hosts (100% complete)
"""


# Greenbone's TXT report and the text of its PDF report: one block per NVT.
GVM_TXT = """II Results per Host
===================

Host 192.168.1.10
*****************

Security Issues for Host 192.168.1.10
-------------------------------------

Issue
-----
NVT:    SSL/TLS: Report Vulnerable Cipher Suites for HTTPS
OID:    1.3.6.1.4.1.25623.1.0.108031
Threat: High (CVSS: 7.5)
Port:   443/tcp

Summary:
This routine reports all SSL/TLS cipher suites accepted by a service.

Vulnerability Detection Result:
TLS_RSA_WITH_3DES_EDE_CBC_SHA (SWEET32)

Solution:
Solution type: Mitigation
Remove support for the listed cipher suites.

References:
CVE: CVE-2016-2183

Host 192.168.1.11
*****************

Issue
-----
NVT:    OS Detection Consolidation and Reporting
OID:    1.3.6.1.4.1.25623.1.0.105937
Threat: Log (CVSS: 0.0)
Port:   general/tcp

Summary:
This script consolidates the OS information.
"""
GVM_PDF_TEXT = """2 Results per Host
2.1 192.168.1.11
Host scan start Mon Oct 27 10:00:00 2026 UTC
Service (Port) Threat Level
21/tcp High
2.1.1 High 21/tcp
High (CVSS: 10.0)
NVT: vsftpd Compromised Source Packages Backdoor Vulnerability
Summary
vsftpd is prone to a backdoor vulnerability.
Quality of Detection (QoD): 99%
Vulnerability Detection Result
Backdoor port 6200 opened.
Solution:
Solution type: VendorFix
The repaired package can be downloaded.
Vulnerability Detection Method
OID:1.3.6.1.4.1.25623.1.0.103185
References
cve: CVE-2011-2523
[ return to 192.168.1.11 ]
...continues on next page ...
2.1.2 Medium 22/tcp
Medium (CVSS: 4.3)
NVT: Weak Encryption Algorithm(s) Supported (SSH)
Summary
The remote SSH server allows weak encryption algorithms.
Solution:
Solution type: Mitigation
Disable the weak encryption algorithm(s).
"""

# Another scanner's report as "Label: value" blocks (a PDF's or Word file's text).
LABELLED = """Invicti Standard Scan Report
Target: https://shop.example.test

Vulnerability: Boolean Based SQL Injection
Risk: Critical
URL: https://shop.example.test/product?id=1
Parameter: id
CVSS 3.1 Score: 10.0
Description:

Invicti identified a Boolean-Based SQL Injection in the id parameter.
Remediation: Use parameterized queries.

Vulnerability: Missing X-Frame-Options Header
Risk: Low
URL: https://shop.example.test/
Description:
Clickjacking protection is not enabled.
Remediation: Send X-Frame-Options: DENY.

Vulnerability: Outdated jQuery Library
Risk: Medium
Description: jQuery 1.8.1 is in use. CVE-2020-11022
Remediation: Upgrade jQuery to 3.5.0 or later.
"""


def _read(name, text, **kw):
    a, i = parse_tool_file(name, text, framework=kw.pop("framework", "vapt"), **kw)
    return list(a or []) + (i if isinstance(i, list) else [])


# ── reading ──────────────────────────────────────────────────────────────────
def test_an_acunetix_export_is_read_with_its_own_severities():
    got = {f.title: f for f in _read("export.xml", ACUNETIX)}
    sqli, click = got["SQL injection"], got["Clickjacking: X-Frame-Options header missing"]
    assert (sqli.severity, click.severity) == ("HIGH", "LOW")
    assert sqli.target == "https://web01.example.local/login.php"
    assert click.target == "https://web01.example.local (Web Server)"
    assert sqli.remediation == "Use parameterised queries." and "CWE-89" in sqli.cve_list
    assert sqli.severity_source == "" and click.severity_source == ""
    # The scan element around them is their place, not a finding.
    assert len(got) == 2
    # The record as the tool wrote it is the proof.
    assert "Parameter: user" in sqli.evidence


def test_the_tool_is_named_from_the_file_or_its_header():
    assert {f.source_tool for f in _read("acunetix_export.xml", ACUNETIX)} == {"Acunetix"}
    assert {f.source_tool for f in _read("export.xml", ACUNETIX)} == {"Scanner report"}
    assert {f.source_tool for f in _read("report.xml", NEXPOSE)} == {"Rapid7 Nexpose"}
    assert {f.source_tool for f in _read("r.html", WAPITI)} == {"Wapiti"}
    assert {f.source_tool for f in _read("r.json", JSON_NUMERIC)} == {"Intruder"}


def test_a_number_alone_is_not_trusted_the_cvss_score_is_and_says_so():
    got = {f.title: f for f in _read("report.xml", NEXPOSE)}
    weak, smb = got["TLS/SSL Server Supports Weak Cipher Algorithms"], got["SMBv1 enabled"]
    assert (weak.severity, smb.severity) == ("MEDIUM", "HIGH")
    assert weak.severity_source == sv.unknown_scale("5", 5.3)
    assert "a scale the tool does not know" in smb.severity_source and "8.1" in smb.severity_source


def test_a_number_with_a_vector_or_nothing():
    got = {f.title: f for f in _read("r.json", JSON_NUMERIC)}
    nginx, tls = got["Outdated nginx"], got["Weak TLS cipher"]
    assert nginx.severity == "CRITICAL" and nginx.severity_score == 9.8
    assert nginx.target == "10.0.0.9" and "CVE-2019-20372" in nginx.cve_list
    assert tls.severity == "INFO" and tls.severity_source == sv.unknown_scale("2")


def test_a_csv_with_no_severity_is_informational_and_others():
    got = _read("issues.csv", NO_SEVERITY_CSV)
    assert [(f.title, f.target, f.severity) for f in got] == [
        ("SMB signing not required", "10.0.0.5:445", "INFO"), ("Anonymous FTP login", "10.0.0.7:21", "INFO")]
    assert all(f.severity_source == sv.NO_SEVERITY for f in got)


def test_an_html_table_under_its_heading_and_no_count_table():
    got = [(f.title, f.severity, f.target) for f in _read("r.html", WAPITI)]
    assert got == [("Cross Site Scripting", "HIGH", "http://web01/search.php"),
                   ("Content Security Policy Configuration", "LOW", "http://web01/")]


def test_a_label_value_table_is_one_finding():
    got = _read("r.html", LABELLED_HTML)
    assert [(f.title, f.severity, f.target, f.remediation) for f in got] == [
        ("Open redirect", "MEDIUM", "https://app.example.test/go?to=", "Allow-list targets.")]


@pytest.mark.parametrize("name", ["gvm_report.txt", "gvm_report.pdf", "gvm_report.docx"])
def test_an_openvas_txt_report_is_read_by_its_nvt_blocks(name):
    got = {f.title: f for f in _read(name, GVM_TXT)}
    ssl, os_ = got["SSL/TLS: Report Vulnerable Cipher Suites for HTTPS"], got["OS Detection Consolidation and Reporting"]
    assert (ssl.severity, ssl.severity_score, ssl.target) == ("HIGH", 7.5, "192.168.1.10:443/tcp")
    assert ssl.plugin_id == "1.3.6.1.4.1.25623.1.0.108031" and ssl.cve_list == ["CVE-2016-2183"]
    assert ssl.description == "This routine reports all SSL/TLS cipher suites accepted by a service."
    assert ssl.remediation == "Remove support for the listed cipher suites."
    assert ssl.evidence == "TLS_RSA_WITH_3DES_EDE_CBC_SHA (SWEET32)" and ssl.source_tool == "OpenVAS"
    assert (os_.severity, os_.target) == ("INFO", "192.168.1.11")
    assert len(got) == 2


def test_an_openvas_pdf_report_is_read_by_its_nvt_blocks():
    got = {f.title: f for f in _read("gvm.pdf", GVM_PDF_TEXT)}
    ftp, ssh = got["vsftpd Compromised Source Packages Backdoor Vulnerability"], got[
        "Weak Encryption Algorithm(s) Supported (SSH)"]
    # Greenbone's own rating ("High"), as its XML export is read, whatever the score.
    assert (ftp.severity, ftp.severity_score, ftp.target) == ("HIGH", 10.0, "192.168.1.11:21/tcp")
    assert ftp.description == "vsftpd is prone to a backdoor vulnerability."      # not its QoD line
    assert ftp.remediation == "The repaired package can be downloaded."           # not "Solution type"
    assert ftp.cve_list == ["CVE-2011-2523"] and ftp.confidence == "Certain"
    assert (ssh.severity, ssh.target, ssh.remediation) == (
        "MEDIUM", "192.168.1.11:22/tcp", "Disable the weak encryption algorithm(s).")
    assert len(got) == 2


def test_labelled_blocks_of_a_document_are_read():
    from src.backend.vapt.parsers.generic_report_parser import read_labelled
    got = {f.title: f for f in read_labelled("scan.pdf", LABELLED)}
    sqli = got["Boolean Based SQL Injection"]
    assert (sqli.severity, sqli.severity_score, sqli.target) == ("CRITICAL", 10.0, "https://shop.example.test/product?id=1")
    assert sqli.description == "Invicti identified a Boolean-Based SQL Injection in the id parameter."
    assert sqli.remediation == "Use parameterized queries." and sqli.source_tool == "Invicti"
    xfo = got["Missing X-Frame-Options Header"]
    assert (xfo.severity, xfo.remediation) == ("LOW", "Send X-Frame-Options: DENY.")
    jq = got["Outdated jQuery Library"]
    # No URL of its own: the target named above the findings.
    assert (jq.severity, jq.target, jq.cve_list) == ("MEDIUM", "https://shop.example.test", ["CVE-2020-11022"])
    assert len(got) == 3


def test_findings_under_headings_are_not_labelled_blocks():
    # A written report names each finding in a heading: read as written, not here.
    from src.backend.vapt.parsers.generic_report_parser import read_labelled
    text = "SQL injection in login\nSeverity: High\nURL: https://a/login\n\nOpen redirect\nSeverity: Low\n"
    assert read_labelled("report.docx", text) == []


def _rated(value):
    # "rating": a name no parser of a named tool reads a severity from.
    return ('{"results": [{"name": "Weak password policy", "rating": "%s", "host": "10.0.0.1", '
            '"solution": "Enforce a minimum length."}]}' % value)


@pytest.mark.parametrize("value, want", [
    ("High", "HIGH"), ("3 - High", "HIGH"), ("Moderate", "MEDIUM"), ("Urgent", "CRITICAL"),
    ("Informational", "INFO"), ("Serious", "HIGH"), ("Minor", "LOW")])
def test_severity_words(value, want):
    f, = _read("f.json", _rated(value))
    assert (f.severity, f.severity_source) == (want, "")


@pytest.mark.parametrize("value", ["Very High", "Medium-High", "5", "P2"])
def test_a_rating_of_unknown_scale_is_others(value):
    f, = _read("f.json", _rated(value))
    assert f.severity == "INFO" and f.severity_source == sv.unknown_scale(value)


# ── what it does not read ────────────────────────────────────────────────────
@pytest.mark.parametrize("name, text", [
    ("assets.csv", "Name,IP,OS\nweb01,10.0.0.5,Ubuntu\ndb01,10.0.0.6,RHEL\n"),
    ("packages.csv", "Name,Version,Description\nopenssl,3.0.2,TLS library\nzlib,1.2.11,compression\n"),
    ("inventory.xml", "<hosts><host><name>web01</name><ip>10.0.0.5</ip><level>2</level></host>"
                      "<host><name>db01</name><ip>10.0.0.6</ip><level>3</level></host></hosts>"),
    ("counts.html", "<html><h2>Results</h2><table><tr><th>Severity</th><th>Count</th></tr>"
                    "<tr><td>High</td><td>4</td></tr></table></html>"),
    ("ms17.txt", METASPLOIT),
    # A compliance gap names its control: not a vulnerability.
    ("iso_gaps.json", '[{"control": "8.15", "finding": "Logging requirements missing", "severity": "High", '
                      '"recommendation": "Define logging."}, {"control": "8.17", "finding": "NTP not documented", '
                      '"severity": "Medium", "recommendation": "Document NTP."}]'),
    ("notes.txt", "Scanned the network on Monday. Nothing remarkable, see the ticket."),
])
def test_not_findings_are_not_read(name, text):
    assert _read(name, text) == []


def test_only_vapt_never_ocr_or_documents_or_the_import():
    assert _read("f.xml", ACUNETIX, framework="pqc") == []
    assert _read("ocr_shot.png.txt", NO_SEVERITY_CSV) == []
    assert GenericReportParser().parse("report.pdf", NO_SEVERITY_CSV) == ([], [])
    # Import manual findings reads written reports itself; it is unchanged.
    assert _read("f.xml", ACUNETIX, scanners_only=True) == []


def test_a_file_a_parser_reads_never_reaches_it(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("the generic reader was asked")
    monkeypatch.setattr(GenericReportParser, "parse", boom)
    nessus = ('<?xml version="1.0" ?><NessusClientData_v2><Report name="s"><ReportHost name="10.0.0.5">'
              '<ReportItem port="443" svc_name="www" protocol="tcp" severity="2" pluginID="104743" '
              'pluginName="TLS Version 1.0 Protocol Detection" pluginFamily="General"><risk_factor>Medium'
              '</risk_factor><description>TLS 1.0.</description><solution>Disable it.</solution></ReportItem>'
              '</ReportHost></Report></NessusClientData_v2>')
    assert [f.title for f in _read("scan.nessus", nessus)] == ["TLS Version 1.0 Protocol Detection"]
    csv = ("Target,Vulnerability,Risk Rating,Details,Fix\n"
           "10.0.0.5,Outdated OpenSSH 7.2,High,OpenSSH 7.2p2 is end of life,Upgrade OpenSSH\n")
    assert [f.source_tool for f in _read("tracker.csv", csv)] == ["Pentest Report"]


def test_it_is_not_one_of_the_parsers_that_decide_what_a_file_is():
    from src.backend.vapt.parsers import ALL_PARSERS
    assert not any(isinstance(p, GenericReportParser) for p in ALL_PARSERS)


# ── the scan ─────────────────────────────────────────────────────────────────
@pytest.fixture
def S(tmp_path, monkeypatch):
    eng = create_engine("sqlite:///" + str(tmp_path / "generic.db"))
    Base.metadata.create_all(eng)
    S = sessionmaker(bind=eng)
    monkeypatch.setattr(worker, "SessionLocal", S)
    return S


def _scan(S, tmp_path, sid, files):
    s = S()
    rep = AuditReport(session_id=sid, session_title=sid, framework="VAPT Framework Controls", created_by="a")
    s.add(rep)
    s.commit()
    rid, evs = rep.id, []
    for name, data in files:
        (tmp_path / name).write_bytes(data)
        ev = EvidenceFile(report_id=rid, filename=name, file_path=str(tmp_path / name), is_deleted=False)
        s.add(ev)
        s.commit()
        evs.append({"id": ev.id, "name": name, "bytes": data})
    s.close()
    worker._run_fast_technical_vapt_bg(
        sid, [{"name": f["name"], "bytes": f["bytes"], "text": None, "evidence_id": f["id"]} for f in evs],
        set(), {}, framework="VAPT Framework Controls", ai_recommendations=False,
        evidence_files=[{"id": f["id"], "name": f["name"]} for f in evs])
    with worker._bg_lock:
        result = worker._bg_results.pop(sid, None)
    s = S()
    rows = s.query(Finding).filter(Finding.report_id == rid).order_by(Finding.id).all()
    s.close()
    return result, rows


def test_the_scan_reads_another_tools_export_and_names_what_it_cannot(S, tmp_path):
    clean_nessus = (b'<?xml version="1.0" ?><NessusClientData_v2><Report name="s"><ReportHost name="10.0.0.8">'
                    b'<HostProperties><tag name="host-ip">10.0.0.8</tag></HostProperties></ReportHost>'
                    b'</Report></NessusClientData_v2>')
    result, rows = _scan(S, tmp_path, "generic-1", [
        ("acunetix_export.xml", ACUNETIX.encode()), ("nexpose.xml", NEXPOSE.encode()),
        ("ms17_check.txt", METASPLOIT.encode()), ("clean.nessus", clean_nessus)])
    got = {r.control_name: r for r in rows}
    assert {"SQL injection", "Clickjacking: X-Frame-Options header missing", "SMBv1 enabled",
            "TLS/SSL Server Supports Weak Cipher Algorithms"} <= set(got)
    assert got["SQL injection"].severity == "HIGH" and got["SQL injection"].severity_source == ""
    assert got["SMBv1 enabled"].severity == "HIGH"
    assert "a scale the tool does not know" in got["SMBv1 enabled"].severity_source
    notice = result["notice"]
    assert "ms17_check.txt" in notice and "does not recognise its format" in notice
    # A scan the tool knows that found nothing is a clean result, not unread.
    for name in ("acunetix_export.xml", "nexpose.xml", "clean.nessus"):
        assert name not in notice


def test_a_labelled_word_report_keeps_every_finding(S, tmp_path):
    # Read as written it gave "Parameter: id" as a finding and lost two.
    from docx import Document
    d = Document()
    for line in LABELLED.splitlines():
        d.add_paragraph(line)
    b = io.BytesIO()
    d.save(b)
    result, rows = _scan(S, tmp_path, "generic-3", [("invicti.docx", b.getvalue())])
    assert sorted((r.control_name, r.severity) for r in rows) == [
        ("Boolean Based SQL Injection", "CRITICAL"), ("Missing X-Frame-Options Header", "LOW"),
        ("Outdated jQuery Library", "MEDIUM")]
    assert result["notice"] == ""


def test_an_openvas_pdf_through_the_scan(S, tmp_path):
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Preformatted, SimpleDocTemplate
    b = io.BytesIO()
    SimpleDocTemplate(b, pagesize=A4).build([Preformatted(GVM_PDF_TEXT, getSampleStyleSheet()["Code"])])
    result, rows = _scan(S, tmp_path, "generic-4", [("gvm_report.pdf", b.getvalue())])
    assert sorted((r.control_name, r.severity) for r in rows) == [
        ("Weak Encryption Algorithm(s) Supported (SSH)", "MEDIUM"),
        ("vsftpd Compromised Source Packages Backdoor Vulnerability", "HIGH")]
    assert result["notice"] == ""


def test_a_scan_of_known_files_says_nothing_more(S, tmp_path):
    result, rows = _scan(S, tmp_path, "generic-2", [("issues.csv", NO_SEVERITY_CSV.encode())])
    assert [r.control_name for r in rows] == ["SMB signing not required", "Anonymous FTP login"]
    assert all(r.severity_source == sv.NO_SEVERITY for r in rows)
    assert result["notice"] == ""
