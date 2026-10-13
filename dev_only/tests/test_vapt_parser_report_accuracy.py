# -*- coding: utf-8 -*-
"""What an end-to-end check of every scanner parser found in the reports.

22 sample files -- Burp, Nessus (CSV and .nessus), Qualys, OpenVAS (XML, CSV),
ZAP, Nuclei, Nikto, WPScan, sslscan, testssl, enum4linux, masscan, sqlmap,
Nmap, Trivy (table, JSON), Semgrep SARIF, npm audit, a findings tracker CSV and
a Word pentest report -- were scanned through the app with AI off and both
reports read against the files. Titles, severities, targets, CVE/CWE, CVSS
(or "no CVSS" where the scanner gives none), tools, counts and contents pages
were right. Three things were not:

  * the 2.2 scope list broke "host (address):port" -- Nikto's, OpenVAS's,
    sslscan's, Nmap's "shop.test (10.0.0.5):80" became "shop.test" and ":80";
    and it listed a parser's placeholder "Target Host" as "Host" and "Target";
  * a finding whose scan named no target read "Location / Target: Target Host"
    and, from sqlmap, "... in the GET parameter 'id' on Target Host";
  * Nmap's and Nikto's titles were cut mid-word ("vsFTPd version 2.3.4 b",
    "Apache 2.2.34 is the EOL for the").
"""
import io

from src.backend.reports import export as rx
from src.backend.vapt.parsers import parse_tool_file
from src.backend.vapt.parsers.finding_schema import short_title

from dev_only.tests.fixtures.scanner_formats import S

NMAP_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sV --script vuln 10.0.0.7">
<host><status state="up"/><address addr="10.0.0.7" addrtype="ipv4"/>
<hostnames><hostname name="files01.corp.test" type="PTR"/></hostnames>
<ports><port protocol="tcp" portid="21"><state state="open"/><service name="ftp" product="vsftpd" version="2.3.4"/>
<script id="ftp-vsftpd-backdoor" output="&#xa;  VULNERABLE:&#xa;  vsFTPd version 2.3.4 backdoor&#xa;    State: VULNERABLE (Exploitable)&#xa;    IDs:  CVE:CVE-2011-2523  BID:48539&#xa;    Risk factor: High&#xa;"/>
</port></ports></host></nmaprun>"""


# -- the scope list -------------------------------------------------------------

def test_scope_keeps_host_and_address_together_and_drops_notes_and_placeholders():
    got = rx._vapt_scope_targets([{"target": t} for t in (
        "shop.test (10.0.0.5):80", "files01.corp.test (10.0.0.7)", "10.20.30.40:443/tcp (www)",
        "https://shop.test/catalog [Referer HTTP header]", "https://shop.test/api/user (/api/user)",
        "Target Host", "Not recorded", "10.0.0.5 / web01:443", "A.test:445/tcp, B.test:445/tcp")])
    assert got == sorted(["shop.test (10.0.0.5):80", "files01.corp.test (10.0.0.7)", "10.20.30.40:443/tcp",
                          "https://shop.test/catalog", "https://shop.test/api/user", "10.0.0.5 / web01:443",
                          "A.test:445/tcp", "B.test:445/tcp"])


# -- a target the scan did not name ----------------------------------------------

def test_a_placeholder_target_is_shown_as_not_recorded():
    assert rx._vapt_target_shown("Target Host") == "Not recorded in the scan file"
    assert rx._vapt_target_shown("10.0.0.5:443/tcp") == "10.0.0.5:443/tcp"
    assert rx._vapt_poc_ids("Target Host: Target Host\nScanner:     sqlmap") == \
        "Target Host: Not recorded in the scan file\nScanner:     sqlmap"


def test_sqlmap_without_a_url_does_not_name_a_host():
    name, content, _ = S["sqlmap_log"]
    f = parse_tool_file(name, content, framework="vapt")[0][0]
    assert "on Target Host" not in f.description
    assert f.description.startswith("sqlmap confirmed an exploitable SQL injection in the GET parameter 'id'. ")


def test_the_reports_say_not_recorded_for_it():
    from docx import Document
    from pypdf import PdfReader
    finding = {"control_id": "VAPT-1", "title": "SQL Injection confirmed in GET parameter 'id'", "severity": "CRITICAL",
               "status": "Non-Compliant", "final_result": "NON_COMPLIANT", "source_tool": "sqlmap",
               "target": "Target Host", "description": "sqlmap confirmed an exploitable SQL injection.",
               "recommendation": "Use parameterised queries.",
               "evidence_snippet": "Target Host: Target Host\nScanner:     sqlmap\nPlugin Output:\nPayload: id=1 AND 1=1"}
    pdf = rx.export_pdf_report("t", [finding], [], "FINAL", audit_type="vapt")
    text = " ".join(" ".join((p.extract_text() or "").split()) for p in PdfReader(io.BytesIO(pdf)).pages)
    assert "Location / Target Not recorded in the scan file" in text
    assert "Target Host: Target Host" not in text
    scope = text[text.index("Scope targets:", text.index("2.2 Analysis Overview", 3000)):]
    scope = scope[:scope.index("Assessment Date")]
    # nothing named: the scope says so, not "Host" and "Target" as if they were hosts
    assert scope.replace("Scope targets:", "").strip() == "Not recorded in the scan file"
    d = Document(io.BytesIO(rx.export_docx_report("t", [finding], [], "FINAL", audit_type="vapt")))
    assert any("Location / Target: Not recorded in the scan file" in p.text for p in d.paragraphs)


# -- titles ------------------------------------------------------------------------

def test_short_title_never_cuts_a_word():
    assert short_title("short", 20) == "short"
    assert short_title("/: Apache/2.4.29 appears to be outdated (current is at least Apache/2.4.54). "
                       "Apache 2.2.34 is the EOL for the 2.x branch.", 110) == \
        "/: Apache/2.4.29 appears to be outdated (current is at least Apache/2.4.54)."
    t = short_title("word " * 40, 50)
    assert t.endswith("...") and len(t) <= 50 and t[:-3].split()[-1] == "word"


def test_nmap_and_nikto_titles_are_whole():
    f = parse_tool_file("nmap_vuln.xml", NMAP_XML, framework="vapt")[0][0]
    assert f.title == "Nmap: Vuln Script Finding: ftp-vsftpd-backdoor: vsFTPd version 2.3.4 backdoor (21/tcp)"
    name, content, _ = S["nikto_json"]
    titles = [x.title for x in parse_tool_file(name, content, framework="vapt")[0]]
    assert "Nikto: /: Apache/2.4.29 appears to be outdated (current is at least Apache/2.4.54)." in titles
    assert not [t for t in titles if t.rstrip().endswith((" the", " b"))]
