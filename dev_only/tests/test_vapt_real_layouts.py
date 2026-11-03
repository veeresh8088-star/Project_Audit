# -*- coding: utf-8 -*-
"""Layouts of real scanner exports the readers missed.

    pytest dev_only/tests/test_vapt_real_layouts.py -v

Real exports (OWASP DefectDojo's published samples, run outside the repo)
were read through the scan's readers; six layouts gave nothing or nearly
nothing. Each sample here is written for this test in the same layout -- no
real export is kept in the repo.
"""
import json

from src.backend.vapt.parsers import parse_tool_file
from src.backend.vapt.readers import reader_status


def _found(name, text):
    a, i = parse_tool_file(name, text, framework="vapt")
    return list(a or []) + (i if isinstance(i, list) else [])


def _total(name, text):
    st = reader_status(name, text.encode())
    return st["reader"], sum((st["counts"] or {}).values())


# ── HCL AppScan XML ──────────────────────────────────────────────────────────
# An issue type, its advisory and its fix all share one id: resolved across
# the whole report, every issue's type was its advisory (no name) and was
# skipped -- 0 of 60. AppScan on Cloud also writes the type, place and
# parameter on each issue (issue-type-name, location, element).
ASOC = """<?xml version="1.0" encoding="utf-8"?>
<xml-report name="AppScan Report" AsocXmlExportVersion="1.7" technology="Mixed">
  <dictionary><item id="issueDetail">Issue Detail</item></dictionary>
  <issue-type-group>
    <item id="attLoginNotOverSSL" maxIssueSeverity="3"><name>Unencrypted Login Request</name></item>
  </issue-type-group>
  <issue-group>
    <item id="1"><severity>High</severity><severity-id>3</severity-id><cvss-score>8.2</cvss-score><cwe>523</cwe>
      <issue-type><ref>attLoginNotOverSSL</ref></issue-type><advisory><ref>attLoginNotOverSSL</ref></advisory>
      <entity><ref>-913</ref></entity><url><ref>997</ref></url>
      <issue-type-name>Unencrypted Login Request</issue-type-name>
      <location>http://shop.test/login.action</location><element>password</element><element-type>Parameter</element-type>
    </item>
    <item id="2"><severity>High</severity><severity-id>3</severity-id><cwe>523</cwe>
      <issue-type><ref>attLoginNotOverSSL</ref></issue-type><advisory><ref>attLoginNotOverSSL</ref></advisory>
      <issue-type-name>Unencrypted Login Request</issue-type-name>
      <location>http://shop.test/register.action</location><element>password</element><element-type>Parameter</element-type>
    </item>
  </issue-group>
  <article-group><item id="attLoginNotOverSSL"><title>Unencrypted Login Request</title></item></article-group>
</xml-report>"""

DAST = """<?xml version="1.0" encoding="utf-8"?>
<xml-report name="AppScan Report" technology="DAST" xmlExportVersion="2.7">
  <issue-type-group>
    <item id="attCrossSiteScripting"><name>Cross-Site Scripting</name><cwe>79</cwe>
      <advisory><ref>attCrossSiteScripting</ref></advisory>
      <fix-recommendation><ref>attCrossSiteScripting</ref></fix-recommendation></item>
  </issue-type-group>
  <fix-recommendation-group>
    <item id="attCrossSiteScripting"><general><fixRecommendation>Encode every user input.</fixRecommendation></general></item>
  </fix-recommendation-group>
  <url-group><item id="u1"><name>https://demo.test/search.jsp</name></item></url-group>
  <entity-group><item id="e1"><name>query</name><entity-type>Parameter</entity-type></item></entity-group>
  <issue-group>
    <item id="i1"><severity>High</severity><issue-type><ref>attCrossSiteScripting</ref></issue-type>
      <url><ref>u1</ref></url><entity><ref>e1</ref></entity></item>
  </issue-group>
  <advisory-group><item id="attCrossSiteScripting"><advisory><name>XSS advisory</name></advisory></item></advisory-group>
</xml-report>"""


def test_appscan_on_cloud_xml_is_read_issue_by_issue():
    fs = _found("asoc.xml", ASOC)
    assert sorted((f.title, f.severity, f.target) for f in fs) == [
        ("Unencrypted Login Request", "HIGH", "http://shop.test/login.action [password (Parameter)]"),
        ("Unencrypted Login Request", "HIGH", "http://shop.test/register.action [password (Parameter)]")]
    assert _total("asoc.xml", ASOC) == ("HCL AppScan", 2)


def test_appscan_dast_xml_resolves_each_reference_in_its_own_group():
    (f,) = _found("dast.xml", DAST)
    assert (f.title, f.severity, f.target) == ("Cross-Site Scripting", "HIGH",
                                                "https://demo.test/search.jsp [query (Parameter)]")
    assert "Encode every user input." in f.remediation and f.cve_list == ["CWE-79"]


def test_an_appscan_xml_with_no_issues_is_appscan_not_burp():
    """Its dictionary holds "Issue Detail", which the Burp reader took as its own."""
    empty = ASOC.split("<issue-group>")[0] + "</xml-report>"
    assert _total("none.xml", empty) == ("HCL AppScan", 0)


# ── OpenVAS / Greenbone XML ─────────────────────────────────────────────────
def _gvm(results):
    body = "".join(
        f'<result id="{rid}"><name>{name}</name><host>10.0.0.5</host><port>{port}</port>'
        f'<nvt oid="1.3.6.1.4.1.25623.1.0.{sum(map(ord, name))}"><name>{name}</name></nvt><threat>High</threat>'
        f'<severity>7.5</severity><description>Found.</description></result>'
        for rid, name, port in results)
    return ('<report id="r1" format_id="a994b278-1f62-11e1-96ac-406186ea4fc5"><task id="t1"><name>scan</name></task>'
            f'<report id="r2"><results>{body}</results></report></report>')


def test_openvas_results_sharing_an_id_are_each_kept():
    """An anonymised real report gave all 44 results one id; 43 were lost."""
    xml = _gvm([("same", "vsftpd backdoor", "21/tcp"), ("same", "Telnet cleartext", "23/tcp"),
                ("same", "MySQL weak password", "3306/tcp")])
    assert _total("gvm.xml", xml) == ("OpenVAS", 3)


def test_the_same_openvas_result_listed_twice_is_one():
    assert _total("gvm.xml", _gvm([("a", "Telnet cleartext", "23/tcp"), ("a", "Telnet cleartext", "23/tcp")]))[1] == 1


def test_a_greenbone_report_with_no_results_is_greenbone_not_unknown():
    st = reader_status("empty.xml", _gvm([]).encode())
    assert st["kind"] == "tool" and "OpenVAS" in st["reader"] and sum(st["counts"].values()) == 0


# ── Qualys Scan / Asset Data Report XML ─────────────────────────────────────
QUALYS_ADR = """<?xml version="1.0" encoding="UTF-8" ?>
<!DOCTYPE ASSET_DATA_REPORT SYSTEM "https://qualysguard.qualys.com/asset_data_report.dtd">
<ASSET_DATA_REPORT><HEADER><COMPANY>Test</COMPANY></HEADER>
<HOST_LIST>
 <HOST><IP>10.0.0.5</IP><DNS>web01</DNS><VULN_INFO_LIST>
  <VULN_INFO><QID id="qid_38173">38173</QID><TYPE>Vuln</TYPE><PORT>443</PORT><RESULT>RC4 offered</RESULT></VULN_INFO>
  <VULN_INFO><QID id="qid_6">6</QID><TYPE>Ig</TYPE><RESULT>web01</RESULT></VULN_INFO>
 </VULN_INFO_LIST></HOST>
 <HOST><IP>10.0.0.6</IP><VULN_INFO_LIST>
  <VULN_INFO><QID id="qid_38173">38173</QID><TYPE>Vuln</TYPE><PORT>8443</PORT></VULN_INFO>
 </VULN_INFO_LIST></HOST>
</HOST_LIST>
<GLOSSARY><VULN_DETAILS_LIST>
 <VULN_DETAILS id="qid_38173"><QID>38173</QID><TITLE>SSL Certificate - Weak Cipher RC4</TITLE><SEVERITY>4</SEVERITY>
  <THREAT>RC4 is weak.</THREAT><IMPACT>Traffic can be read.</IMPACT><SOLUTION>Disable RC4.</SOLUTION>
  <CVE_ID_LIST><CVE_ID><ID>CVE-2013-2566</ID></CVE_ID></CVE_ID_LIST></VULN_DETAILS>
 <VULN_DETAILS id="qid_6"><QID>6</QID><TITLE>DNS Host Name</TITLE><SEVERITY>1</SEVERITY></VULN_DETAILS>
</VULN_DETAILS_LIST></GLOSSARY></ASSET_DATA_REPORT>"""


def test_qualys_asset_data_report_xml_is_read_result_by_result():
    """A real one of 301 results gave 1."""
    fs = sorted(_found("qualys.xml", QUALYS_ADR), key=lambda f: f.target)
    assert [(f.title, f.severity, f.target) for f in fs] == [
        ("DNS Host Name", "INFO", "10.0.0.5 / web01"),
        ("SSL Certificate - Weak Cipher RC4", "HIGH", "10.0.0.5 / web01:443"),
        ("SSL Certificate - Weak Cipher RC4", "HIGH", "10.0.0.6:8443")]
    rc4 = fs[1]
    assert rc4.cve_list == ["CVE-2013-2566"] and rc4.remediation == "Disable RC4." and rc4.plugin_id == "38173"


# ── Nessus: Tenable.sc and Tenable Vulnerability Management CSV ─────────────
TENABLE_SC = ('"Plugin","Plugin Name","Family","Severity","IP Address","Protocol","Port","DNS Name",'
              '"Plugin Output","Synopsis","Description","Solution","Risk Factor","CVSS V3 Base Score","CVE"\n'
              '"42873","SSL Medium Strength Cipher Suites Supported","General","High","10.0.0.5","TCP","443","",'
              '"Plugin Output: 3DES","Weak ciphers","Medium strength ciphers.","Reconfigure the ciphers.","Medium",'
              '"7.5","CVE-2016-2183"\n'
              '"42873","SSL Medium Strength Cipher Suites Supported","General","High","10.0.0.5","TCP","8443","",'
              '"Plugin Output: 3DES","Weak ciphers","Medium strength ciphers.","Reconfigure the ciphers.","Medium",'
              '"7.5","CVE-2016-2183"\n')

TENABLE_VM = ("definition.name;definition.id;asset.display_ipv4_address;asset.host_name;port;protocol;severity;"
              "definition.solution;definition.synopsis;definition.cve;definition.cvss3.base_score;output;state\n"
              "Network daemons not managed by the package system;33851;10.0.0.1;web1;0;TCP;Low;Remove them.;"
              "Unmanaged daemons.;;3.1;\"/usr/sbin/x\nis not managed\";ACTIVE\n"
              "OpenSSH < 9.3 Multiple Vulnerabilities;174078;10.0.0.2;web2;22;TCP;High;Upgrade OpenSSH.;"
              "Old OpenSSH.;CVE-2023-25136;8.1;OpenSSH_8.9;NEW\n")


def test_tenable_sc_csv_is_read_with_its_own_severity():
    """Tenable.sc rates the result High in "Severity"; "Risk Factor" keeps the plugin's Medium."""
    fs = _found("tenable_sc.csv", TENABLE_SC)
    assert sorted((f.title, f.severity, f.target) for f in fs) == [
        ("SSL Medium Strength Cipher Suites Supported", "HIGH", "10.0.0.5:443/TCP"),
        ("SSL Medium Strength Cipher Suites Supported", "HIGH", "10.0.0.5:8443/TCP")]
    assert all(f.source_tool == "Nessus" and f.cve_list == ["CVE-2016-2183"] for f in fs)


def test_tenable_vulnerability_management_csv_separated_by_semicolons():
    """A real one of 99 results was read by nothing."""
    fs = sorted(_found("tenable_vm.csv", TENABLE_VM), key=lambda f: f.plugin_id)
    assert [(f.plugin_id, f.severity, f.target) for f in fs] == [("174078", "HIGH", "10.0.0.2:22/TCP"),
                                                                 ("33851", "LOW", "10.0.0.1")]
    assert fs[0].cve_list == ["CVE-2023-25136"] and fs[0].remediation == "Upgrade OpenSSH."
    assert _total("tenable_vm.csv", TENABLE_VM) == ("Nessus", 2)


# ── Gobuster and masscan ─────────────────────────────────────────────────────
def test_gobuster_output_without_the_leading_slash():
    """gobuster 3.x writes its -o file without the "/": none of three real ones was read."""
    out = ("robots.txt           (Status: 200) [Size: 49]\n"
           "admin                (Status: 301) [Size: 169] [--> http://shop.test/admin/]\n"
           ".git                 (Status: 301) [Size: 169] [--> http://shop.test/.git/]\n")
    fs = _found("gobuster.txt", out)
    assert len(fs) == 3 and all(f.source_tool == "Gobuster" for f in fs)
    assert any("/.git" in (f.title + f.target + f.evidence) for f in fs)


def test_masscan_json_reads_as_its_console_output():
    data = [{"ip": "10.0.0.7", "timestamp": "1", "ports": [{"port": 23, "proto": "tcp", "status": "open"}]},
            {"ip": "10.0.0.7", "timestamp": "1", "ports": [{"port": 8080, "proto": "tcp", "status": "open"}]}]
    as_json = _found("masscan.json", json.dumps(data))
    console = _found("masscan.txt", "Starting masscan 1.3.2\nDiscovered open port 23/tcp on 10.0.0.7\n"
                                    "Discovered open port 8080/tcp on 10.0.0.7\n")
    assert sorted(f.title for f in as_json) == sorted(f.title for f in console) and len(as_json) == 2
    # masscan writes "}," before the closing "]".
    trailing = "[\n" + ",\n".join(json.dumps(d) for d in data) + ",\n]\n"
    assert sorted(f.title for f in _found("masscan.json", trailing)) == sorted(f.title for f in console)


# ── Nmap: every open port, as Informational under Others ───────────────────
NMAP_XML = """<?xml version="1.0"?><nmaprun scanner="nmap">
<host><address addr="10.0.0.9" addrtype="ipv4"/><hostnames><hostname name="mail"/></hostnames><ports>
<port protocol="tcp" portid="21"><state state="open"/><service name="ftp" product="vsftpd" version="3.0.3"/></port>
<port protocol="tcp" portid="23"><state state="open"/><service name="telnet"/></port>
<port protocol="tcp" portid="3306"><state state="open"/><service name="mysql"/></port>
<port protocol="tcp" portid="8080"><state state="closed"/><service name="http-proxy"/></port>
</ports></host></nmaprun>"""


def test_nmap_lists_each_open_port_once_as_informational_under_others():
    fs = _found("scan.xml", NMAP_XML)
    by_title = {f.title: f for f in fs}
    ports = sorted(t for t in by_title if t.startswith("Nmap: Open port"))
    # Telnet has its own finding: not listed again. A closed port is not listed.
    assert not any("23/tcp" in t for t in ports) and not any("8080" in t for t in ports)
    assert any("21/tcp (ftp vsftpd 3.0.3)" in t for t in ports) and any("3306/tcp (mysql)" in t for t in ports)
    assert all(by_title[t].severity == "INFO" and by_title[t].severity_source for t in ports)
    assert any("Telnet" in t and by_title[t].severity != "INFO" for t in by_title)
    st = reader_status("scan.xml", NMAP_XML.encode())
    assert st["counts"]["OTHERS"] == len(fs) and sum(st["counts"].values()) == len(fs)
