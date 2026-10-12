# -*- coding: utf-8 -*-
"""The AI executive summary is told which finding each CVE/CWE belongs to.

All of a scan's references went to the model as one list labelled "CVEs
identified" -- CWEs included -- apart from the findings, so it had to guess whose
they were. A live run on a two-finding Burp scan (SQL injection, CWE-89; a
cookie without HttpOnly, CWE-16 and CWE-1004) wrote: "Conduct a targeted code
review of all database interaction points to ensure CWE-1004 and CWE-16 are
fully addressed". Each finding's references now sit on its own line, and the
scan-wide list holds CVEs only.
"""
import re

from src.core.parsers import report_narrative_llm as rn

FINDINGS = [
    {"title": "SQL injection (/catalog/filter [category parameter])", "severity": "HIGH",
     "target": "https://shop.test/catalog/filter", "source_tool": "Burp Suite", "cve_list": ["CWE-89"]},
    {"title": "Cookie without HttpOnly flag set (/)", "severity": "LOW",
     "target": "https://shop.test/", "source_tool": "Burp Suite", "cve_list": ["CWE-16", "CWE-1004"]},
    {"title": "SSL Medium Strength Cipher Suites Supported (SWEET32)", "severity": "HIGH",
     "target": "10.0.0.5:443/tcp", "source_tool": "Nessus", "cve_list": ["CVE-2016-2183", "CWE-327"]},
    {"title": "Open TCP Services List", "severity": "INFO", "target": "10.0.0.5", "source_tool": "Qualys"},
]


def test_each_finding_carries_its_own_references():
    facts = rn.summarise_findings(FINDINGS)
    assert facts["titles"] == [
        "HIGH: SQL injection (/catalog/filter [category parameter]) [CWE-89]",
        "LOW: Cookie without HttpOnly flag set (/) [CWE-16, CWE-1004]",
        "HIGH: SSL Medium Strength Cipher Suites Supported (SWEET32) [CVE-2016-2183, CWE-327]",
        "INFO: Open TCP Services List",
    ]
    assert facts["cves"] == ["CVE-2016-2183"]                 # CVEs only, no CWE


def test_the_prompt_lists_cves_as_cves_and_references_by_finding(monkeypatch):
    sent = {}

    def fake_llm(prompt, model, **kw):
        sent["prompt"] = prompt
        return ('{"overview": "The scan of shop.test found an SQL injection and a cookie issue.", '
                '"recommendations": "1. Parameterise the category filter query. 2. Set HttpOnly."}')

    import src.core.llm_client as llm
    monkeypatch.setattr(llm, "query_llm", fake_llm)
    assert rn.generate_report_narrative(FINDINGS, model="m") is not None
    p = sent["prompt"]
    assert re.search(r"^CVEs identified: CVE-2016-2183$", p, re.M), p
    assert "  - HIGH: SQL injection (/catalog/filter [category parameter]) [CWE-89]" in p
    assert "  - LOW: Cookie without HttpOnly flag set (/) [CWE-16, CWE-1004]" in p
    assert "never cite it for another" in p


def test_a_scan_without_cves_says_so():
    facts = rn.summarise_findings(FINDINGS[:2])
    assert facts["cves"] == []
