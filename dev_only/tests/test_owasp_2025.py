# -*- coding: utf-8 -*-
"""A VAPT finding's OWASP Top 10:2025 category and OWASP's sentence for it --
the generic description in the report's Vulnerability Name cell and on the
Audit Records card (the owner, 2026-11-04: OWASP 2025, the sentence only).

    pytest dev_only/tests/test_owasp_2025.py -v
"""
import json
import os

import pytest

from src.backend.shared import paths
from src.backend.vapt import owasp2025

DATA = json.load(open(os.path.join(paths.KNOWLEDGE_DIR, "owasp_top10_2025.json"), encoding="utf-8"))
INJECTION = ("An injection vulnerability is an application flaw that allows untrusted user input to be sent to an "
             "interpreter (e.g. a browser, database, the command line) and causes the interpreter to execute parts "
             "of that input as commands.")


def test_the_ten_categories_and_their_sentences_are_owasps():
    cats = DATA["categories"]
    assert sorted(cats) == ["A%02d" % i for i in range(1, 11)]
    assert [cats[c]["title"] for c in sorted(cats)] == [
        "Broken Access Control", "Security Misconfiguration", "Software Supply Chain Failures",
        "Cryptographic Failures", "Injection", "Insecure Design", "Authentication Failures",
        "Software or Data Integrity Failures", "Security Logging & Alerting Failures",
        "Mishandling of Exceptional Conditions"]
    assert cats["A05"]["definition"] == INJECTION
    assert cats["A01"]["definition"] == ("Access control enforces policy such that users cannot act outside of "
                                         "their intended permissions.")
    for c in cats.values():
        d = c["definition"]
        assert d and d[-1] in ".”" and "](" not in d and "�" not in d, d   # one sentence, no markup


def test_owasps_cwe_lists_are_kept_whole():
    sizes = {c: len(v["cwes"]) for c, v in DATA["categories"].items()}
    assert sizes == {"A01": 40, "A02": 16, "A03": 6, "A04": 32, "A05": 37, "A06": 39, "A07": 36, "A08": 14,
                     "A09": 5, "A10": 24}
    assert len(DATA["cwe"]) == sum(sizes.values())          # no CWE in two categories


def test_the_licence_and_the_credit_line_ship_with_the_text():
    assert "CC BY-SA 4.0" in DATA["notice"] and "OWASP Foundation" in DATA["notice"]
    assert owasp2025.credit() == DATA["credit"]
    assert "OWASP Top 10:2025" in DATA["credit"] and "CC BY-SA 4.0" in DATA["credit"]


@pytest.mark.parametrize("cwes,title,label", [
    (["CWE-89"], "Anything", "A05:2025 Injection"),                       # a CWE it states, OWASP's list
    (["CVE-2021-41773", "CWE-22"], "Apache HTTP Server", "A01:2025 Broken Access Control"),
    ([], "Stored Cross-Site Scripting", "A05:2025 Injection"),            # its name's 2021 class, carried
    ([], "Visual PoC: SQL Injection", "A05:2025 Injection"),
    ([], "Server-Side Request Forgery", "A01:2025 Broken Access Control"),   # SSRF rolled into A01
    ([], "Vulnerable JavaScript dependency", "A03:2025 Software Supply Chain Failures"),
    ([], "Weak TLS cipher suites", "A04:2025 Cryptographic Failures"),
    ([], "Open redirection (reflected) open redirect", "A01:2025 Broken Access Control"),  # the CWE its name denotes
    ([], "Cookie without Secure flag set", "A02:2025 Security Misconfiguration"),
])
def test_a_finding_takes_the_category_that_names_it(cwes, title, label):
    got = owasp2025.classify(cwes, title)
    assert got and got["label"] == label, got
    assert got["definition"] == DATA["categories"][label[:3]]["definition"]


@pytest.mark.parametrize("cwes,title", [
    ([], "Telnet open"),
    ([], "Server banner"),
    (["CVE-2021-1234"], "Something odd"),      # a CVE is not a CWE
    ([], ""),
])
def test_a_finding_nothing_names_has_none_not_a_guess(cwes, title):
    """The 2021 mapper files anything it does not recognise under Security
    Misconfiguration; OWASP's sentence under a guessed category would be false."""
    assert owasp2025.classify(cwes, title) is None
