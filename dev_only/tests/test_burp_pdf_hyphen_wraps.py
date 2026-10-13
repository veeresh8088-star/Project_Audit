# -*- coding: utf-8 -*-
"""Words the Burp imports ran together or split, against PortSwigger's sample
report read from its PDF and from its HTML.

  * A Burp PDF breaks a line at a word's own hyphen -- "client-\\nside", "DOM-\\nXSS"
    -- and the reports and the card, which join a text's lines with a space,
    printed "client- side". The PDF import joins such a break. It was the one
    difference left between the two imports' recommendations.
  * The HTML import ended a list item with a line break but did not start one,
    so a detail's list ran into the line above it: "the following action
    URL:https://ginandjuice.shop/login", "flag set:AWSALB". The PDF import of the
    same report reads "URL:" and the address on lines of their own.
"""
from src.backend.vapt.parsers.burp_parser import BurpParser, _join_hyphen_wraps

import dev_only.tests.test_scanner_parser_accuracy as T
from dev_only.tests.test_vapt_report_accuracy import BURP_PDF


def test_a_break_at_a_words_hyphen_is_joined():
    assert _join_hyphen_wraps("within the client-\nside code") == "within the client-side code"
    assert _join_hyphen_wraps("within the client- \r\n  side code") == "within the client-side code"
    assert _join_hyphen_wraps("accounts like DOM-\nXSS. Common") == "accounts like DOM-XSS. Common"
    assert _join_hyphen_wraps("uses SHA-\n256 hashes") == "uses SHA-256 hashes"


def test_other_breaks_and_dashes_are_left_alone():
    for text in ("from any\nuntrusted source",          # an ordinary wrap: the reports join it
                 "Steps:\n- Upgrade the server",        # a list line
                 "the server -\nwhich answers",         # a dash between words, not a hyphen
                 "ports 80-\n443 open",                 # a range of numbers
                 "a payload -\n<script>"):              # not a word on either side
        assert _join_hyphen_wraps(text) == text, text


def test_the_pdf_import_reads_the_wrapped_words_whole():
    text = BURP_PDF.replace(
        "Do not dynamically set redirection targets using data from an untrusted source.",
        "Defenses must be implemented within the client-\nside code to stop an arbitrary redirection target.").replace(
        "Data is read from location.search and passed to xhr.open.",
        "Data is read from location.search and passed to a client-\nside sink.")
    act, info = BurpParser()._parse_plaintext(text)
    f = next(x for x in act + info if x.title.startswith("Open redirection"))
    assert "within the client-side code" in f.remediation
    assert "passed to a client-side sink." in f.description
    assert "client-\n" not in f.remediation + f.description


def test_the_html_import_starts_a_list_item_on_its_own_line():
    html = T.BURP_HTML.replace(
        "The following cookie was issued without the HttpOnly flag: session</span>",
        "The following cookie was issued without the HttpOnly flag set:<ul><li>session</li></ul>"
        "The cookie appears to contain a session token.</span>")
    act, info = BurpParser().parse("burp_small.html", html)
    f = next(x for x in act + info if x.title.startswith("Cookie without HttpOnly"))
    assert f.description.startswith(
        "The following cookie was issued without the HttpOnly flag set:\nsession\n"
        "The cookie appears to contain a session token."), f.description
