# -*- coding: utf-8 -*-
"""A retest whose Burp XML lists both cookies keeps both open
(test_burp_xml_repeated_issue.py: two issues of one type at one location)."""
from src.backend.vapt import retest as rt

from dev_only.tests.test_burp_xml_repeated_issue import _cookies, _two_cookies_xml


def test_a_retest_listing_both_cookies_keeps_both_open():
    name, content = _two_cookies_xml()
    v1 = [dict(id=n, dedup_key=c.dedup_key(), title=c.title, target=c.target, cve_list=[], status="Informational",
               final_result="INFORMATIONAL", severity="INFO", first_round=1, retest_status="", history=[])
          for n, c in enumerate(_cookies(content, name), 1)]
    v2 = [dict(dedup_key=c.dedup_key(), title=c.title, target=c.target, cve_list=[], status="Informational",
               report_status="", severity="INFO") for c in _cookies(content, name)]
    res = rt.compare(v1, v2, 2)
    assert {u["retest_status"] for u in res["updates"].values()} == {rt.STILL_OPEN}
    assert len(res["updates"]) == 2 and not res["new"]
