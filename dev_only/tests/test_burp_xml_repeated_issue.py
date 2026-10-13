# -*- coding: utf-8 -*-
"""Two Burp XML issues of one type at one location are two findings.

Burp lists one issue per instance: a cookie without HttpOnly is one issue for
AWSALB and another for AWSALBCORS, both of type 5244416 at "/". The XML import
gave each its type as its id, so they shared a dedup key and the scan kept one
-- 24 of a file's 25 findings -- and a retest of a report that listed both
cookies marked AWSALBCORS "Fixed" while the retest still listed it. A
type repeated at one location is now numbered ("5244416#2"), as the PDF and
HTML imports number their instances ("15.1", "15.2").
"""
import re

from src.backend.vapt.parsers.burp_parser import BurpParser

from dev_only.tests.fixtures.scanner_formats import S


def _two_cookies_xml():
    name, content, _ = S["burp_xml"]
    issue = re.search(r"<issue>.*?</issue>", content, re.S).group(0)
    cookie = (issue.replace("SQL injection", "Cookie without HttpOnly flag set")
                   .replace("<severity>High</severity>", "<severity>Information</severity>"))
    cookie = re.sub(r"<type>\d+</type>", "<type>5244416</type>", cookie)
    cookie = re.sub(r"<location><!\[CDATA\[.*?\]\]></location>", "<location><![CDATA[/]]></location>", cookie)
    cookie = re.sub(r"<path><!\[CDATA\[.*?\]\]></path>", "<path><![CDATA[/]]></path>", cookie)
    one = re.sub(r"<issueDetail>.*?</issueDetail>",
                 "<issueDetail><![CDATA[The following cookie was issued: AWSALB]]></issueDetail>", cookie, flags=re.S)
    two = re.sub(r"<issueDetail>.*?</issueDetail>",
                 "<issueDetail><![CDATA[The following cookie was issued: AWSALBCORS]]></issueDetail>", cookie, flags=re.S)
    return name, content.replace("</issues>", one + "\n" + two + "\n</issues>")


def _cookies(content, name="burp.xml"):
    act, info = BurpParser().parse(name, content)
    return [f for f in act + info if f.title.startswith("Cookie without HttpOnly")]


def test_both_instances_are_kept_with_their_own_keys():
    name, content = _two_cookies_xml()
    cookies = _cookies(content, name)
    assert [c.description.split(": ")[-1].split()[0] for c in cookies] == ["AWSALB", "AWSALBCORS"]
    assert [c.plugin_id for c in cookies] == ["5244416", "5244416#2"]
    assert len({c.dedup_key() for c in cookies}) == 2


def test_an_issue_type_seen_once_keeps_its_plain_id():
    name, content, _ = S["burp_xml"]
    act, info = BurpParser().parse(name, content)
    assert all("#" not in f.plugin_id for f in act + info)
