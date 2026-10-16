# -*- coding: utf-8 -*-
"""A retest pairs a finding saved under a title a parser used to cut short
with the same finding under its whole title.

Nmap's and Nikto's titles were cut at a fixed length ("... vsFTPd version
2.3.4 b", "... Apache 2.2.34 is the EOL for the"); they are now whole
(finding_schema.short_title). A session scanned before that and retested after
would have read the saved finding as fixed and its rescan as new. At the same
location, one title beginning the other pairs them -- only when the pair is the
only one of its kind on both sides.
"""
from src.backend.vapt import retest as rt

NIKTO_OLD = ("Nikto: /: Apache/2.4.29 appears to be outdated (current is at least Apache/2.4.54). "
             "Apache 2.2.34 is the EOL for the")
NIKTO_NEW = "Nikto: /: Apache/2.4.29 appears to be outdated (current is at least Apache/2.4.54)."
NMAP_OLD = "Nmap: Vuln Script Finding: smb-vuln-regsvc-dos: VULNERABLE: Service regsvc in Microsoft Windows systems vu (445/tcp)"
NMAP_NEW = ("Nmap: Vuln Script Finding: smb-vuln-regsvc-dos: Service regsvc in Microsoft Windows systems "
            "vulnerable to denial of service (445/tcp)")
WEB, HOST = "shop.test (10.0.0.5):80", "files01.corp.test (10.0.0.7)"


def _prev(i, title, target):
    return {"id": i, "dedup_key": f"old|{title}|{target}", "title": title, "target": target, "cve_list": "",
            "status": "Non-Compliant", "final_result": "NON_COMPLIANT", "severity": "MEDIUM", "first_round": 1,
            "history": []}


def _cur(title, target):
    return {"dedup_key": f"new|{title}|{target}", "title": title, "target": target, "cve_list": [],
            "status": "Non-Compliant", "severity": "MEDIUM"}


def test_a_cut_title_pairs_with_its_whole_title():
    plan = rt.compare([_prev(1, NIKTO_OLD, WEB), _prev(2, NMAP_OLD, HOST)],
                      [_cur(NIKTO_NEW, WEB), _cur(NMAP_NEW, HOST)], 2)
    assert {pid: u["retest_status"] for pid, u in plan["updates"].items()} == {1: "still_open", 2: "still_open"}
    assert plan["new"] == []


def test_never_across_locations_or_when_ambiguous():
    plan = rt.compare([_prev(1, NIKTO_OLD, "other.test (10.0.0.9):80")], [_cur(NIKTO_NEW, WEB)], 2)
    assert plan["updates"][1]["retest_status"] == "not_retested" and len(plan["new"]) == 1
    # two saved titles that both begin the new one: not paired by guesswork
    plan = rt.compare([_prev(1, NIKTO_NEW[:70], WEB), _prev(2, NIKTO_NEW[:72], WEB)], [_cur(NIKTO_NEW, WEB)], 2)
    assert len(plan["new"]) == 1


def test_other_scanners_titles_are_not_matched_by_prefix():
    plan = rt.compare([_prev(1, "SQL injection in the search page parameter", WEB)],
                      [_cur("SQL injection in the search page parameter q and more", WEB)], 2)
    assert len(plan["new"]) == 1          # Burp titles are exact, as before
