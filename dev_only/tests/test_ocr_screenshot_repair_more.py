# -*- coding: utf-8 -*-
"""More of what OCR breaks in scanner screenshots, and its repair.

Found by drawing every console format in dev_only/tests/fixtures as a screenshot (dark
Consolas, light Courier, Courier on purple as JPEG), uploading each through the
app and comparing its findings with the text's: 6 of 21 fell short. The strings
below are what OCR returned.

  * hydra (JPEG)  "[22] a [ssh] host: ..." over three lines: a CRITICAL lost
  * ffuf          "git/HEAD Status: 200, Size: 23": the HIGH /.git/HEAD lost
  * gobuster      "(Status: : 301)", "http: 7/shop.test": /admin lost, every target lost
  * sqlmap        "blind F WHERE", "(NULL) I 3 columns"
  * trivy         "deb1lu4", "debllul", "zliblg", "(debian 11.6)  ==", the advisory
                  link read onto the title: the report gave versions that do not exist
"""
from src.backend.vapt.parsers import parse_tool_file
from src.backend.vapt.parsers.ocr_text import repair_ocr_text


def _found(name, text):
    a, i = parse_tool_file("ocr_" + name + ".txt", text, framework="vapt")
    return (a or []) + (i if isinstance(i, list) else [])


def test_hydra_with_a_stray_stroke_between_its_brackets():
    ocr = "[22] a [ssh] host: 172.201.152.88\nlogin: admin\npassword: admin123"
    assert repair_ocr_text(ocr) == "[22][ssh] host: 172.201.152.88   login: admin   password: admin123"
    (f,) = _found("hydra.jpg", ocr)
    assert f.severity == "CRITICAL" and f.target == "172.201.152.88:22"


def test_ffuf_without_the_bracket_before_status():
    ocr = ("git/HEAD Status: 200, Size: 23, Words: 2, Lines: 2, Duration: 12ms]\n"
           "admin [Status: 301, Size: 312, Words: 20, Lines: 10, Duration: 10ms]\n"
           ": : URL : http://shop.test/FUZZ")
    assert repair_ocr_text(ocr).splitlines()[0].startswith(".git/HEAD [Status: 200, Size: 23,")
    titles = {f.title: f.severity for f in _found("ffuf.png", ocr)}
    assert titles.get("Exposed path discovered: /.git/HEAD (HTTP 200)") == "HIGH"


def test_gobuster_with_a_stray_colon_and_a_url_read_with_a_7():
    assert repair_ocr_text("(Status: : 301) [Size: 312] [--> http: 7/shop.test/admin/1") == \
        "(Status: 301) [Size: 312] [--> http://shop.test/admin/1"
    assert repair_ocr_text("[+] Url: https : 7/172.201.152.88") == "[+] Url: https://172.201.152.88"


def test_sqlmap_dashes_read_as_letters():
    assert repair_ocr_text("Title: AND boolean-based blind F WHERE or HAVING clause") == \
        "Title: AND boolean-based blind - WHERE or HAVING clause"
    assert repair_ocr_text("Title: Generic UNION query (NULL) I 3 columns") == \
        "Title: Generic UNION query (NULL) - 3 columns"


def test_a_one_letter_word_elsewhere_is_left_alone():
    for line in ("Title: I Love Forms", "| [!] Title: Plugin I Love Forms <= 1.2 - XSS",
                 "The service I Tested answered", "http://7/x"):
        assert repair_ocr_text(line) == line, line


TRIVY_OCR = """shop:1.0 (debian 11.6)  ==
Library  Vulnerability  Severity Status I  Installed Version  Fixed Version  Title
openssl  CVE-2023-0286  HIGH  fixed  1.1.1n-0+deb11u3  1.1.1n-0+deb1lu4  openssl: X.400 address type confusion in X.509 GeneralName https://avd.aquasec. .com/n
zliblg  CVE-2022-37434 CRITICAL I fixed I 1:1.2.11.dfsg-2+debllul  1:1.2.11.dfsg-2+deb11u2  zlib: heap-based buffer over-read"""


def test_trivy_versions_package_and_target_as_trivy_wrote_them():
    found = {f.cve_list[0]: f for f in _found("trivy.png", TRIVY_OCR)}
    ssl, zlib = found["CVE-2023-0286"], found["CVE-2022-37434"]
    assert ssl.title == "openssl: X.400 address type confusion in X.509 GeneralName"
    assert ssl.target == zlib.target == "shop:1.0 (debian 11.6)"
    assert "1.1.1n-0+deb11u3 to fixed version 1.1.1n-0+deb11u4" in ssl.remediation
    assert "Update zlib1g from 1:1.2.11.dfsg-2+deb11u1 to fixed version 1:1.2.11.dfsg-2+deb11u2" in zlib.remediation
