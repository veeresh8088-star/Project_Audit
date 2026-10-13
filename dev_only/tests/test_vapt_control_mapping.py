# -*- coding: utf-8 -*-
"""Which VAPT control (VAPT-1..15) a finding is filed under.

The mapper read title, description and proof as one text and matched keywords
inside words: "rce" (for remote code execution) matched "resources", "source",
"brute-force" and "enforced", and put 80 of 83 findings on a 60-format test
under VAPT-5 Internal Network Penetration Test -- XSS, SQL injection, CORS,
cookie flags, exposed paths. The same SQL injection landed under VAPT-5, VAPT-4
or VAPT-3 depending on the words in its response page; "SQL injection" and
"Cross-site scripting" were not keywords at all, so Burp XML findings fell to
VAPT-3; and "jwt" in "PyJWT" filed a dependency under API Security. It now
decides on the title, then the description, by whole words, then by tool.
"""
import pytest

from src.backend.vapt.parsers.control_mapper import map_finding_to_control
from src.backend.vapt.parsers.finding_schema import Finding

# The proof of a real Burp finding: page source full of "resources", a browser
# string with "AppleWebKit", a host named web01.
NOISY_PROOF = ("GET /catalog HTTP/2\nUser-Agent: Mozilla/5.0 AppleWebKit/537.36\n\n"
               "<link href=/resources/css/labs.css> <script src=/resources/js/app.js> host web01 source")


def _control(title, description="", tool="Burp Suite", evidence=NOISY_PROOF):
    return map_finding_to_control(Finding(title=title, severity="HIGH", description=description,
                                          source_tool=tool, evidence=evidence))


@pytest.mark.parametrize("title, description, tool, control", [
    # web application findings: VAPT-4, whatever their proof says
    ("SQL injection", "The category parameter appears to be vulnerable.", "Burp Suite", "VAPT-4"),
    ("SQL injection (/catalog/filter [category parameter])", "", "Burp Suite", "VAPT-4"),
    ("Cross-site scripting (reflected)", "", "Burp Suite", "VAPT-4"),
    ("Stored Cross-Site Scripting in profile page", "", "Pentest Report", "VAPT-4"),
    ("Cross-origin resource sharing: arbitrary origin trusted", "", "Burp Suite", "VAPT-4"),
    ("Strict transport security not enforced", "", "Burp Suite", "VAPT-4"),
    ("TLS cookie without secure flag set", "", "Burp Suite", "VAPT-4"),
    ("Cookie without Secure flag", "", "Pentest Report", "VAPT-4"),
    ("Exposed path discovered: /admin (HTTP 301)", "Directory brute-force against http://shop.test found /admin.",
     "Gobuster", "VAPT-4"),
    ("Password field with autocomplete enabled", "", "Burp Suite", "VAPT-4"),
    ("Client-side prototype pollution", "", "Burp Suite", "VAPT-4"),
    ("subprocess_popen_with_shell_equals_true (B602)", "subprocess call with shell=True identified.", "Bandit",
     "VAPT-4"),
    # outdated software and vulnerable packages: VAPT-12 Patch Management
    ("CVE-2019-14379: jackson-databind-2.9.8.jar", "allows remote code execution", "OWASP Dependency-Check",
     "VAPT-12"),
    ("Vulnerable Dependency: CVE-2025-45770 (requirements.txt:PyJWT/2.13.0)", "", "dependency-check", "VAPT-12"),
    ("openssl: X.400 address type confusion in X.509 GeneralName", "", "Trivy", "VAPT-12"),
    ("Outdated Apache HTTP Server 2.4.49 (path traversal)", "", "Pentest Report", "VAPT-12"),
    ("Apache 2.4.x < 2.4.51 Multiple Vulnerabilities", "", "Nessus", "VAPT-12"),
    ("Nikto: Apache/2.4.29 appears to be outdated (current is at least Apache/2.4.54).", "", "Nikto", "VAPT-12"),
    ("Vulnerable JavaScript dependency", "", "Burp Suite", "VAPT-12"),
    ("WordPress vulnerability: WordPress 5.0-5.2.2 - Authenticated Stored XSS", "", "WPScan", "VAPT-12"),
    # transport security, secrets, configuration: VAPT-14
    ("SSL Self-Signed Certificate", "", "Nessus", "VAPT-14"),
    ("SSL Medium Strength Cipher Suites Supported (SWEET32)", "", "Nessus", "VAPT-14"),
    ("TLS Version 1.0 Protocol Detection", "", "Nessus", "VAPT-14"),
    ("Secret committed to source: AWS Access Key", "", "gitleaks", "VAPT-14"),
    ("Flask debug mode enabled", "", "Semgrep OSS", "VAPT-14"),
    # exploitation: VAPT-5
    ("Nmap: Vuln Script Finding: smb-vuln-ms17-010: Remote Code Execution vulnerability", "", "Nmap", "VAPT-5"),
    ("Nmap: Vuln Finding: ftp vsftpd 2.3.4 (Backdoor CVE-2011-2523)", "", "Nmap", "VAPT-5"),
    ("Valid credentials recovered by brute force: ssh admin@10.0.0.5:22", "", "Hydra", "VAPT-5"),
    ("Local privilege escalation via sudo misconfiguration", "", "Pentest Report", "VAPT-7"),
    # network services: VAPT-3 -- a host named web01 is not a web finding
    ("Nmap: Cleartext Remote Login Service (Telnet) (23/tcp)",
     "Nmap detection on target web01 (10.0.0.5) port 23/tcp: 23/tcp open telnet", "Nmap", "VAPT-3"),
    ("SMB null session permitted", "", "enum4linux", "VAPT-3"),
    ("Open TCP Services List", "The host has open TCP services.", "Qualys", "VAPT-3"),
])
def test_each_finding_is_filed_under_its_own_control(title, description, tool, control):
    assert _control(title, description, tool) == control


def test_the_proof_does_not_decide():
    for proof in (NOISY_PROOF, "", "remote code execution backdoor resources source"):
        assert _control("SQL injection", "", "Burp Suite", evidence=proof) == "VAPT-4", proof


def test_keywords_match_whole_words_only():
    # "rce" in "source", "force", "enforced", "resources"; "ssl" in "openssl";
    # "web" in "AppleWebKit"; "jwt" in "PyJWT"; "api" in "capital"
    for title in ("Secret source enforced by force on resources",):
        assert _control(title, "", "Nessus", evidence="") != "VAPT-5"
    assert _control("Capital letters in a banner", "", "Nessus", evidence="") == "VAPT-3"


def test_a_nessus_patch_finding_is_read_from_its_version_lines():
    assert _control("Some Product Multiple Vulnerabilities", "", "Nessus",
                    evidence="Installed version : 1.2.3\nFixed version : 1.2.9") == "VAPT-12"
