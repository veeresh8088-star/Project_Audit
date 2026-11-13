# -*- coding: utf-8 -*-
import itertools
from dataclasses import dataclass, field
from typing import List, Optional

# A proof of concept is kept as the scanner wrote it. It was cut at 500, 700,
# 800, 1200 or 1500 characters by the parsers, again at 1200 by the worker
# and at 2500 by the reports, so a Burp issue detail ended "You shoul" and a
# response lost the line the issue was about. Only a raw HTTP body from an XML
# export (a whole page) can run past this; it is cut at a line and says so.
POC_MAX_CHARS = 20000


def full_poc(text, limit=POC_MAX_CHARS):
    """The proof of concept whole, or, past `limit`, cut at a line break with
    the number of characters left out stated."""
    text = str(text or "").strip()
    if len(text) <= limit:
        return text
    cut = text.rfind("\n", 0, limit)
    if cut < limit * 0.6:
        cut = limit
    return text[:cut].rstrip() + f"\n[... {len(text) - cut} more characters in the source file]"


def short_title(text, limit):
    """A finding title made from a scanner's message, at most `limit`
    characters: the whole message when it fits, else its first sentence when
    that fits, else cut at a word with "...". A fixed slice ended titles
    mid-word -- "... vsFTPd version 2.3.4 b", "... Apache 2.2.34 is the EOL
    for the" -- in every report from Nmap and Nikto. A sentence ends at . ! ?
    followed by a space and a capital, digit, bracket or quote, so "2.4.29"
    and "e.g." inside a sentence do not end it."""
    import re as _re
    t = _re.sub(r"\s+", " ", str(text or "")).strip()
    if len(t) <= limit:
        return t
    m = _re.match(r"(.+?[.!?])(?=\s+[A-Z0-9(\"'\[])", t)
    if m and len(m.group(1)) <= limit and not _re.search(r"\b(?:e\.g|i\.e|etc|vs)\.$", m.group(1)):
        return m.group(1)
    cut = t.rfind(" ", 0, limit - 3)
    return t[:cut if cut > 0 else limit - 3].rstrip(" ,;:-") + "..."

def _calculate_cvss_score(vector_str: str) -> Optional[float]:
    """
    Standards-based CVSS v2 & v3 vector calculation using the `cvss` library.
    Returns the base score float (e.g. 9.8) or None if parsing fails.
    Falls back to regex-based heuristic if the `cvss` library is not installed.
    Runs 100% offline — no network calls.
    """
    if not vector_str or not isinstance(vector_str, str):
        return None

    clean = vector_str.strip()

    # ── Try `cvss` library (exact standards-based calculation) ──
    try:
        if clean.upper().startswith("CVSS:3"):
            from cvss import CVSS3
            c = CVSS3(clean)
            return round(c.base_score, 1)
        elif clean.upper().startswith("CVSS:4"):
            # CVSS v4 support (if cvss library supports it)
            try:
                from cvss import CVSS4
                c = CVSS4(clean)
                return round(c.base_score, 1)
            except (ImportError, Exception):
                pass
        else:
            # Assume CVSS v2 format (AV:N/AC:L/Au:N/C:P/I:P/A:P)
            from cvss import CVSS2
            # CVSS2 expects the vector without prefix
            c = CVSS2(clean)
            return round(c.base_score, 1)
    except ImportError:
        pass  # cvss library not installed — fall through to regex fallback
    except Exception:
        pass  # invalid vector string — fall through to regex fallback

    # ── Regex fallback: extract base score from well-known metric combinations ──
    try:
        import re
        # CVSS v3.x heuristic scoring from vector components
        if "AV:" in clean and "AC:" in clean:
            av_map = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
            ac_map = {"L": 0.77, "H": 0.44}
            # Extract AV and AC values
            av_match = re.search(r'AV:([NALP])', clean, re.IGNORECASE)
            ac_match = re.search(r'AC:([LH])', clean, re.IGNORECASE)
            if av_match and ac_match:
                av = av_map.get(av_match.group(1).upper(), 0.55)
                ac = ac_map.get(ac_match.group(1).upper(), 0.44)
                # Rough base score estimation
                raw = (av * ac) * 10
                return round(min(max(raw, 0.0), 10.0), 1)
    except Exception:
        pass

    return None


# Numbers every Finding in the order it is created (Finding.__post_init__).
_FINDING_SEQ = itertools.count()


def raw_order(findings):
    """Findings in the order their parser read them (see Finding.__post_init__)."""
    return sorted(findings, key=lambda f: getattr(f, "_seq", 0))


@dataclass
class Finding:
    title: str
    severity: str                         # CRITICAL, HIGH, MEDIUM, LOW, INFO
    severity_score: Optional[float] = None # Optional CVSS score float
    cvss_vector: Optional[str] = None     # Optional CVSS vector string
    cve_list: List[str] = field(default_factory=list)
    target: str = ""                      # Host IP / Port / Domain
    description: str = ""                 # Synopsis / Description
    remediation: str = ""                 # Solution / Recommended fix
    evidence: str = ""                    # Raw plugin output text / proof
    plugin_id: str = ""                   # Scanner plugin ID
    # Certain, Firm, Tentative -- as the tool states it (Burp, ZAP, OpenVAS,
    # code scanners). Empty for a tool that states none (Nessus, Qualys,
    # Nikto...): the report printed "Confidence: Certain" for every Nessus
    # finding, a rating Nessus never gave.
    confidence: Optional[str] = ""
    source_tool: str = ""                 # Nessus, Nmap, Burp, Qualys, etc.
    control_id: str = ""                  # Mapped centrally by ControlMapper
    # ── New VAPT Enhancement Fields ──
    category: str = ""                    # Risk Category (Access Control, Injection, etc.)
    cia_impact: str = ""                  # C:HIGH | I:LOW | A:NONE
    is_pii_exposed: bool = False          # PII / sensitive data exposure flag
    remediation_actionable: str = ""      # Developer-actionable mitigation steps
    report_status: str = ""               # "Closed" when a pentest report records the finding as fixed
    # ── PQC (Post-Quantum Cryptography Readiness) Enhancement Fields ──
    # Optional, defaulted so no other parser/caller breaks. Populated only by
    # pqc_parser.py for the CBOM/QBOM inventory row (flows through to_dict()
    # automatically via dataclasses.asdict()).
    asset_name: str = ""                  # Best-effort asset/host context for the finding
    asset_category: str = ""              # Asset type: Firewall | VPN | PKI/HSM | Database | Web/App | Cloud | Server | Load Balancer | Unknown
    quantum_status: str = ""              # "VULNERABLE" | "WEAK" | "SAFE"
    # ── PQC layer/context enhancement fields (best-effort, blank if no signal) ──
    ca_algorithm: str = ""                # Algorithm labeled as Certificate/CA/signature-algorithm context
    key_algorithm: str = ""               # Algorithm labeled as Key Exchange/Key Size context
    protocol_version: str = ""            # Algorithm labeled as Protocol/TLS-SSL-IKE-SSH version context
    exposure_context: str = ""            # "EXTERNAL" | "INTERNAL" | ""
    port: str = ""                        # Best-effort nearby port number, e.g. "443"
    environment: str = ""                 # "PROD" | "NON_PROD" | ""
    # ── PQC risk/priority/OEM/dependency enhancement fields (best-effort, blank/None if no signal) ──
    risk_score: Optional[int] = None      # 0-100 composite CIA+HNDL+QV risk score (see control_mapper.compute_pqc_risk_score)
    risk_band: str = ""                   # "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"
    business_priority: str = ""           # "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "" (unclassified)
    oem_product: str = ""                 # Matched vendor/product name from pqc_oem_readiness.json, e.g. "Palo Alto PAN-OS"
    oem_readiness_status: str = ""        # Matched vendor's PQC readiness status, e.g. "PQC Roadmap Available"
    dependency_chain: str = ""            # Full explicit dependency chain string this asset appears in, e.g. "A -> B -> C"
    migration_dependency_flag: bool = False  # True if a downstream/chain-linked asset also has a VULNERABLE finding
    # NIST SP 800-53 Rev 5 control references this finding bears on, e.g.
    # "SC-12, SC-13". Populated by pqc_parser from the crypto category; blank
    # for every other parser, so nothing else changes shape.
    nist_80053_controls: str = ""
    # What a PQC finding's algorithm does in the evidence (pqc_parser.py):
    # "kex" key exchange, "sig" signatures, "pk" a key whose use is not shown,
    # "fallback" a classical group offered after a hybrid one, or the kind of
    # classical weakness ("protocol", "cipher", "mode", "mac", "hash",
    # "password"). Decides its severity, CIA impact and advice; not saved.
    pqc_role: str = ""
    # What a discovered asset is (src/backend/inventory): a repository or a database
    # says so itself. Empty for an uploaded file: its evidence says what it configures.
    pqc_platform: str = ""
    # Why the tool, not the report, set the severity (src/backend/vapt/
    # severities.py): empty for the scanner's or tester's own severity.
    severity_source: str = ""

    def __post_init__(self):
        # The order the parser read it in (raw_order). A parser returns its
        # actionable and its informational findings as two lists, and the
        # worker joined them one after the other, so every informational
        # finding moved to the end; sorting by this puts each back where the
        # report has it. Not a field: it is not part of the finding's data.
        self._seq = next(_FINDING_SEQ)
        # No severity given (Trivy writes UNKNOWN, a report "None" or "Nil"):
        # Informational, by the tool.
        _raw_sev = str(self.severity or "").strip()
        if not self.severity_source and _raw_sev.upper() in ("", "UNKNOWN", "UNRATED", "N/A", "NA", "-", "NOT RATED",
                                                              "NONE", "NIL", "NULL"):
            from src.backend.vapt.severities import NO_SEVERITY, NONE_WORDS, none_given
            self.severity_source = none_given(_raw_sev) if _raw_sev.lower() in NONE_WORDS else NO_SEVERITY
        # Normalize severity to uppercase standard string
        sev_upper = str(self.severity or "INFO").strip().upper()
        if "CRIT" in sev_upper:
            self.severity = "CRITICAL"
        elif "HIGH" in sev_upper:
            self.severity = "HIGH"
        elif "MED" in sev_upper:
            self.severity = "MEDIUM"
        elif "LOW" in sev_upper:
            self.severity = "LOW"
        else:
            self.severity = "INFO"

        # Auto-calculate CVSS score from vector if score is missing but vector is present
        if self.cvss_vector and self.severity_score is None:
            calculated = _calculate_cvss_score(self.cvss_vector)
            if calculated is not None:
                self.severity_score = calculated

    def dedup_key(self) -> str:
        """
        Calculates deduplication key with target/host awareness:
        1. Primary: CVE list + target endpoint (e.g. CVE:CVE-2025-6218|target:192.168.1.10)
        2. Secondary: source_tool + plugin_id + target (e.g. nessus:242073|target:192.168.1.10)
        3. Tertiary: source_tool + normalized title + target (e.g. burp:sql injection|target:/catalog/filter)

        Capped at 480 chars to prevent DB truncation.
        """
        t_clean = (self.target or "").strip().lower()
        # The service name Nessus's XML appends ("10.20.30.40:443/tcp (www)")
        # is not part of the location: without this the same scan uploaded as
        # .nessus and as .csv listed every finding twice.
        import re as _re
        t_clean = _re.sub(r'(:\d+/(?:tcp|udp|sctp))\s*\([^)]*\)$', r'\1', t_clean)
        tool = (self.source_tool or "generic").lower().strip()

        # A PQC finding is one algorithm on one asset: the scanner already made
        # it so (pqc_parser.py). Keyed on its rule (plugin id) or its CVE, two
        # different algorithms from one rule or with one CVE were one: "DH
        # modp2048" was dropped as a duplicate of "DH modp1024", RSA2048 of
        # RSA4096 in the same certificate dump, 3DES of DES (both SWEET32).
        if tool == "pqc-scan":
            return f"pqc:{(self.title or '').strip().lower()}|target:{t_clean}"[:480]

        if self.cve_list:
            # CVEs only. cve_list also carries CWE ids, and a CWE is a weakness
            # CLASS shared by unrelated issues: keyed on it, Burp's "External
            # service interaction (DNS)" was dropped as a duplicate of the
            # "(HTTP)" finding on the same URL (both CWE-918/406) -- four real
            # findings silently removed from one report.
            clean_cves = sorted(set(c.strip().upper() for c in self.cve_list
                                    if c and c.strip().upper().startswith("CVE-")))
            if clean_cves:
                cve_str = ":".join(clean_cves)
                return f"CVE:{cve_str}|target:{t_clean}"[:480]

        if self.plugin_id and self.plugin_id.strip() and self.plugin_id.strip() not in ("burp-pdf", "burp-issue", "generic"):
            return f"{tool}:{self.plugin_id.strip()}|target:{t_clean}"[:480]

        clean_title = (self.title or "unnamed").lower().strip()
        return f"{tool}:{clean_title}|target:{t_clean}"[:480]

    def to_dict(self) -> dict:
        from dataclasses import asdict
        d = asdict(self)
        d["finding"] = self.title
        d["score"] = self.severity_score
        d["evidence_snippet"] = self.evidence
        return d
