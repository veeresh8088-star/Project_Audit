# -*- coding: utf-8 -*-
"""The PQC scan's knowledge, read in one place, and what it is used for:

  pqc_knowledge.json      the auditor's two questions for each control PQC-1 to
                          PQC-12 and its guidance: coverage() answers them from
                          the scan's own findings (Audit Records' PQC panel and
                          the report's Control Coverage section)
  cwe_nist_mappings.json  the weakness (CWE) and the standards each finding
                          cites: standards()
  pqc_oem_readiness.json  vendors' stated PQC readiness: oem_table()
  owasp_top10_2025.json   the OWASP category every PQC finding belongs to

Nothing here decides a finding: pqc_parser.py does, from the rules and the
algorithm knowledge (OIDs, IANA suites, liboqs). This only reads what it saved.
"""
import json
import os
import re
from collections import Counter
from functools import lru_cache

from src.backend.shared import paths as _paths


def _load(name):
    try:
        with open(os.path.join(_paths.KNOWLEDGE_DIR, name), encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


@lru_cache(maxsize=1)
def control_knowledge() -> dict:
    return _load("pqc_knowledge.json")


@lru_cache(maxsize=1)
def mappings() -> dict:
    return _load("cwe_nist_mappings.json")


@lru_cache(maxsize=1)
def _oem_file() -> dict:
    return _load("pqc_oem_readiness.json")


def oem_table() -> dict:
    """Products only (the "_about" note is not a product)."""
    return {k: v for k, v in _oem_file().items() if not k.startswith("_") and isinstance(v, dict)}


def oem_note() -> str:
    return str((_oem_file().get("_about") or {}).get("note") or "")


OWASP_2021 = "A02:2021 Cryptographic Failures"


@lru_cache(maxsize=1)
def owasp_2025() -> dict:
    """{"label", "definition"} of A04:2025 Cryptographic Failures, as OWASP words it."""
    cat = ((_load("owasp_top10_2025.json").get("categories") or {}).get("A04")) or {}
    if not cat:
        return {"label": "A04:2025 Cryptographic Failures", "definition": ""}
    return {"label": f"{cat.get('id', 'A04:2025')} {cat.get('title', 'Cryptographic Failures')}",
            "definition": cat.get("definition", "")}


# ── Which rule made a finding ─────────────────────────────────────────────────
_PLUGIN_RE = re.compile(r"Plugin ID:\s*(PQC-[\w.@:+/-]+)")


def rule_of(f: dict) -> str:
    """The PQC rule a saved finding came from ("rsa-sized", "tls-gap" ...), read
    from its plugin ID -- the proof block keeps it as "Plugin ID:   PQC-...".
    "" when the finding is not the scanner's."""
    pid = str(f.get("plugin_id") or "")
    if not pid:
        m = _PLUGIN_RE.search(str(f.get("evidence_snippet") or f.get("evidence") or ""))
        pid = m.group(1) if m else ""
    return pid[4:] if pid.upper().startswith("PQC-") else ""


def _title(f):
    return str(f.get("title") or f.get("control_name") or f.get("finding") or "")


_SHORT_KEY_RE = re.compile(r"(?:RSA\s?|modp|\bDH\s|Diffie-Hellman\s|group\s?\d+\s\()(\d{3,4})(?:-bit)?\b|"
                           r"\((\d{3,4})-bit\)", re.I)


def cwe_for(f: dict) -> str:
    """CWE id for a PQC finding, or "" for a quantum-safe one."""
    qs = str(f.get("quantum_status") or "").upper()
    if qs not in ("VULNERABLE", "WEAK"):
        return ""
    rule, title = rule_of(f), _title(f)
    m = _SHORT_KEY_RE.search(title)
    bits = int(next(g for g in m.groups() if g)) if m else 0
    if bits and bits < 2048:
        return "CWE-326"
    if rule in ("tls-null", "no-tls") or ("NULL" in title.upper() and "cipher" in title.lower()):
        return "CWE-319"
    if rule == "tls-export":
        return "CWE-326"
    if rule == "tls-anon":
        return "CWE-322"
    if rule in ("md5", "sha1", "ssh-rsa") or (rule.startswith("db-") and re.search(r"\b(?:MD5|SHA1)with", title, re.I)):
        return "CWE-328"
    return "CWE-327"


def cwe_name(cwe: str) -> str:
    return str(((mappings().get("cwe") or {}).get(cwe) or {}).get("name") or "")


def _role(f):
    """What the algorithm does, as the scan saved it: a signature algorithm is
    saved as the "CA algorithm", a key exchange as the "key algorithm"."""
    ca, key = str(f.get("ca_algorithm") or "").strip(), str(f.get("key_algorithm") or "").strip()
    if ca and not key:
        return "sig"
    if key and not ca:
        return "kex"
    return ""


def standards(f: dict) -> list:
    """The references a PQC finding cites, one line each, from
    cwe_nist_mappings.json and the finding's saved NIST SP 800-53 controls."""
    qs = str(f.get("quantum_status") or "").upper()
    if qs not in ("VULNERABLE", "WEAK"):
        return []
    std = mappings().get("standards") or {}
    out = []
    cwe = cwe_for(f)
    if cwe:
        out.append(f"{cwe}: {cwe_name(cwe)}" if cwe_name(cwe) else cwe)
    sp = str(f.get("nist_80053_controls") or "").strip()
    if sp:
        out.append(f"NIST SP 800-53 Rev. 5: {sp}")
    rule, title = rule_of(f), _title(f).upper()
    ir = std.get("NIST_IR_8547") or {}
    sp131 = std.get("NIST_SP_800_131A") or {}
    if qs == "VULNERABLE" and ir.get("quantum_vulnerable"):
        out.append(f"NIST IR 8547: {ir['quantum_vulnerable']}")
    if cwe == "CWE-326" and rule != "tls-export" and sp131.get("short_keys"):
        out.append(f"NIST SP 800-131A Rev. 2: {sp131['short_keys']}")
    if rule == "sha1" or "SHA-1" in title:
        if ir.get("sha1"):
            out.append(f"NIST IR 8547: {ir['sha1']}")
    if rule == "3des" and sp131.get("3des"):
        out.append(f"NIST SP 800-131A Rev. 2: {sp131['3des']}")
    if rule in ("sslv2", "sslv3", "tls10", "tls11", "gnutls-tls10", "winreg-schannel-tls10", "tls-gap", "tls-null",
                "tls-export", "tls-anon", "no-tls"):
        p52 = (std.get("NIST_SP_800_52") or {}).get("protocols")
        if p52:
            out.append(f"NIST SP 800-52 Rev. 2: {p52}")
    if qs == "VULNERABLE":
        cnsa = std.get("CNSA_2_0") or {}
        if cnsa.get("algorithms"):
            out.append(f"CNSA 2.0: {cnsa['algorithms']}")
    iso = std.get("ISO_27001_A_8_24") or {}
    if iso.get("title"):
        out.append(iso["title"].replace(", Use of cryptography", " (Use of cryptography)"))
    return out


def standards_table() -> list:
    """(standard, status, what it is for) rows for the report's appendix."""
    std = mappings().get("standards") or {}
    rows = []
    for key in ("FIPS_203", "FIPS_204", "FIPS_205", "FIPS_206", "NIST_SP_800_208", "NIST_IR_8547",
                "NIST_SP_800_131A", "NIST_SP_800_52", "CNSA_2_0", "ISO_27001_A_8_24"):
        e = std.get(key) or {}
        if not e:
            continue
        what = (e.get("use") or e.get("quantum_vulnerable") or e.get("short_keys") or e.get("protocols")
                or e.get("algorithms") or e.get("statement") or "")
        rows.append((e.get("title", key), e.get("status", ""), what))
    return rows


# ── Control coverage: pqc_knowledge.json's questions, answered from the scan ──
_CONTROL_LABELS = {
    "PQC-1": "Cryptographic Asset Inventory", "PQC-2": "TLS/SSL Configuration Review",
    "PQC-3": "SSH Configuration Review", "PQC-4": "IPSec/VPN Configuration Review",
    "PQC-5": "PKI and Certificate Algorithm Review", "PQC-6": "Database Encryption-at-Rest Review",
    "PQC-7": "Cryptographic Library and Dependency Review", "PQC-8": "Key Management and HSM Configuration Review",
    "PQC-9": "Code-Signing and Firmware Signing Algorithm Review",
    "PQC-10": "Quantum-Vulnerable Algorithm Remediation Tracker",
    "PQC-11": "Crypto-Agility and PQC Migration Roadmap", "PQC-12": "Final CBOM/QBOM Report and Sign-off",
}
_EVIDENCE_KIND = {
    "PQC-2": "TLS server configuration or cipher-suite listing", "PQC-3": "SSH server configuration",
    "PQC-4": "IPsec/VPN configuration", "PQC-5": "certificate export",
    "PQC-6": "database encryption-at-rest configuration", "PQC-7": "dependency manifest or library listing",
    "PQC-8": "HSM/KMS key configuration", "PQC-9": "code- or firmware-signing certificate or key export",
}
_GOVERNANCE = {
    "PQC-10": "the remediation tracker for quantum-vulnerable assets",
    "PQC-11": "the crypto-agility policy and PQC migration roadmap",
    "PQC-12": "the final CBOM/QBOM report and its management sign-off",
}


def _algo(f):
    t = _title(f)
    return t.split(": ", 1)[1] if ": " in t else t


def _files(fs):
    names = []
    for f in fs:
        n = str(f.get("source_files") or f.get("asset_name") or "").strip()
        if n and n not in names:
            names.append(n)
    return names


def _lines(fs):
    return "\n".join(str(f.get("evidence_snippet") or f.get("evidence") or "") for f in fs)


def _shown(text, checks):
    shown = [label for label, rx in checks if re.search(rx, text, re.I)]
    missing = [label for label, rx in checks if label not in shown]
    return shown, missing


def _answers(code, fs, every):
    """One answer per sub-question, from the findings mapped to the control."""
    files = ", ".join(_files(fs)) or "-"
    text = _lines(fs)
    vuln = [f for f in fs if str(f.get("quantum_status")).upper() == "VULNERABLE"]
    weak = [f for f in fs if str(f.get("quantum_status")).upper() == "WEAK"]
    names = lambda lst: ", ".join(sorted({_algo(f) for f in lst}))
    if code == "PQC-1":
        algos = {_algo(f) for f in every}
        exp = Counter(str(f.get("exposure_context") or "").upper() for f in every)
        return [f"No inventory of the client's own was uploaded. This scan's register lists {len(algos)} "
                f"algorithm(s) found in {len(_files(every))} file(s).",
                f"Of the findings, {exp.get('EXTERNAL', 0)} are on internet-facing assets, {exp.get('INTERNAL', 0)} "
                f"on internal ones and {sum(v for k, v in exp.items() if k not in ('EXTERNAL', 'INTERNAL'))} where "
                f"the evidence does not say."]
    if code == "PQC-2":
        protos = sorted({p.strip() for f in fs for p in str(f.get("protocol_version") or "").split("/") if p.strip()})
        suites = re.search(r"ssl_ciphers|SSLCipherSuite|ciphersuites|cipher_suites|ssl-default-bind-ciphers|"
                           r"[-_]WITH[-_]|ECDHE-|DHE-|\bAES\d+-", text, re.I)
        return [f"Yes: {files}.",
                f"Configured protocol versions: {', '.join(protos) if protos else 'not shown'}; cipher suites: "
                f"{'listed' if suites else 'not listed'}. This is the configuration, not a captured handshake."]
    if code == "PQC-3":
        shown, missing = _shown(text, [("key exchange", r"KexAlgorithms|diffie-hellman|curve25519|sntrup|mlkem"),
                                        ("host keys", r"HostKey|ssh-ed25519|ssh-rsa|rsa-sha2|ecdsa-sha2"),
                                        ("ciphers", r"\bCiphers\b|-cbc|-ctr|@openssh\.com"),
                                        ("MACs", r"\bMACs\b|hmac-")])
        return [f"Yes: {files}.",
                f"Shown: {', '.join(shown) or 'none'}" + (f"; not shown: {', '.join(missing)}." if missing else ".")]
    if code == "PQC-4":
        shown, missing = _shown(text, [("phase 1 (IKE) proposal", r"\bike\s*=|ike_proposal|proposals|phase[\s-]*1|"
                                                                  r"crypto (?:ikev[12]|isakmp)|ike-crypto|\bIKEv[12]\b|"
                                                                  r"security ike"),
                                        ("phase 2 (ESP) proposal", r"\besp\s*=|esp_proposals|phase[\s-]*2|transform-set|"
                                                                   r"ipsec-crypto|security ipsec|\besp-"),
                                        ("DH group", r"modp|ecp\d|\bgroup\s*\d|curve25519|mlkem|ml-kem|dhgrp|dh-group"),
                                        ("authentication", r"authby|leftcert|rightcert|\bpsk\b|rsasig|pubkey|certificate|"
                                                           r"authentication (?:pre-share|rsa-sig|ecdsa-sig|local|remote)|"
                                                           r"pre-shared|authmethod")])
        return [f"Yes: {files}.",
                f"Shown: {', '.join(shown) or 'none'}" + (f"; not shown: {', '.join(missing)}." if missing else ".")]
    if code == "PQC-5":
        bad = vuln + weak
        return [f"Yes: {files}.",
                (f"Yes: {names(vuln)} (quantum-vulnerable)" if vuln else "No quantum-vulnerable key or signature")
                + (f"; {names(weak)} (classically weak)." if weak else ".") if bad else
                "No: only quantum-safe algorithms were found."]
    if code == "PQC-9":
        bad = vuln + weak
        return [f"Yes: {files}.",
                ("No: " + "; ".join(x for x in (f"{names(vuln)} is quantum-vulnerable" if vuln else "",
                                                 f"{names(weak)} is classically weak" if weak else "") if x) + ".")
                if bad else "Yes: only quantum-safe signing algorithms were found."]
    if code == "PQC-8":
        return [f"Yes: {files}. Algorithms: {names(fs)}.",
                "Not assessed by the scanner: the key-management policy (generation, rotation, storage) is a "
                "document to review."]
    if code == "PQC-6":
        return [f"Yes: {files}.", f"Algorithms found: {names(fs)}."]
    if code == "PQC-7":
        return [f"Yes: {files}.", (f"Quantum-vulnerable: {names(vuln)}." if vuln else "None quantum-vulnerable.")]
    return [f"Yes: {files}." for _ in range(2)]


def coverage(findings) -> list:
    """For each control PQC-1 to PQC-12: whether the uploaded evidence covers it,
    its two questions (pqc_knowledge.json) answered from the findings, the
    result, and the knowledge file's guidance where there is work to do.

    status: "Assessed" (evidence for it was scanned), "Not evidenced" (nothing
    uploaded for it), "Manual review" (a governance document an auditor reads;
    the scanner does not judge documents)."""
    kb = control_knowledge()
    active = [f for f in (findings or []) if str(f.get("quantum_status") or "").strip()
              and str(f.get("status") or "") not in ("Rejected", "False Positive")
              and not str(f.get("reject_reason") or "").strip()
              # Closed by the auditor (Modify -> Closed): not a current answer.
              and str(f.get("status") or "").strip().lower() != "closed"
              and str(f.get("final_result") or "").strip().upper() != "CLOSED"]
    by = {}
    for f in active:
        by.setdefault(str(f.get("control_id") or f.get("control") or "").strip().upper(), []).append(f)
    rows = []
    for n in range(1, 13):
        code = f"PQC-{n}"
        entry = kb.get(code) or {}
        questions = list(entry.get("sub_questions") or [])
        fs = by.get(code, [])
        counts = Counter(str(f.get("quantum_status")).upper() for f in fs)
        if code in _GOVERNANCE:
            status = "Manual review"
            answers = [f"Not assessed by the scanner: review {_GOVERNANCE[code]} and record the answer."] * len(questions)
            result = "Manual review"
        elif code == "PQC-1":
            status = "Assessed" if active else "Not evidenced"
            answers = _answers(code, fs, active) if active else ["Nothing was scanned."] * len(questions)
            result = (f"{len({_algo(f) for f in active})} algorithm(s) inventoried" if active else "No evidence")
        elif fs:
            status = "Assessed"
            answers = _answers(code, fs, active)
            result = ", ".join(f"{counts[k]} {k.lower()}" for k in ("VULNERABLE", "WEAK", "SAFE") if counts.get(k))
        else:
            status = "Not evidenced"
            answers = [f"No {_EVIDENCE_KIND.get(code, 'evidence')} was uploaded."] + \
                      ["Cannot be answered without it."] * (len(questions) - 1)
            result = "No evidence"
        needs_work = status != "Assessed" or counts.get("VULNERABLE") or counts.get("WEAK")
        rows.append({
            "control": code,
            "label": _CONTROL_LABELS.get(code, code),
            "status": status,
            "result": result,
            "questions": [{"question": q, "answer": answers[i] if i < len(answers) else ""}
                          for i, q in enumerate(questions)],
            "guidance": str(entry.get("remediation_guidance") or "") if needs_work else "",
        })
    return rows
