# -*- coding: utf-8 -*-
"""
Scan-level narrative for VAPT/PQC reports -- the executive summary and the
tactical recommendations, written from what this scan actually found.

WHY THIS EXISTS

Two blocks in the VAPT report are the same words on every scan, whatever was
found. report_exporter.py's section 2.2 "Analysis Overview" is a fixed paragraph
about the objective of vulnerability assessment, and section 2.4 "Tactical
Recommendations" is one hardcoded sentence:

    "It is recommended to follow the guidelines suggested by OWASP, OSSTMM and
     NIST. It is recommended to implement secure SDLC while developing the
     application."

A client reads the executive summary first, and today it tells them nothing about
their own scan -- identical text whether the scan found three informational
notices or an unauthenticated RCE.

WHAT THIS DOES NOT TOUCH

Severity, CVSS score, CVE list, counts, host list, CWE/OWASP mapping. Those come
from the scanners and stay deterministic, because they are the numbers an auditor
has to defend. Only the prose around them is written here, from a summary of
those same deterministic facts.

Called ONLY when the auditor opts in (ai_recommendations=True), so the VAPT path
keeps its "no LLM" guarantee by default. Any failure returns None and the caller
keeps the existing static text -- this can never leave a report section empty.
"""
import json
import re
from typing import Dict, List, Optional

_MAX_TITLES = 25          # enough for the model to see the shape of the scan
_MAX_TITLE_CHARS = 110


def _clip(text, limit):
    text = str(text or "").strip()
    return text if len(text) <= limit else text[:limit].rstrip() + "…"


def _machine(target: str) -> str:
    """The host a target names, without its port, protocol or path: one machine
    is one host. "10.20.30.40:22/tcp" and "10.20.30.40:443/tcp" were two hosts,
    and a summary of 3 machines said the assessment covered "seven hosts"."""
    t = str(target or "").strip()
    if "://" in t:
        from urllib.parse import urlparse
        try:
            return (urlparse(t).hostname or t).lower()
        except ValueError:
            return t.lower()
    m = re.match(r"^\[([^\]]+)\]", t)                    # [IPv6]:port
    if m:
        return m.group(1).lower()
    if t.count(":") == 1:                                # host:port/proto
        t = t.split(":", 1)[0]
    return t.split("/", 1)[0].lower() if t.count(":") <= 1 else t.lower()


def summarise_findings(findings: List[Dict]) -> Dict:
    """Deterministic facts about the scan. Computed here, never asked of the LLM."""
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    hosts, cves, tools, titles = set(), set(), set(), []
    # PQC-specific: the quantum readiness split and which algorithms were seen.
    quantum_counts = {"VULNERABLE": 0, "WEAK": 0, "SAFE": 0}
    algorithms, asset_categories = set(), set()
    roles = {}

    for f in findings or []:
        sev = str(f.get("severity") or "").strip().upper()
        for key in sev_counts:
            if sev.startswith(key[:4]):
                sev_counts[key] += 1
                break
        # A scanner's note beside the address is not a host: Nessus's service
        # name in "10.20.30.40:443/tcp (www)" became host "(www)", and the
        # summary said "the assessment targeted the (www) host". Only a note
        # after a space -- an IPv6 address in a URL keeps its brackets.
        target = re.sub(r"\s+(?:\([^)]*\)|\[[^\]]*\])", " ", str(f.get("target") or f.get("host") or ""))
        for h in target.replace(",", " ").split():
            h = _machine(h)
            if h and h not in ("n/a", "none", "unknown", "not recorded"):
                hosts.add(h)
        # A finding's references (CVE and CWE) go on its own line, and the
        # scan-wide list is CVEs only. All of them used to be one list labelled
        # "CVEs identified", apart from the findings: the model had to guess whose
        # they were, and a live report told the client to review "all database
        # interaction points" for CWE-1004 and CWE-16 -- the cookie finding's.
        refs = [str(c) for c in (f.get("cve_list") or []) if str(c).strip()]
        for c in refs:
            if c.upper().startswith("CVE-"):
                cves.add(c)
        if f.get("source_tool"):
            tools.add(str(f["source_tool"]))
        if len(titles) < _MAX_TITLES and f.get("title"):
            titles.append(f"{sev or 'UNKNOWN'}: {_clip(f['title'], _MAX_TITLE_CHARS)}"
                          + (f" [{', '.join(refs[:6])}]" if refs else ""))

        qs = str(f.get("quantum_status") or "").strip().upper()
        if qs in quantum_counts:
            quantum_counts[qs] += 1
        if f.get("algorithm"):
            algorithms.add(str(f["algorithm"]))
        elif qs and ": " in str(f.get("title") or ""):
            # A PQC finding names its algorithm in its title ("Quantum-
            # Vulnerable Algorithm Detected: RSA2048"); there is no
            # "algorithm" key, so the summary's algorithm list was empty.
            algorithms.add(str(f["title"]).split(": ", 1)[1])
        if qs == "VULNERABLE" and f.get("pqc_role"):
            roles[str(f["pqc_role"])] = roles.get(str(f["pqc_role"]), 0) + 1
        if f.get("asset_category"):
            asset_categories.add(str(f["asset_category"]))

    return {
        "total": len(findings or []),
        "severity_counts": sev_counts,
        "hosts": sorted(hosts),
        "cves": sorted(cves),
        "tools": sorted(tools),
        "titles": titles,
        "quantum_counts": quantum_counts,
        "algorithms": sorted(algorithms),
        "asset_categories": sorted(asset_categories),
        "roles": roles,
        # True when the findings carry quantum readiness data at all -- decides
        # which report this narrative is being written for.
        "is_pqc": any(quantum_counts.values()) or bool(algorithms),
    }


# The prompts are in src/backend/prompts/vapt_report.py, with every other
# prompt the app sends.
from src.backend.prompts.vapt_report import EXECUTIVE_SUMMARY_PROMPT as _PROMPT  # noqa: E402
from src.backend.prompts.vapt_report import PQC_EXECUTIVE_SUMMARY_PROMPT as _PQC_PROMPT  # noqa: E402

# How a quantum-vulnerable finding's role reads in the summary's facts.
_ROLE_WORDS = {"kex": "key exchange", "sig": "signature", "pk": "key of unstated use",
               "fallback": "classical fallback behind a hybrid group"}


def _extract_json_object(raw: str):
    """Same tolerance the other chains apply: strip a ```json fence if present,
    otherwise take the outermost {...}."""
    text = (raw or "").strip()
    if not text:
        raise ValueError("empty response")
    fenced = re.findall(r"```(?:json)?\s*(.*?)\s*```", text, re.DOTALL)
    if fenced:
        text = fenced[0]
    if not (text.startswith("{") and text.endswith("}")):
        start, end = text.find("{"), text.rfind("}")
        if start == -1 or end == -1 or end <= start:
            raise ValueError("no JSON object found in response")
        text = text[start:end + 1]
    return json.loads(text)


def generate_report_narrative(findings: List[Dict], model: str = "gemma4:e4b",
                              session_id=None, timeout=None) -> Optional[Dict]:
    """Returns {"overview": str, "recommendations": str} or None.

    None means "keep the existing static text" -- the caller must treat this as a
    normal outcome, not an error. One LLM call per report, not per finding.
    """
    if not findings:
        return None

    facts = summarise_findings(findings)
    sc = facts["severity_counts"]
    qc = facts["quantum_counts"]

    # PQC findings carry a quantum_status the VAPT ones never have, and a PQC report
    # is a migration-readiness document rather than a vulnerability report -- the two
    # need different framing, so the prompt is chosen from the findings themselves
    # rather than from a flag the caller has to remember to pass.
    if facts["is_pqc"]:
        prompt = _PQC_PROMPT.format(
            total=facts["total"],
            q_vulnerable=qc["VULNERABLE"], q_weak=qc["WEAK"], q_safe=qc["SAFE"],
            critical=sc["CRITICAL"], high=sc["HIGH"], medium=sc["MEDIUM"],
            low=sc["LOW"], info=sc["INFO"],
            algorithms=", ".join(facts["algorithms"][:25]) or "not stated",
            roles=", ".join(f"{n} {_ROLE_WORDS.get(r, r)}" for r, n in sorted(facts.get("roles", {}).items()))
                  or "not stated",
            asset_categories=", ".join(facts["asset_categories"][:15]) or "not stated",
            hosts=", ".join(facts["hosts"][:20]) or "not stated in the evidence",
            titles="\n".join(f"  - {t}" for t in facts["titles"]) or "  (none)",
        )
    else:
        prompt = _PROMPT.format(
            total=facts["total"],
            critical=sc["CRITICAL"], high=sc["HIGH"], medium=sc["MEDIUM"],
            low=sc["LOW"], info=sc["INFO"],
            hosts=", ".join(facts["hosts"][:20]) or "not stated in the scan output",
            tools=", ".join(facts["tools"]) or "not stated",
            cves=", ".join(facts["cves"][:25]) or "none identified",
            titles="\n".join(f"  - {t}" for t in facts["titles"]) or "  (none)",
        )

    try:
        from src.backend.ai.client import query_llm
        raw = query_llm(
            prompt, model, num_ctx=8192, temperature=0.2,
            timeout=timeout, session_id=session_id,
            # No ceiling unless the caller sets one: the scan waits while the
            # model is writing, and gives up only if it falls silent
            # (client.LLM_STALL_TIMEOUT_SEC). A 10-minute ceiling ran out on a
            # customer's CPU and the report kept the standard text.
            no_time_limit=timeout is None,
            # Same stop-token reasoning as remediation_llm.py: query_llm's default
            # list includes "```", which matches this model's own opening fence and
            # truncates the whole response to nothing.
            stop=["<end_of_turn>", "<eos>", "<|im_end|>", "</s>"],
        )
        data = _extract_json_object(raw)
        overview = str(data.get("overview") or "").strip()
        recommendations = str(data.get("recommendations") or "").strip()
        # A near-empty reply is a failure, not a summary. The static text it would
        # replace is at least complete.
        if len(overview) < 40 or len(recommendations) < 40:
            raise ValueError("response too short to be a real summary")
        return {"overview": overview, "recommendations": recommendations}
    except Exception as e:
        print(f"[REPORT NARRATIVE] Not generated, keeping the standard text: "
              f"{type(e).__name__}: {e}", flush=True)
        return None
