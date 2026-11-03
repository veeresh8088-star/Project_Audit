# -*- coding: utf-8 -*-
"""
OpenVAS / Greenbone (GVM) report parser: the XML report format, the CSV
"Results" export, and the PDF and TXT reports (or their text in a Word file):
each NVT result's name, rating, host, port, summary, solution and CVEs.

The Qualys parser carried an OpenVAS branch, but its detection looked for a
bare "<result>" tag -- a real GVM report writes <result id="...">, every time
-- so an OpenVAS XML report was recognised by nobody and read as nothing, and
the CSV export was not handled at all. When the branch did run, its findings
were labelled "Qualys" and its CVE lookup read the pre-GVM-9 <cve> element,
where current reports list CVEs as <refs><ref type="cve" id="..."/>.

GVM rates each result itself ("High", "Medium", "Low", "Log"); that is the
severity, and <severity> is its CVSS score. "Log" results are the scanner's
notes (OS detected, services found) and are informational. QoD (quality of
detection) becomes the confidence.
"""
import csv
import io
import re
from typing import Any, List, Tuple

from .base_parser import BaseParser, is_image_file
from .finding_schema import Finding


def _severity(threat: str, score) -> str:
    t = str(threat or "").strip().lower()
    if t in ("critical", "high", "medium", "low"):
        return t.upper()
    if t in ("log", "debug", "none"):
        return "INFO"
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "INFO"
    if s >= 9.0:
        return "CRITICAL"
    if s >= 7.0:
        return "HIGH"
    if s >= 4.0:
        return "MEDIUM"
    return "LOW" if s > 0 else "INFO"


def _confidence(qod) -> str:
    try:
        q = int(float(qod))
    except (TypeError, ValueError):
        return "Firm"
    return "Certain" if q >= 95 else ("Firm" if q >= 70 else "Tentative")


def _score(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _target(ip: str, hostname: str, port: str) -> str:
    ip, hostname, port = (ip or "").strip(), (hostname or "").strip(), (port or "").strip()
    label = f"{hostname} ({ip})" if hostname and ip and hostname != ip else (hostname or ip or "Unknown Host")
    return f"{label}:{port}" if port and not port.startswith("general") else label


def _finding(name, threat, score, qod, ip, hostname, port, summary, insight, impact, specific,
             solution, cves, oid, vector=None) -> Finding:
    description = "\n\n".join(p for p in (summary, insight, impact) if p) or name
    if _severity(threat, score) == "INFO" and not solution:
        # "Log" results are the scanner's notes; there is nothing to fix.
        solution = "No action required; informational result recorded by the scanner."
    return Finding(
        title=name,
        severity=_severity(threat, score),
        severity_score=_score(score),
        cvss_vector=vector or None,
        cve_list=cves,
        target=_target(ip, hostname, port),
        description=description,
        remediation=solution or "Apply the vendor fix or mitigation described in the scanner result.",
        evidence=specific or summary or name,
        plugin_id=oid,
        confidence=_confidence(qod),
        source_tool="OpenVAS",
    )


# ── The PDF and TXT reports ──────────────────────────────────────────────────
# Both print each result as a block under its host:
#
#   TXT                                    PDF
#   Host 192.168.1.10                      2.1 192.168.1.10
#   Issue                                  2.1.1 High 443/tcp
#   NVT:    SSL/TLS: Report Vulnerable...  High (CVSS: 7.5)
#   OID:    1.3.6.1.4.1.25623.1.0.108031   NVT: SSL/TLS: Report Vulnerable...
#   Threat: High (CVSS: 7.5)               Summary
#   Port:   443/tcp                        This routine reports ...
#   Summary:                               Solution
#   This routine reports ...               ...
#
# Both were read as nothing: only the XML and CSV exports had a reader.
_NVT_LINE = re.compile(r"(?im)(?:^\s*|\)\s*)NVT:\s*\S")
_RATING = re.compile(r"(?i)\b(critical|high|medium|low|log|false positive)\s*\(\s*CVSS:\s*(\d+(?:\.\d+)?)\s*\)")
_SECTIONS = ("summary", "vulnerability detection result", "impact", "solution", "affected software/os",
             "vulnerability insight", "vulnerability detection method", "product detection result", "references",
             "log method", "detection result", "insight")
# A heading alone or "Heading: text" -- not "Solution type: VendorFix".
_SECTION = re.compile(r"(?i)^\s*(" + "|".join(re.escape(s) for s in _SECTIONS) + r")\s*(?::\s*(.*))?$")
_HOST_LINE = re.compile(
    r"(?i)^\s*(?:(?:\d+(?:\.\d+)?)\s+|host\s+|(?:security issues|port summary|results)\s+for\s+host\s+)"
    r"(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]{3,}:[0-9a-f:]+|[a-z0-9-]+(?:\.[a-z0-9-]+)+)\s*(?:\(([^)]*)\))?\s*$")
_PORT_HEADING = re.compile(r"(?i)^\s*[\d.]*\s*(?:critical|high|medium|low|log)\s+(\S+/\S+)\s*$")
_PAGE_NOISE = re.compile(r"(?i)^\s*(?:\d+\s*|\d+\s+results per host|\.*\s*continue[sd] (?:on next|from previous) page\s*\.*"
                         r"|\[\s*return to [^\]]*\]|page \d+ of \d+)\s*$")


def _blocks(lines):
    """[(start, end)] of each result: from its "NVT:" line to the lines that
    open the next one (its heading, its rating, "Issue")."""
    # A PDF's text can run the rating into the line: "High (CVSS: 7.5)NVT: ...".
    anchors = [i for i, l in enumerate(lines) if re.search(r"(?i)(?:^\s*|\)\s*)NVT:\s*\S", l)]
    heads = []
    for a in anchors:
        h = a
        while h - 1 >= 0 and a - (h - 1) <= 6 and (
                not lines[h - 1].strip() or _RATING.search(lines[h - 1]) or _PORT_HEADING.match(lines[h - 1])
                or re.match(r"^\s*(?:issue|-+|\*+)\s*$", lines[h - 1], re.I)):
            h -= 1
        heads.append(h)
    return [(a, (heads[k + 1] if k + 1 < len(anchors) else len(lines)), heads[k]) for k, a in enumerate(anchors)]


class OpenVasParser(BaseParser):
    def can_parse(self, filename: str, content: str) -> bool:
        if not content or is_image_file(filename):
            return False
        return bool(self._kind(content))

    @staticmethod
    def _kind(content: str) -> str:
        head = content.lstrip()[:3000]
        if head.startswith("<") and re.search(r'<nvt oid="1\.3\.6\.1\.4\.1\.25623\.', content):
            return "xml"
        if head.startswith("<") and "<result id=" in content and "<nvt" in content and "<threat>" in content:
            return "xml"
        # Greenbone's XML report with no results: still its report (read as
        # none found), not a file no reader knows.
        if head.startswith("<") and re.search(r'<report\b[^>]*\bformat_id="', head) and "<task id=" in content:
            return "xml"
        first = head.splitlines()[0] if head else ""
        if "NVT Name" in first and "NVT OID" in first:
            return "csv"
        # The PDF or TXT report (or that text in a Word file): "NVT: <name>"
        # per result, with Greenbone's OID or its "High (CVSS: 7.5)" rating.
        if not head.startswith("<") and _NVT_LINE.search(content) and (
                "1.3.6.1.4.1.25623." in content or _RATING.search(content)):
            return "text"
        return ""

    def parse(self, filename: str, content: str) -> Tuple[List[Finding], Any]:
        kind = self._kind(content)
        findings = self._xml(content) if kind == "xml" else self._text(content) if kind == "text" else self._csv(content)
        info = [f for f in findings if f.severity == "INFO"]
        for f in info:
            # Without this the shared mapper wraps it as "Apply the fix: No action required".
            f.remediation_actionable = f.remediation
        return [f for f in findings if f.severity != "INFO"], info

    @staticmethod
    def _xml(content: str) -> List[Finding]:
        import xml.etree.ElementTree as ET
        try:
            root = ET.fromstring(content.strip())
        except ET.ParseError:
            return []
        out, seen = [], set()
        for res in root.iter("result"):
            nvt = res.find("nvt")
            # The same result listed twice is one; results that share an id
            # but not their test, host or port are not -- an anonymised real
            # report gave all 44 results one id, and 43 were lost.
            key = (res.get("id"), nvt.get("oid") if nvt is not None else "", res.findtext("name"),
                   (res.findtext("host") or "").strip(), res.findtext("port"))
            if nvt is None or key in seen:
                continue
            seen.add(key)
            threat = (res.findtext("threat") or "").strip()
            if threat.lower() == "false positive":
                continue
            host_el = res.find("host")
            ip = (host_el.text or "").strip() if host_el is not None else ""
            hostname = (host_el.findtext("hostname") or "").strip() if host_el is not None else ""
            tags = dict(t.split("=", 1) for t in (nvt.findtext("tags") or "").split("|") if "=" in t)
            cves = [r.get("id", "").upper() for r in nvt.iter("ref") if r.get("type", "").lower() == "cve"]
            legacy = (nvt.findtext("cve") or "").strip()                    # GVM <= 8
            if legacy and legacy.upper() != "NOCVE":
                cves += [c.upper() for c in re.findall(r'CVE-\d{4}-\d{4,7}', legacy, re.IGNORECASE)]
            vector = None
            sev_el = nvt.find("severities/severity")
            if sev_el is not None:
                vector = (sev_el.findtext("value") or "").strip() or None
            out.append(_finding(
                name=(res.findtext("name") or nvt.findtext("name") or "OpenVAS result").strip(),
                threat=threat,
                score=res.findtext("severity") or nvt.findtext("cvss_base"),
                qod=res.findtext("qod/value"),
                ip=ip, hostname=hostname, port=res.findtext("port") or "",
                summary=tags.get("summary", "").strip(),
                insight=tags.get("insight", "").strip(),
                impact=tags.get("impact", "").strip(),
                specific=(res.findtext("description") or "").strip(),
                solution=(nvt.findtext("solution") or tags.get("solution", "")).strip(),
                cves=sorted(set(cves)),
                oid=nvt.get("oid", ""),
                vector=vector or tags.get("cvss_base_vector"),
            ))
        return out

    @staticmethod
    def _csv(content: str) -> List[Finding]:
        out = []
        for row in csv.DictReader(io.StringIO(content.strip())):
            name = (row.get("NVT Name") or "").strip()
            if not name:
                continue
            port = (row.get("Port") or "").strip()
            proto = (row.get("Port Protocol") or "").strip()
            out.append(_finding(
                name=name,
                threat=row.get("Severity"),
                score=row.get("CVSS"),
                qod=row.get("QoD"),
                ip=row.get("IP", ""), hostname=row.get("Hostname", ""),
                port=f"{port}/{proto}" if port and proto else port,
                summary=(row.get("Summary") or "").strip(),
                insight=(row.get("Vulnerability Insight") or "").strip(),
                impact=(row.get("Impact") or "").strip(),
                specific=(row.get("Specific Result") or "").strip(),
                solution=(row.get("Solution") or "").strip(),
                cves=sorted({c.upper() for c in re.findall(r'CVE-\d{4}-\d{4,7}', row.get("CVEs") or "", re.IGNORECASE)}),
                oid=(row.get("NVT OID") or "").strip(),
            ))
        return out

    @staticmethod
    def _text(content: str) -> List[Finding]:
        lines = [l.rstrip() for l in content.splitlines() if not _PAGE_NOISE.match(l)]
        # The host each line is under ("Host 10.0.0.5", "2.1 10.0.0.5").
        host_at, host, hname = [], "", ""
        for l in lines:
            m = _HOST_LINE.match(l)
            if m and not _PORT_HEADING.match(l):
                host, hname = m.group(1), (m.group(2) or "").strip()
            host_at.append((host, hname))
        out = []
        for a, end, head in _blocks(lines):
            name = re.search(r"(?i)NVT:\s*(\S.*)$", lines[a]).group(1).strip()
            block = lines[a + 1:end]
            threat, score, port, labelled = "", None, "", block[:10]
            for l in lines[head:a + 1]:
                r = _RATING.search(l)
                if r and not threat:
                    threat, score = r.group(1), r.group(2)
                p = _PORT_HEADING.match(l)
                if p and not port:
                    port = p.group(1)
            for l in labelled:
                m = re.match(r"(?i)^\s*(?:threat|severity)\s*:\s*(.*)$", l)
                if m and not threat:
                    r = _RATING.search(m.group(1))
                    w = re.search(r"(?i)\b(critical|high|medium|low|log|false positive)\b", m.group(1))
                    threat = (r or w).group(1) if (r or w) else ""
                    score = r.group(2) if r else score
                p = re.match(r"(?i)^\s*port\s*:\s*(\S+)", l)
                if p and not port:
                    port = p.group(1)
            if threat.lower() == "false positive":
                continue
            joined = "\n".join(block)
            oid = re.search(r"(?i)OID\s*:\s*(1\.3\.6\.1\.4\.1\.25623[\d.]*\d)", joined)
            qod = re.search(r"(?i)(?:quality of detection(?:\s*\(qod\))?|qod)\s*:\s*(\d+)", joined)
            sections, current = {}, None
            for l in block:
                m = _SECTION.match(l)
                if m:
                    current = m.group(1).lower()
                    sections.setdefault(current, [])
                    if m.group(2):
                        sections[current].append(m.group(2).strip())
                elif current and l.strip() and not re.match(r"(?i)^\s*(?:solution type|quality of detection)\b", l):
                    sections[current].append(l.strip())
            text = {k: " ".join(v).strip() for k, v in sections.items()}
            ip, hn = host_at[a]
            out.append(_finding(
                name=name,
                threat=threat,
                score=score,
                qod=qod.group(1) if qod else None,
                ip=ip, hostname=hn, port=port,
                summary=text.get("summary", ""),
                insight=text.get("vulnerability insight") or text.get("insight", ""),
                impact=text.get("impact", ""),
                specific=text.get("vulnerability detection result") or text.get("detection result", ""),
                solution=text.get("solution", ""),
                cves=sorted({c.upper() for c in re.findall(r"CVE-\d{4}-\d{4,7}", text.get("references") or joined,
                                                            re.IGNORECASE)}),
                oid=oid.group(1) if oid else "",
            ))
        return out
