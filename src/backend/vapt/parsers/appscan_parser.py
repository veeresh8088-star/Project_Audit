# -*- coding: utf-8 -*-
"""
HCL AppScan (formerly IBM AppScan) web application report, "Issues Grouped by
Issue Type": the PDF, HTML, RTF and text reports (and that text in Word), and
the XML report.

WHY THIS EXISTS

AppScan's PDF had no reader. The scan read it as a tester's written report:
the issues came out, but each one's request/response box was cut from the
page as a picture -- blurred on the finding card and in the report, though
it is text in the PDF -- and a large report took half an hour.

Each issue is a block under "Issue <n> of <m>", its issue type's name above
or below that line, then labelled fields:

    Issue 1 of 3
    Cross-Site Scripting
    Severity:    High
    CVSS Score:  7.5
    CVSS Vector: AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N/E:X/RL:X/...
    URL:         https://shop.example.test/search
    Entity:      q (Parameter)
    Risk:        It is possible to steal or manipulate customer session ...
    Cause:       Sanitation of hazardous characters was not performed ...
    Fix:         Review possible solutions for hazardous character injection
    Difference:  Parameter q manipulated from: 1234 to: <script>...
    Reasoning:   The test result seems to indicate a vulnerability ...
    Raw Test Response:
    HTTP/1.1 200 OK ...

Read as written: the name, AppScan's severity and CVSS, the URL with the
parameter ("https://... [q (Parameter)]", so two parameters of one page stay
two findings), Risk and Cause as the description, Fix as the remediation, and
the Difference, Reasoning and request/response as the proof -- text, whole.
"""
import re
from typing import Any, List, Tuple

from .base_parser import BaseParser, is_image_file
from .finding_schema import Finding, full_poc

_ISSUE_RE = re.compile(r"(?im)^\s*Issue\s+(\d+)\s+of\s+(\d+)\b[^\n]*$")
_LABEL_RE = re.compile(
    r"(?i)^\s*(Severity|CVSS\s+Base\s+Score|CVSS\s+Score|CVSS\s+Vector|URL|Entity|Risk|Causes?|Fix|Difference|"
    r"Reasoning|Raw\s+Test\s+Response|Test\s+Requests?\s+and\s+Responses?|Test\s+Response|Original\s+Request|"
    r"Test\s+Request|CWE|Threat\s+Classification)\s*:\s*(.*)$")
_FIELD = {"severity": "severity", "cvss base score": "cvss", "cvss score": "cvss", "cvss vector": "vector",
          "url": "url", "entity": "entity", "risk": "risk", "cause": "cause", "causes": "cause", "fix": "fix",
          "difference": "difference", "reasoning": "reasoning", "cwe": "cwe", "threat classification": "threat"}
# The request/response: everything to the end of the issue.
_TRAFFIC = ("raw test response", "test requests and responses", "test request and response", "test response",
            "original request", "test request")
# AppScan's sections after the issues: they end the last issue.
_SECTIONS = re.compile(
    r"(?i)^\s*(?:how to fix|fix recommendations|advisories|application data|visited urls|failed requests|"
    r"filtered urls|cookies|javascripts|parameters|comments|script parameters|remediation tasks)\s*$")
# Page furniture.
_NOISE = re.compile(r"(?i)^\s*(?:toc|\d+\s*(?:/\s*\d+)?|page\s+\d+(?:\s+of\s+\d+)?)\s*$")
_SEVERITIES = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW",
               "informational": "INFO", "information": "INFO", "info": "INFO"}


def _label(line):
    m = _LABEL_RE.match(line)
    if not m:
        return None, None
    name = " ".join(m.group(1).lower().split())
    return name, m.group(2).strip()


def _type_name(line, heading=False):
    """An issue type's name without the TOC mark; a section `heading` also
    without AppScan's severity letter and count: "H Cross-Site Scripting 3
    TOC" -> "Cross-Site Scripting"."""
    t = re.sub(r"(?i)\s*\bTOC\b\s*", " ", line).strip()
    if heading:
        t = re.sub(r"^[CHMLI]\s+(?=[A-Z])", "", t)
        t = re.sub(r"\s+\d+$", "", t)
    return " ".join(t.split())


def _as_text(content):
    """The report's text: an HTML report's words line by line (its label and
    value cells on lines of their own), anything else as it is."""
    s = str(content or "")
    head = s.lstrip()[:4000].lower()
    if head.startswith("<") and any(m in head for m in ("<html", "<body", "<table", "<div", "<!doctype html")):
        from bs4 import BeautifulSoup
        soup = BeautifulSoup(s, "html.parser")
        for el in soup(["script", "style"]):
            el.decompose()
        return "\n".join(l.strip() for l in soup.get_text("\n").splitlines() if l.strip())
    return s


def _is_xml_report(content):
    head = str(content or "").lstrip()[:400].lower()
    return head.startswith("<") and "<html" not in head and "<issue-group" in str(content) and "<issue-type" in str(content)


def _is_appscan_xml(content):
    """AppScan's own XML report (<xml-report name="AppScan Report">), even one
    with no issues in it."""
    head = str(content or "").lstrip()[:2000]
    return head.startswith("<") and "<xml-report" in head and "AppScan Report" in head


# ── The XML report ────────────────────────────────────────────────────────────
# Issues in <issue-group>, each pointing by <ref> to its issue type (name),
# URL and entity; its first variant holds the difference, reasoning and the
# test's HTTP traffic. Severity is a word, or AppScan's number (0-4).
_SEVERITY_IDS = {"0": "INFO", "1": "LOW", "2": "MEDIUM", "3": "HIGH", "4": "CRITICAL"}


def _local(tag):
    return str(tag).split("}")[-1].lower()


def _xml_findings(content) -> List[Finding]:
    from defusedxml import ElementTree as DET
    try:
        root = DET.fromstring(str(content).strip())
    except Exception:
        return []
    # An id is unique only within its group: a real report's issue type, its
    # advisory and its fix recommendation all have the id "attLoginNotOverSSL".
    # Looked up across the whole report, an issue's type resolved to its
    # advisory, which has no name, and every issue was skipped: 0 of 60.
    groups = {}
    for g in root.iter():
        if _local(g.tag).endswith("-group"):
            ids = groups.setdefault(_local(g.tag)[:-len("-group")], {})
            for item in g:
                if item.get("id") is not None:
                    ids.setdefault(item.get("id"), item)

    def child(el, name):
        if el is None:
            return None
        return next((c for c in el if _local(c.tag) == name), None)

    def text(el, keep_lines=False):
        if el is None:
            return ""
        t = "".join(el.itertext()) if keep_lines else " ".join(" ".join(el.itertext()).split())
        return t.strip()

    def target(el, group=None):
        """The element an <x><ref>id</ref></x> points to, in the x-group, else None."""
        if el is None:
            return None
        r = child(el, "ref")
        ref = ((r.text if r is not None else el.text) or "").strip()
        return groups.get(group or _local(el.tag), {}).get(ref)

    def named(el):
        ref = target(el)
        return text(child(ref, "name")) if ref is not None else ("" if child(el, "ref") is not None else text(el))

    out, seen = [], set()
    for group in (g for g in root.iter() if _local(g.tag) == "issue-group"):
        for item in group:
            issue_type = target(child(item, "issue-type"))
            # AppScan on Cloud's export also names each issue's type, place and
            # parameter on the issue itself.
            title = named(child(item, "issue-type")) or text(child(item, "issue-type-name"))
            # A type the report does not list (a redacted export): its id, so
            # the issue is still kept.
            title = title or text(child(child(item, "issue-type"), "ref"))
            if not title:
                continue
            sev = text(child(item, "severity")) or (issue_type.get("severity") if issue_type is not None else "") or ""
            severity = _SEVERITIES.get(sev.split()[0].lower(), "") if sev else ""
            if not severity:
                sid = text(child(item, "severity-id")) or (issue_type.get("severity-id", "") if issue_type is not None else "")
                severity = _SEVERITY_IDS.get(sid, "")
            score = None
            m = re.search(r"\d+(?:\.\d+)?", text(child(item, "cvss-score")))
            if m and 0.0 <= float(m.group(0)) <= 10.0:
                score = float(m.group(0))
            url = named(child(item, "url")) or text(child(item, "location"))
            ent_el = target(child(item, "entity"))
            entity = (text(child(ent_el, "name")) if ent_el is not None
                      else ("" if child(child(item, "entity"), "ref") is not None else text(child(item, "entity"))))
            ent_type = text(child(ent_el, "entity-type")) if ent_el is not None else ""
            if not entity:
                entity, ent_type = text(child(item, "element")), text(child(item, "element-type"))
            if entity and ent_type:
                entity = f"{entity} ({ent_type})"
            variants = child(item, "variant-group")
            variant = next(iter(variants), None) if variants is not None else None
            difference, reasoning = text(child(variant, "difference")), text(child(variant, "reasoning"))
            traffic = text(child(variant, "test-http-traffic"), keep_lines=True)
            advisory = target(child(issue_type, "advisory")) if issue_type is not None else None
            if advisory is None:
                advisory = target(child(item, "advisory"))
            fix_el = target(child(issue_type, "fix-recommendation")) if issue_type is not None else None
            if fix_el is None:
                # AppScan on Cloud: the issue's own remediation, in its fix group.
                rem = child(item, "remediation")
                fix_el = target(rem, "remediation")
                if fix_el is None:
                    fix_el = target(rem, "fix-group")
            risk = " ".join(text(e) for e in (advisory.iter() if advisory is not None else [])
                            if _local(e.tag) in ("securityrisk", "security-risk", "risk"))
            cause = " ".join(text(e) for e in (advisory.iter() if advisory is not None else [])
                             if _local(e.tag) == "cause")
            fix = text(fix_el) if fix_el is not None else ""
            cwe_text = text(child(issue_type, "cwe")) if issue_type is not None else ""
            cwes = [f"CWE-{int(c)}" for c in re.findall(r"\d{1,5}", cwe_text or text(child(item, "cwe")))]
            tgt = f"{url} [{entity}]" if url and entity else (url or "Not recorded")
            key = (title.lower(), tgt.lower())
            if key in seen:
                continue
            seen.add(key)
            proof = "\n".join(f"{k}: {v}" for k, v in (("Entity", entity), ("Difference", difference),
                                                         ("Reasoning", reasoning)) if v)
            if traffic:
                proof += ("\n\n" if proof else "") + traffic
            out.append(Finding(
                title=title[:200], severity=severity, severity_score=score, cve_list=cwes, target=tgt,
                description="\n\n".join(f"{k}: {v}" for k, v in (("Risk", risk), ("Cause", cause)) if v) or title,
                remediation=fix, evidence=full_poc(proof or title), source_tool="HCL AppScan"))
    return out


class AppScanParser(BaseParser):
    def can_parse(self, filename: str, content: str) -> bool:
        if not content or is_image_file(filename):
            return False
        if _is_appscan_xml(content):
            return True
        if _is_xml_report(content):
            return bool(_xml_findings(content))
        content = _as_text(content)
        if not _ISSUE_RE.search(content):
            return False
        # "Issue n of m" blocks, and either AppScan's name with its Fix/Cause
        # fields, or (a report with the name left off) its Entity, Cause and
        # Fix fields together.
        named = "appscan" in (str(filename or "") + " " + content[:40000]).lower()
        shaped = all(re.search(rf"(?im)^\s*{k}\s*:", content) for k in ("Entity", "Cause", "Fix"))
        return (named and bool(re.search(r"(?im)^\s*(?:Fix|Cause)\s*:", content))) or shaped

    def parse(self, filename: str, content: str) -> Tuple[List[Finding], Any]:
        if _is_appscan_xml(content) or _is_xml_report(content):
            out = _xml_findings(content)
            return [f for f in out if f.severity != "INFO"], [f for f in out if f.severity == "INFO"]
        lines = _as_text(content).splitlines()
        marks = [i for i, l in enumerate(lines) if _ISSUE_RE.match(l)]
        out, seen, group_title = [], set(), ""
        for k, start in enumerate(marks):
            end = marks[k + 1] if k + 1 < len(marks) else len(lines)
            n = int(_ISSUE_RE.match(lines[start]).group(1))
            block = lines[start + 1:end]
            # The issue type: the line under "Issue n of m" (before the first
            # field), else the heading above "Issue 1 of m", else the group's.
            title = ""
            for line in block:
                if not line.strip() or _NOISE.match(line):
                    continue
                if _label(line)[0] is None:
                    title = _type_name(line)
                break
            if not title and n == 1:
                for line in reversed(lines[max(0, start - 4):start]):
                    if line.strip() and not _NOISE.match(line) and _label(line)[0] is None:
                        title = _type_name(line, heading=True)
                        break
            title = title or group_title
            if n == 1 or not group_title:
                group_title = title
            fields, current, traffic = {}, None, []
            for line in block:
                if _SECTIONS.match(line):
                    break
                if current == "traffic":
                    traffic.append(line.rstrip())
                    continue
                if _NOISE.match(line):
                    continue
                name, value = _label(line)
                if name in _TRAFFIC:
                    current = "traffic"
                    if value:
                        traffic.append(value)
                    continue
                if name:
                    current = _FIELD.get(name)
                    if current:
                        fields[current] = value
                    continue
                if current and line.strip():
                    # A value wrapped onto the next line, or set under its label.
                    fields[current] = (fields.get(current, "") + "\n" + line.strip()).strip()
            if not title or not (fields.get("severity") or fields.get("url")):
                continue
            sev_word = (fields.get("severity", "").split() or [""])[0].lower()
            severity = _SEVERITIES.get(sev_word, "")
            score = None
            m = re.search(r"\d+(?:\.\d+)?", fields.get("cvss", ""))
            if m and 0.0 <= float(m.group(0)) <= 10.0:
                score = float(m.group(0))
            vector = (fields.get("vector") or "").split()[0] if fields.get("vector") else ""
            if vector and "PR:" in vector and not vector.upper().startswith("CVSS:"):
                vector = "CVSS:3.1/" + vector
            url = " ".join(fields.get("url", "").split())
            entity = " ".join(fields.get("entity", "").split())
            target = f"{url} [{entity}]" if url and entity else (url or "Not recorded")
            joined = "\n".join(block)
            cwes = sorted({f"CWE-{int(c)}" for c in re.findall(r"(?i)\bCWE[-:\s]*(\d{1,5})\b", joined)})
            cves = sorted({c.upper() for c in re.findall(r"(?i)\bCVE-\d{4}-\d{4,7}\b", joined)})
            description = "\n\n".join(f"{k.title()}: {fields[k]}" for k in ("risk", "cause") if fields.get(k))
            proof = "\n".join(f"{label}: {fields[key]}" for label, key in (
                ("Entity", "entity"), ("Difference", "difference"), ("Reasoning", "reasoning")) if fields.get(key))
            if traffic:
                proof += ("\n\n" if proof else "") + "\n".join(traffic).strip()
            key = (title.lower(), target.lower())
            if key in seen:
                continue
            seen.add(key)
            out.append(Finding(
                title=title[:200],
                severity=severity,
                severity_score=score,
                cvss_vector=vector or None,
                cve_list=cves + cwes,
                target=target,
                description=description or title,
                remediation=" ".join((fields.get("fix") or "").split()),
                evidence=full_poc(proof or title),
                plugin_id="",
                source_tool="HCL AppScan",
            ))
        return [f for f in out if f.severity != "INFO"], [f for f in out if f.severity == "INFO"]
