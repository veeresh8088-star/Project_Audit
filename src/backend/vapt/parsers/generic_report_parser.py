# -*- coding: utf-8 -*-
"""
Any scanner's own export that no parser of a named tool reads: XML, JSON, CSV
(a workbook's sheets arrive as CSV), an HTML report's tables, and the
"Label: value" blocks of a PDF, Word, PowerPoint or text report.

WHY THIS EXISTS

Every scanner writes its findings in a layout of its own, and the scan read
only the layouts it had a parser for. An export from any other tool --
Acunetix XML, Rapid7 Nexpose XML, a Wapiti HTML report, a CSV a team's own
script wrote -- gave no finding at all, and the page did not say so. Of eight
such exports tried, six gave nothing.

This reads the file's repeated records (an XML element repeated, a list of
JSON objects, a CSV's rows, an HTML table's rows or a label/value table) and
takes each record's fields by their names: a title (name, issue,
vulnerability ...), a severity (severity, risk, level, threat ...), the place
(host, ip, url, affects ...), port, description, fix, CVE and CWE ids, CVSS
score or vector. A record is a finding only when it has a title and something
only a finding has -- a severity in words, a CVSS score, a fix, or a
description of a named host or CVE -- so an asset list or a package list is
not read as findings. A record keeps every field as the tool wrote it, as its
proof.

parse_tool_file() calls it last, VAPT only, and only for a file every other
parser read nothing from: a file read before is read exactly as before. It is
not in ALL_PARSERS, so it never decides what a file is (a scanner's export, a
written report) and Import manual findings does not use it.

Severity: a word the report states (Critical, High, Moderate, Low,
Informational ...) is the report's own. A number alone is not trusted -- "5"
is High on a 1-5 scale and Medium on a 1-10 one: the record's CVSS score is
used when it has one, and the finding goes to Others saying why
(severities.unknown_scale); with no score it is Informational.
"""
import csv
import io
import json
import re
from typing import Dict, List, Optional, Tuple

from .base_parser import BaseParser, is_image_file
from .code_scan_parser import _band, _cves, _cwes
from .finding_schema import Finding, full_poc, short_title
from src.backend.vapt.severities import NO_SEVERITY, NONE_WORDS, from_cvss, none_given, unknown_scale

# A record's fields, by the names tools give them (lower case, letters and
# digits only: "Risk Rating", "risk_rating" and "riskRating" are one name).
_FIELDS = {
    "title": ("title", "name", "issue", "issuename", "issuetitle", "issuetype", "vulnerability",
              "vulnerabilityname", "vulnerabilitytitle", "vuln", "vulnname", "vulntitle", "finding",
              "findingname", "findingtitle", "alert", "alertname", "pluginname", "checkname", "rulename",
              "testname", "weakness", "weaknessname"),
    "severity": ("severity", "severitylevel", "sev", "risk", "risklevel", "riskrating", "riskfactor", "level",
                 "threat", "threatlevel", "priority", "criticality", "rating", "overallrisk", "riskseverity"),
    "host": ("host", "hostname", "hostip", "ip", "ipaddress", "address", "target", "targethost", "targeturl",
             "url", "uri", "affects", "affected", "affectedhost", "affectedurl", "affectedasset", "affecteditem",
             "asset", "assetname", "endpoint", "location", "server", "domain", "fqdn", "node", "site", "starturl",
             "baseurl", "component", "resource"),
    "port": ("port", "portnumber", "serviceport"),
    "description": ("description", "desc", "details", "detail", "synopsis", "summary", "message", "observation",
                    "issuedetail", "issuebackground", "longdescription", "explanation"),
    "impact": ("impact", "businessimpact"),
    "fix": ("solution", "solutions", "remediation", "remediationsteps", "recommendation", "recommendations",
            "fix", "mitigation", "resolution", "remedy", "howtofix"),
    "cvss": ("cvss", "cvssscore", "cvssbasescore", "cvss3", "cvss3score", "cvss3basescore", "cvssv3",
             "cvssv3score", "cvssv3basescore", "cvss31", "cvss31score", "cvssv31", "cvss2", "cvss2score", "cvssv2",
             "cvssv2score", "basescore", "cvssbase"),
    "vector": ("cvssvector", "vector", "cvss3vector", "cvssv3vector", "cvssv31vector", "cvss2vector",
               "cvssv2vector", "vectorstring"),
    "cve": ("cve", "cves", "cveid", "cveids", "cvelist"),
    "cwe": ("cwe", "cweid", "cwes", "cwelist"),
    "id": ("id", "pluginid", "ruleid", "checkid", "vulnid", "vulnerabilityid", "qid", "issueid", "findingid"),
}
_KEY_FIELD = {k: f for f, keys in _FIELDS.items() for k in keys}

# Severity stated in words. "Very high", "Medium-High" and a number alone are
# not read: whose scale they are on is not known.
_WORDS = {
    "critical": "CRITICAL", "crit": "CRITICAL", "urgent": "CRITICAL",
    "high": "HIGH", "serious": "HIGH", "severe": "HIGH", "important": "HIGH", "major": "HIGH",
    "medium": "MEDIUM", "med": "MEDIUM", "moderate": "MEDIUM",
    "low": "LOW", "minor": "LOW", "minimal": "LOW",
    "info": "INFO", "informational": "INFO", "information": "INFO", "informative": "INFO",
}
_NO_RATING = {"", "-", "n/a", "na", "unknown", "unrated", "not rated", "tbd"}

# Tools named in a file's own header (the XML root, the HTML title, the JSON
# "tool" key) or its file name. A tool with a parser of its own is not listed:
# its export reaches this reader only in a layout that parser does not know,
# and calling it by the tool's name would claim more than was read.
_TOOLS = (
    ("acunetix", "Acunetix"), ("nexpose", "Rapid7 Nexpose"), ("insightvm", "Rapid7 InsightVM"),
    ("wapiti", "Wapiti"), ("arachni", "Arachni"), ("netsparker", "Netsparker"), ("invicti", "Invicti"),
    ("appscan", "HCL AppScan"), ("webinspect", "WebInspect"), ("skipfish", "Skipfish"), ("w3af", "w3af"),
    ("detectify", "Detectify"), ("prowler", "Prowler"), ("scoutsuite", "ScoutSuite"), ("checkmarx", "Checkmarx"),
    ("fortify", "Fortify"), ("sonarqube", "SonarQube"), ("veracode", "Veracode"), ("snyk", "Snyk"),
    ("metasploit", "Metasploit"), ("crackmapexec", "CrackMapExec"), ("netexec", "NetExec"), ("wazuh", "Wazuh"),
    ("intruder", "Intruder"), ("tenable", "Tenable"), ("rapid7", "Rapid7"),
)
_DEFAULT_TOOL = "Scanner report"

# Documents: their extracted text is prose around the findings, so only its
# labelled blocks are read (a written report is still read as written by the
# worker afterwards, and that reading wins).
_DOCUMENTS = (".pdf", ".docx", ".doc", ".pptx", ".ppt")


def _norm(key) -> str:
    return re.sub(r"[^a-z0-9]", "", str(key or "").split("}")[-1].lower())


def _text(value) -> str:
    return re.sub(r"[ \t\r\f\v]+", " ", str(value if value is not None else "")).strip()


def _fields(pairs) -> Dict[str, str]:
    """{field: value} of a record's (name, value) pairs; the first of a field wins."""
    out = {}
    for key, value in pairs:
        field = _KEY_FIELD.get(_norm(key))
        if field and value and field not in out:
            out[field] = value
    return out


def _word(value) -> Optional[str]:
    t = str(value or "").strip().lower()
    if not t or len(t) > 30:
        return None
    words = re.findall(r"[a-z]+", t)
    if "very" in words or "extremely" in words:
        return None
    found = {_WORDS[w] for w in words if w in _WORDS}
    return found.pop() if len(found) == 1 else None


def _score(value) -> Optional[float]:
    t = str(value or "")
    if "/" in t and ":" in t:          # a vector, not a score
        return None
    m = re.search(r"(?<![\d.])(10(?:\.0+)?|\d(?:\.\d+)?)(?![\d.])", t)
    return float(m.group(1)) if m else None


def _vector_score(vector) -> Optional[float]:
    """The base score of a CVSS vector, by the cvss library only (no estimate)."""
    v = str(vector or "").strip()
    try:
        if v.upper().startswith("CVSS:3"):
            from cvss import CVSS3
            return round(float(CVSS3(v).base_score), 1)
        if v.upper().startswith("CVSS:4"):
            from cvss import CVSS4
            return round(float(CVSS4(v).base_score), 1)
        if "AV:" in v.upper():
            from cvss import CVSS2
            return round(float(CVSS2(v.replace("(", "").replace(")", "")).base_score), 1)
    except Exception:
        return None
    return None


def _severity(rec) -> Tuple[str, str, Optional[float], Optional[str]]:
    """(severity, severity_source, CVSS score, CVSS vector) of a record."""
    stated, cvss, vector = rec.get("severity", ""), rec.get("cvss", ""), rec.get("vector", "")
    if not vector and "AV:" in cvss.upper() and "/" in cvss:
        vector, cvss = cvss, ""
    if vector and "AV:" not in vector.upper():
        vector = ""
    score = _score(cvss)
    if score is None and vector:
        score = _vector_score(vector)
    vector = vector or None
    word = _word(stated)
    if word:
        return word, "", score, vector
    low = stated.strip().lower()
    if low in _NO_RATING or low in NONE_WORDS or len(stated) > 30:
        if score is not None:
            return _band(score), from_cvss(score), score, vector
        if low in NONE_WORDS:                                # "None", "Nil": no severity, Others
            return "INFO", none_given(stated), None, vector
        return "", NO_SEVERITY, None, vector
    if score is not None:
        return _band(score), unknown_scale(stated, score), score, vector
    return "INFO", unknown_scale(stated), None, vector


def _is_finding(rec) -> bool:
    title = rec.get("title", "")
    if len(title) < 3 or not re.search(r"[A-Za-z]{2}", title):
        return False
    if _word(rec.get("severity")) or _score(rec.get("cvss")) is not None or rec.get("vector") or rec.get("fix"):
        return True
    return bool(rec.get("description") and (rec.get("host") or rec.get("cve") or rec.get("severity")))


# A record naming a control or clause is a compliance gap (this app's own ISO
# export among them), not a vulnerability -- the report-table parser's rule.
_COMPLIANCE_KEYS = {"control", "clause", "controlid", "annexacontrol"}


def _accepted(group) -> List[Tuple[Dict[str, str], list, str]]:
    """The findings of a group of records -- (fields, pairs, host of the
    records' surroundings) -- when most of its records are findings, else []."""
    recs = [(_fields(pairs), pairs, ctx) for pairs, ctx in group
            if pairs and not any(_norm(k) in _COMPLIANCE_KEYS for k, _v in pairs)]
    good = [r for r in recs if _is_finding(r[0])]
    return good if good and len(good) >= 0.6 * len(recs) else []


# ── XML ──────────────────────────────────────────────────────────────────────
def _xml_pairs(el, leaves_only=False) -> list:
    pairs = [(k, _text(v)) for k, v in el.attrib.items()]
    texts = {}
    for ch in el:
        if not isinstance(ch.tag, str) or (leaves_only and len(ch)):
            continue
        t = _text(" ".join(ch.itertext()))
        if t:
            texts.setdefault(ch.tag.split("}")[-1], []).append(t)
    pairs += [(k, ", ".join(v)) for k, v in texts.items()]
    return [p for p in pairs if p[1]]


def _xml_groups(content) -> Tuple[List[list], str]:
    from defusedxml import ElementTree as DET
    try:
        root = DET.fromstring(content)
    except Exception:
        return [], ""
    parent = {c: p for p in root.iter() for c in p}
    by_tag = {}
    for el in root.iter():
        # A container of hundreds of records is not a record.
        if isinstance(el.tag, str) and len(el) <= 200:
            pairs = _xml_pairs(el)
            if len(pairs) >= 2:
                by_tag.setdefault(el.tag, []).append((el, pairs))
    accepted = {}
    for tag, items in by_tag.items():
        good = _accepted([(pairs, "") for _el, pairs in items])
        if good:
            ok = {id(el) for el, pairs in items if _is_finding(_fields(pairs))}
            accepted[tag] = [(el, pairs) for el, pairs in items if id(el) in ok]
    # The innermost records: a scan element holding findings is their
    # surroundings, not a finding of its own.
    inner = {id(el) for items in accepted.values() for el, _p in items}
    groups = []
    for tag, items in accepted.items():
        if any(id(d) in inner for el, _p in items for d in el.iter() if d is not el):
            continue
        group = []
        for el, pairs in items:
            ctx, p = "", parent.get(el)
            while p is not None and not ctx:
                ctx = _fields(_xml_pairs(p, leaves_only=True)).get("host", "")
                p = parent.get(p)
            group.append((pairs, ctx))
        groups.append(group)
    hint = root.tag.split("}")[-1] + " " + " ".join(str(v) for v in root.attrib.values())
    return groups, hint


# ── JSON ─────────────────────────────────────────────────────────────────────
def _json_pairs(d) -> list:
    pairs, nested = [], []
    for k, v in d.items():
        if isinstance(v, (str, int, float)) and not isinstance(v, bool):
            pairs.append((str(k), _text(v)))
        elif isinstance(v, list) and v and all(isinstance(x, (str, int, float)) for x in v):
            pairs.append((str(k), ", ".join(_text(x) for x in v)))
        elif isinstance(v, dict):
            nested += [(str(k2), _text(v2)) for k2, v2 in v.items()
                       if isinstance(v2, (str, int, float)) and not isinstance(v2, bool)]
    return [p for p in pairs + nested if p[1]]


def _json_groups(data) -> Tuple[List[list], str]:
    lists = []          # (list, [(dict, host around it)])

    def walk(obj, ctx, depth):
        if depth > 8:
            return
        if isinstance(obj, dict):
            here = _fields(_json_pairs(obj)).get("host") or ctx
            for v in obj.values():
                walk(v, here, depth + 1)
        elif isinstance(obj, list):
            dicts = [x for x in obj if isinstance(x, dict)]
            if dicts:
                lists.append((obj, [(x, ctx) for x in dicts]))
            for x in obj:
                walk(x, ctx, depth + 1)

    walk(data, "", 0)
    accepted = {}
    for lst, items in lists:
        if _accepted([(_json_pairs(d), ctx) for d, ctx in items]):
            accepted[id(lst)] = items

    def holds(obj, own):
        if isinstance(obj, list):
            return (id(obj) in accepted and id(obj) != own) or any(holds(x, own) for x in obj)
        if isinstance(obj, dict):
            return any(holds(v, own) for v in obj.values())
        return False

    groups = []
    for lid, items in accepted.items():
        if any(holds(v, lid) for d, _c in items for v in d.values()):
            continue
        groups.append([(_json_pairs(d), ctx) for d, ctx in items])
    hint = ""
    if isinstance(data, dict):
        for k in ("tool", "scanner", "generator", "creator", "producer", "source"):
            v = data.get(k)
            hint += " " + str(v.get("name", "") if isinstance(v, dict) else v if isinstance(v, str) else "")
    return groups, hint


# ── CSV ──────────────────────────────────────────────────────────────────────
def _csv_groups(content) -> List[list]:
    sample = "\n".join(content.splitlines()[:20])
    delim = max((",", ";", "\t", "|"), key=sample.count)
    if not sample.count(delim):
        return []
    try:
        rows = list(csv.reader(io.StringIO(content), delimiter=delim))
    except csv.Error:
        return []
    for hi, row in enumerate(rows[:15]):
        named = {_KEY_FIELD.get(_norm(c)) for c in row} - {None}
        if "title" in named and len(named) >= 2:
            break
    else:
        return []
    header = [_text(c) for c in rows[hi]]
    group = []
    for row in rows[hi + 1:]:
        if any(str(c).strip() for c in row):
            group.append(([(header[i], _text(row[i])) for i in range(min(len(header), len(row)))
                           if header[i] and _text(row[i])], ""))
    return [group]


# ── HTML ─────────────────────────────────────────────────────────────────────
def _html_groups(content) -> Tuple[List[list], str]:
    from bs4 import BeautifulSoup
    try:
        soup = BeautifulSoup(content, "lxml")
    except Exception:
        soup = BeautifulSoup(content, "html.parser")
    groups = []
    for table in soup.find_all("table"):
        grid = []
        for tr in table.find_all("tr"):
            if tr.find_parent("table") is not table:
                continue
            row = [_text(c.get_text(" ", strip=True)) for c in tr.find_all(["th", "td"], recursive=False)]
            if any(row):
                grid.append(row)
        if len(grid) < 2:
            continue
        cap = table.find("caption")
        head = cap or table.find_previous(["h1", "h2", "h3", "h4", "h5", "h6"])
        heading = _text(head.get_text(" ", strip=True))[:200] if head else ""
        # A label | value table: one finding.
        labelled = [(r[0].rstrip(":").strip(), r[1]) for r in grid
                    if len(r) == 2 and _KEY_FIELD.get(_norm(r[0].rstrip(":")))]
        if len(labelled) >= 2 and len(labelled) >= 0.6 * len(grid):
            pairs = [p for p in labelled if p[1]]
            if heading and "title" not in _fields(pairs):
                pairs = [("Title", heading)] + pairs
            groups.append([(pairs, "")])
            continue
        header = grid[0]
        cols = {_KEY_FIELD.get(_norm(c)) for c in header} - {None}
        # Rows naming no issue are the issue under the heading above them --
        # only when they hold its severity and where it was found (a table
        # of counts per severity is not a finding).
        titled = "title" in cols
        if not titled and not (heading and {"severity", "host"} <= cols):
            continue
        group = []
        for r in grid[1:]:
            pairs = [(header[i], r[i]) for i in range(min(len(header), len(r))) if header[i] and r[i]]
            group.append(((pairs if titled else [("Title", heading)] + pairs), ""))
        groups.append(group)
    hint = _text(soup.title.get_text()) if soup.title else ""
    gen = soup.find("meta", attrs={"name": re.compile("^generator$", re.I)})
    if gen and gen.get("content"):
        hint += " " + str(gen["content"])
    return groups, hint


def _tool(*hints) -> str:
    for hint in hints:
        # "NexposeReport" is the words "Nexpose Report".
        low = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", str(hint or "")).lower()
        for word, name in _TOOLS:
            if re.search(r"(?<![a-z])" + re.escape(word) + r"(?![a-z])", low):
                return name
    return _DEFAULT_TOOL


def _finding(rec, pairs, ctx, tool) -> Finding:
    sev, source, score, vector = _severity(rec)
    # The record's place inside the host around it: a path on its site
    # (Acunetix "Affects: /login.php"), or a word for the whole of it ("Web
    # Server").
    host = rec.get("host", "")
    if ctx and not host:
        host = ctx
    elif ctx and host.startswith("/"):
        host = ctx.rstrip("/") + host
    elif ctx and not re.search(r"[./:]", host):
        host = f"{ctx} ({host})"
    m = re.match(r"\s*(\d{1,5})\b", rec.get("port", ""))
    port = m.group(1) if m else ""
    target = host
    if port and host and "://" not in host and not host.endswith(":" + port):
        target = f"{host}:{port}"
    desc = rec.get("description", "")
    if rec.get("impact"):
        desc = (desc + "\n\n" if desc else "") + "Impact: " + rec["impact"]
    blob = " ".join(v for _k, v in pairs)
    title = short_title(rec["title"], 200)
    cves = _cves(rec.get("cve"), title, blob)
    return Finding(
        title=title,
        severity=sev,
        severity_score=score,
        cvss_vector=vector,
        cve_list=cves + [c for c in _cwes(rec.get("cwe"), blob) if c not in cves],
        target=target or "Not recorded",
        port=port,
        description=desc or title,
        remediation=rec.get("fix") or "Remediate as the scanner's finding describes.",
        evidence=full_poc("\n".join(f"{k}: {v}" for k, v in pairs)),
        plugin_id=rec.get("id", "")[:120],
        source_tool=tool,
        severity_source=source,
    )


# ── Text: a PDF's, a Word document's, a text file's ──────────────────────────
# "Label: value" lines, one block per finding:
#
#   Vulnerability: Outdated OpenSSH            Name: Directory listing
#   Risk: High                                 Severity: Low
#   Host: 10.0.0.5   Port: 22                  URL: https://web01/backup/
#   Description:                               Solution: Disable autoindex.
#   OpenSSH 7.2p2 is end of life.
#
# A block is a finding only when it names the issue AND rates it in words or
# by a CVSS score: prose that happens to hold a "Name:" line is not one.
_LABEL = re.compile(r"^\s*([A-Za-z][A-Za-z0-9 ./()&-]{0,40}?)\s*[:=]\s*(.*)$")


def _text_records(content) -> List[Tuple[list, str]]:
    """[(pairs, host named above them)] of the labelled blocks."""
    recs, cur, ctx, last = [], [], "", None

    def fields_of(pairs):
        return {_KEY_FIELD.get(_norm(k)) for k, _v in pairs} - {None}

    for line in content.splitlines():
        m = _LABEL.match(line)
        if m:
            field = _KEY_FIELD.get(_norm(m.group(1)))
            have = fields_of(cur)
            if field == "title" and "title" not in have and cur and have <= {"host", "port"}:
                # "Target: https://site" above the findings: their site.
                ctx = _fields(cur).get("host", ctx)
                cur = []
            elif field in ("title", "severity") and field in have:
                # The issue's name or rating a second time: the next finding.
                recs.append((cur, ctx))
                cur = []
            cur.append([m.group(1).strip(), _text(m.group(2))])
            last = len(cur) - 1
        elif not line.strip():
            # A blank line ends a value -- not the one a "Description:" line
            # opens (a Word document puts a blank line between paragraphs).
            if last is not None and cur[last][1]:
                last = None
        elif last is not None:
            cur[last][1] = (cur[last][1] + " " + _text(line)).strip()
    recs.append((cur, ctx))
    return [([(k, v) for k, v in pairs if v], c) for pairs, c in recs if pairs]


# A table set out with spaces or tabs and no lines -- in a text file, a Word
# document's paragraphs, a slide:
#
#   Vulnerability          Severity   URL
#   SQL injection          High       https://shop.test/login.php
#   Directory listing      Low        https://shop.test/backup/
#
# Its header names the columns (an issue column and at least two more); the
# rows below are cut at the header's columns. A row with nothing in the first
# column continues the one above; a line of prose ends the table.
_COLUMN_GAP = re.compile(r"\t+| {2,}")


def _aligned_cells(line):
    """[(start, text)] of a line's cells: runs of text between tabs or 2+ spaces."""
    out, pos = [], 0
    for m in list(_COLUMN_GAP.finditer(line)) + [None]:
        end = m.start() if m else len(line)
        part = line[pos:end]
        if part.strip():
            out.append((pos + len(part) - len(part.lstrip()), part.strip()))
        pos = m.end() if m else end
    return out


def _piped(line):
    """A " | " row's cells, an empty cell kept (file_reader's PDF and Word table rows)."""
    return [c.strip() for c in re.split(r" \|(?: |$)", line.rstrip())]


def _aligned_groups(text) -> List[list]:
    lines = text.splitlines()
    groups, i = [], 0
    while i < len(lines):
        if " | " in lines[i]:
            # A table's rows as file_reader writes them: cell by cell.
            names = _piped(lines[i])
            named = [_KEY_FIELD.get(_norm(c)) for c in names]
            j = i + 1
            if len(names) >= 3 and "title" in named and len(set(named) - {None}) >= 3:
                rows = []
                while j < len(lines) and " | " in lines[j] and len(_piped(lines[j])) == len(names):
                    rows.append(_piped(lines[j]))
                    j += 1
                groups.append([([(names[k], r[k]) for k in range(len(names)) if r[k]], "") for r in rows])
            i = j
            continue
        head = _aligned_cells(lines[i])
        named = [_KEY_FIELD.get(_norm(c)) for _s, c in head]
        if len(head) < 3 or "title" not in named or len(set(named) - {None}) < 3:
            i += 1
            continue
        names, starts, tabbed = [c for _s, c in head], [s for s, _c in head], "\t" in lines[i]
        rows, blanks, j = [], 0, i + 1
        while j < len(lines):
            line = lines[j]
            if not line.strip():
                blanks += 1
                if blanks >= 2:
                    break
                j += 1
                continue
            blanks = 0
            cells = _aligned_cells(line)
            if len(cells) == len(names):
                row = [c for _s, c in cells]
            elif tabbed:
                parts = line.split("\t")
                row = [(parts[k].strip() if k < len(parts) else "") for k in range(len(names))]
            else:
                # Cut at the header's columns: a cell wider than its column
                # moves the cells after it, so each goes where it starts.
                row = [""] * len(names)
                for s, c in cells:
                    k = max([n for n, st in enumerate(starts) if st <= s + 1] or [0])
                    row[k] = (row[k] + " " + c).strip()
            if len([c for c in row if c]) < 2 and not (rows and not row[0]):
                break                                       # prose: the table is over
            if rows and not row[0]:
                rows[-1] = [(a + " " + b).strip() for a, b in zip(rows[-1], row)]
            else:
                rows.append(row)
            j += 1
        groups.append([([(names[k], r[k]) for k in range(len(names)) if r[k]], "") for r in rows])
        i = j
    return groups


def _rated(rec) -> bool:
    return bool(_is_finding(rec) and (_word(rec.get("severity")) or _score(rec.get("cvss")) is not None))


def _labelled(text) -> list:
    """(fields, pairs, host above) of each labelled block that names and rates a finding."""
    return [r for r in ((_fields(pairs), pairs, ctx) for pairs, ctx in _text_records(text)
                        if not any(_norm(k) in _COMPLIANCE_KEYS for k, _v in pairs))
            if _rated(r[0])]


def read_labelled(filename, text) -> List[Finding]:
    """A document's findings as its "Label: value" blocks give them, in its
    order -- the worker weighs this against the written-report reading."""
    s = str(text or "").lstrip()
    return _build(_labelled(s), _tool("\n".join(s.splitlines()[:5]), filename))


def _build(found, tool) -> List[Finding]:
    seen, out = set(), []
    for rec, pairs, ctx in found:
        f = _finding(rec, pairs, ctx, tool)
        key = (f.title.lower(), f.target.lower())
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


class GenericReportParser(BaseParser):
    """Records of any XML, JSON, CSV or HTML export, and labelled blocks in a
    document's or text file's text (see the module's note)."""

    def can_parse(self, filename: str, content: str) -> bool:
        actionable, info = self.parse(filename, content)
        return bool(actionable or info)

    def parse(self, filename: str, content: str) -> Tuple[List[Finding], List[Finding]]:
        name = str(filename or "")
        if not content or is_image_file(name):
            return [], []
        s = content.lstrip()
        groups, hint = [], ""
        # A document's text (PDF, Word, PowerPoint) is prose around its
        # findings: only its labelled blocks are read.
        document = name.lower().endswith(_DOCUMENTS)
        if not document and s[:1] in "{[":
            try:
                groups, hint = _json_groups(json.loads(s))
            except ValueError:
                groups = []
        elif not document and s[:1] == "<":
            head = s[:4000].lower()
            if any(m in head for m in ("<html", "<!doctype html", "<body", "<table")):
                groups, hint = _html_groups(s)
            else:
                groups, hint = _xml_groups(s)
        elif not document:
            groups = _csv_groups(s)
        found = [r for group in groups for r in _accepted(group)]
        if not found and (document or s[:1] not in "{[<"):
            # A table set out with spaces or tabs, then "Label: value" blocks.
            found = [r for group in _aligned_groups(s) for r in _accepted(group)] + _labelled(s)
            hint = "\n".join(s.splitlines()[:5])       # the report's own heading
        out = _build(found, _tool(hint, name))
        return [f for f in out if f.severity != "INFO"], [f for f in out if f.severity == "INFO"]
