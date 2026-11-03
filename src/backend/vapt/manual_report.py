# -*- coding: utf-8 -*-
"""Vulnerabilities the auditor found by hand, read from their own report.

The Audit Records page's "Import manual findings" (api/audit.py): the auditor's
own penetration-test report -- a Word document, a PDF, a PowerPoint deck, a web
page (HTML), an Excel workbook or a CSV -- is read and shown to them, and the
vulnerabilities they keep are added to the session beside the scanner's, on the
same report template. A scan reads a written report it is given the same way
(jobs/runner.py).

The report's words are kept as they are. A finding takes its name, host,
description, proof of concept and recommendation from the report as written:
nothing is generated, summarised or reworded, and nothing is dropped -- a
labelled detail with no field of its own ("Impact", "Affected Parameter",
"References") is kept at the end of the description under its own label. A
finding needs a name and a severity the report states (or a CVSS score, whose
standard band is its severity); one without either is listed as not read,
never given one -- a wrong severity on a customer's report is worse than a row
the auditor adds by hand.

What is read, in any of the file types:
  1. a findings table -- a header row naming a vulnerability column and a
     severity column, one finding per row (the template is one);
  2. a table per finding -- "Vulnerability | SQL injection",
     "Severity | High", "Proof of Concept | ...";
  3. a section per finding -- its name on a line of its own, then
     "Severity: High", "Affected URL: ...", "Description: ..." lines, or the
     same labels as sub-headings with paragraphs under them; or a heading that
     carries the severity itself ("4.2 Stored XSS (High)") with labelled
     paragraphs or a table under it.
A report with a summary table and a table or section per finding gives each
finding once: the details are joined to the summary row of the same name. A
section there may be only a heading naming a row, with the description and
screenshots under it -- the row gives its severity.

A proof of concept is often a pasted request or tool output full of lines that
look like labels ("Host: shop.test", "Server: Apache", "Status: 302"). Inside
a finding's text, such a line starts a new field only when it names one the
finding has not filled yet with a report's own wording ("Recommendation",
"Affected URL") or is set as a label (bold, a heading); a line in a code font
never does. Otherwise it is part of the text it is in.

Screenshots (Word, PDF, PowerPoint, HTML) go with the finding whose table or
section they are in, with the report's caption beside them; an Excel
workbook's, with the finding in their row. A summary table alone places none.

A scanner's own export -- the PDF Burp prints, a Nessus or OpenVAS CSV -- is
read by that scanner's parser, as a scan of the same file reads it
(export_tool, read_scanner_report), and so is any file nothing above was read
from. What the parser adds is left out: a CVSS score the export does not
state, its stand-in text, developer steps. The output of a tool that rates
nothing (Nmap, Nikto) is not imported: its severities would be the parser's.
"""
import csv
import hashlib
import io
import re
from collections import Counter

from src.backend.vapt.parsers.pentest_report_parser import _CLOSED_RE, _OPEN_RE
from src.backend.vapt.severities import NONE_WORDS

# A severity value that rates nothing: "Nil", "None", "-", "N/A", "Not rated".
_NO_SEVERITY_VALUE_RE = re.compile(r"(?i)^(?:-+|n/?a|none|nil|null|not\s+rated|tbd)$")

ACCEPTED_EXTS = (".docx", ".pdf", ".pptx", ".html", ".htm", ".xlsx", ".xls", ".csv")
ACCEPTED_TEXT = "a Word (.docx), PDF, PowerPoint (.pptx), web page (.html), Excel (.xlsx / .xls) or CSV file"
MAX_BYTES = 25 * 1024 * 1024
MAX_FINDINGS = 500
MAX_SHOTS_PER_FINDING = 30          # what a finding card keeps (api: snapshot upload)
MAX_PDF_PAGES = 300

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
_CWE_RE = re.compile(r"CWE[\s-]*(\d{1,4})\b", re.I)
_VECTOR_RE = re.compile(r"(?:CVSS:\d\.\d/)?AV:[NALP](?:/[A-Z]{1,3}:[A-Z])+")
_BARE_SEVERITY_RE = re.compile(r"(?i)^(?:critical|high|medium|moderate|low|info(?:rmational)?)$")
_TOTAL_RE = re.compile(r"(?i)^(?:overall(?:\s+(?:score|risk|rating|severity))?|total|grand\s+total|sub-?total)\s*[:.]?$")
# The report's own numbering before a finding's name: "3.1 ", "1. ", "12) ",
# "Finding 1: ", "Vulnerability #2 - " (the reports number findings themselves).
_NUMBERING_RE = re.compile(
    r"^\s*(?:(?:finding|vulnerability|vuln|observation|issue)\s*(?:no\.?|#)?\s*\d{1,3}\s*[:.)\-–—]\s*"
    r"|\d{1,3}(?:\.\d{1,3})*[.)]?\s+(?=\S))", re.I)
# A numbered finding's name: "1. SQL Injection", "Finding 3: ...", "Vulnerability #2 - ...".
_NUMBERED_TITLE_RE = re.compile(r"(?i)^\s*(?:\d{1,3}(?:\.\d{1,3})*[.)]?\s+\S|(?:finding|vulnerability|observation|issue)\s*#?\s*\d{1,3}\b)")
# A caption under (or over) a screenshot: "Figure 3: ...", "Figure 2.1 - ...".
_CAPTION_RE = re.compile(r"^\s*(?:fig(?:ure)?\.?|screen\s*shot|snapshot|image|exhibit)\s*(?:\d+(?:\.\d+)*)?\s*[:.\-–—)]", re.I)
# A heading that carries the finding's severity: "4.2 Stored XSS (High)",
# "SQL Injection - Critical", "Weak ciphers [Medium Risk]".
_TITLE_WITH_SEVERITY_RE = re.compile(
    r"^(?P<title>.{3,200}?)(?:\s*[\[(]\s*|\s[-–—]\s+|\s*[:|]\s+)(?P<sev>critical|high|medium|moderate|low|informational|info)"
    r"(?:\s+(?:risk|severity))?\s*[\])]?\s*$", re.I)
# A section after the findings that ends the last one ("Conclusion", "Appendix").
_END_SECTION_RE = re.compile(
    r"(?i)^\s*(?:\d{1,2}(?:\.\d{1,2})*[.)]?\s+)?(?:conclusions?|appendix|appendices|annexures?|annex|disclaimer|"
    r"glossary|tools?\s+used|testing\s+tools|methodology|about\s+us|contact\s+us|sign[\s-]*off)\b")
# A heading above the findings, not one finding's name.
_GENERIC_HEAD_RE = re.compile(
    r"(?i)^(?:\d{1,2}(?:\.\d{1,2})*[.)]?\s+)?(?:detailed\s+|technical\s+|summary\s+of\s+(?:the\s+)?|list\s+of\s+)?"
    r"(?:findings?|observations?|vulnerabilit(?:y|ies)|issues?)"
    r"(?:\s+(?:details?|summary|information|description|identified|found|observed|and\s+recommendations?))?\s*:?$")
_EMPTY_ALT_RE = re.compile(r"automatically generated|^\s*(?:image|picture|screenshot)\s*\d*\s*$|\.(?:png|jpe?g|gif|bmp)$", re.I)
# A label in a report's own words, as opposed to a header line of pasted tool
# output ("Host:", "Server:", "Status:", "Solution:").
_STRONG_LABEL_RE = re.compile(
    r"affected|vulnerable|impacted|proof|steps to|reproduc|cvss|recommend|remediat|mitigat|descri|impact|referenc|"
    r"severity|risk rating|risk level|\bcves?\b|\bcwes?\b|vulnerabilit|finding|observation|final status|countermeasure|"
    r"evidence|\bpoc\b")
_MONO_FONTS = ("consolas", "courier", "mono", "lucida console", "menlo", "monaco")
# A finding's status as a report states it.
_STATUS_VALUE_RE = re.compile(
    r"(?i)^\W*(?:open|closed?|fixed|not\s*fixed|remediated|resolved|mitigated|pending|accepted|risk\s*accepted|"
    r"in\s*progress|re-?opened|partially\s*(?:fixed|remediated)|false\s*positive|not\s*applicable)\W*$")


# ── text ────────────────────────────────────────────────────────────────────

def clean_text(value):
    """The text as written, with Windows line ends and trailing spaces
    tidied and runs of blank lines kept to one."""
    t = str(value if value is not None else "").replace("\r\n", "\n").replace("\r", "\n").replace(" ", " ")
    t = "\n".join(line.rstrip() for line in t.split("\n"))
    return re.sub(r"\n{3,}", "\n\n", t).strip()


def one_line(value):
    return " ".join(str(value or "").split())


def caption_text(text):
    """A caption without the report's own figure number: the card and the
    reports number a finding's screenshots themselves."""
    m = _CAPTION_RE.match(text or "")
    return ((text[m.end():].strip() or text.strip()) if m else str(text or "").strip())[:500]


# ── labels ──────────────────────────────────────────────────────────────────

def label_key(text):
    """A label as compared: lower case, bracketed notes and numbering off --
    "Status (Open/Close):" and "2.1 Description" are "status" and "description"."""
    t = str(text or "").replace(" ", " ").strip().lower()
    t = re.sub(r"\([^)]*\)", " ", t)
    t = re.sub(r"^[\s\d.)(\-–—•*#]+(?=[a-z])", "", t)
    t = re.sub(r"\s*/\s*", " / ", t)
    t = re.sub(r"[\s:*#\-–—.]+$", "", t)
    return re.sub(r"\s+", " ", t).strip()


_KINDS = (
    ("num", r"(?:s|sr|sl|serial)\.?\s*(?:no|num|number)?\.?|no|#|id|(?:finding|vulnerability|vuln|observation|issue)"
            r"\s*(?:no|id|#|ref)\.?|ref(?:erence)?\s*(?:no|id)\.?"),
    ("vector", r"(?:cvss\s*(?:v?\d(?:\.\d)?\s*)?(?:base\s*)?)?vector(?:\s*string)?|cvss\s*(?:v?\d(?:\.\d)?\s*)?string"),
    ("score", r"cvss(?:\s*v?\d(?:\.\d)?)?(?:\s*base)?(?:\s*score)?|(?:cvss\s*|base\s*)?score|cvss\s*rating"),
    ("severity", r"severity(?:\s*(?:rating|level))?|risk(?:\s*(?:rating|level|severity|category|ranking))?|"
                 r"criticality|threat\s*level|(?:impact|risk)\s*rating|rating"),
    ("title", r"vulnerabilit(?:y|ies)(?:\s*(?:name|title))?|(?:finding|issue|observation)s?\s*(?:name|title)|findings?|"
              r"issues?|title|name|weakness(?:es)?|vulnerability\s*/\s*(?:finding|issue|observation)|"
              r"(?:vulnerability|finding)\s*identified"),
    ("observation", r"observations?"),
    ("target", r"(?:affected|vulnerable|impacted)\s*(?:urls?|hosts?|host\s*names?|ips?|ip\s*address(?:es)?|assets?|"
               r"systems?|endpoints?|applications?|components?|resources?|servers?|instances?|locations?|domains?|"
               r"uris?|targets?|areas?|items?|pages?|modules?|ip\s*/\s*urls?(?:\s*/\s*applications?)?(?:\s*etc)?|"
               r"urls?\s*/\s*ips?|hosts?\s*/\s*urls?|urls?\s*/\s*hosts?)|urls?|hosts?|host\s*names?|ips?|"
               r"ip\s*address(?:es)?|assets?|endpoints?|targets?|uris?|domains?|locations?|instances?|servers?|"
               r"(?:ip|host)s?\s*/\s*urls?|urls?\s*/\s*(?:ip|host)s?|application\s*urls?|web\s*urls?|asset\s*names?"),
    ("port", r"ports?(?:\s*/\s*protocol)?|port\s*number"),
    ("refs", r"cves?|cwes?|cve\s*/\s*cwe|cwe\s*/\s*cve|(?:cve|cwe)\s*ids?|(?:cve\s*/\s*cwe|cwe\s*/\s*cve)\s*ids?|"
             r"reference\s*ids?"),
    ("references", r"references?|refs?|external\s*references?|links?|further\s*reading"),
    ("description", r"(?:vulnerability|issue|finding|observation|technical)?\s*(?:description|details?|summary|"
                    r"synopsis|overview)|description\s*of\s*(?:the\s*)?(?:vulnerability|finding|issue|observation)"),
    ("poc", r"proof(?:\s*of\s*(?:concept|vulnerability|exploit))?|pocs?|steps(?:\s*to\s*(?:reproduce|replicate))?|"
            r"reproduction(?:\s*steps)?|evidences?|exploit(?:ation)?(?:\s*(?:steps|details))?|validation(?:\s*steps)?|"
            r"request\s*/\s*response|test(?:ing)?\s*steps|screenshots?|proof\s*of\s*concept\s*/\s*evidence|"
            r"poc\s*/\s*evidence|evidence\s*/\s*poc"),
    ("recommendation", r"recommendations?|remediations?(?:\s*steps)?|mitigations?|solutions?|fix(?:es)?|"
                       r"suggested\s*(?:fix|remediation|action)s?|countermeasures?|suggestions?|corrective\s*actions?|"
                       r"recommended\s*(?:fix|action|solution|remediation)s?"),
    ("status", r"(?:final|current|remediation|closure)?\s*status|state|open\s*/\s*clos(?:e|ed)|"
               r"(?:open|closed)\s*/\s*(?:open|closed)"),
    ("impact", r"(?:business|technical|security)?\s*impact"),
)
_KIND_RES = [(kind, re.compile(r"^(?:" + pattern + r")$")) for kind, pattern in _KINDS]


def kind_of(label):
    """The field a label names ("title", "severity", "poc", ...) or None."""
    key = label_key(label)
    if not key or len(key) > 60:
        return None
    for kind, rx in _KIND_RES:
        if rx.match(key):
            return kind
    return None


# A paragraph that is a label and its value: "Severity: High",
# "Affected URL - https://...", or a label alone ("Proof of Concept:").
_LABEL_LINE_RE = re.compile(r"^\s*(?P<label>[A-Za-z][A-Za-z0-9 ./&()\-]{0,48}?)\s*(?::|\s[-–—]\s|\t)\s*(?P<value>.*)$", re.S)


def label_line(text):
    """(label, value) when a paragraph is one of a finding's labelled lines,
    else None. Only a label naming one of a finding's fields counts: "Note:"
    begins an ordinary sentence."""
    t = str(text or "").strip()
    if not t:
        return None
    if len(t) <= 60 and kind_of(t):
        return t, ""                                  # "Proof of Concept" on its own
    m = _LABEL_LINE_RE.match(t)
    if m and kind_of(m.group("label")):
        return m.group("label").strip(), m.group("value").strip()
    return None


# ── values ──────────────────────────────────────────────────────────────────

_SEVERITY_WORDS = {"critical": "CRITICAL", "high": "HIGH", "important": "HIGH", "medium": "MEDIUM",
                   "moderate": "MEDIUM", "low": "LOW", "informational": "INFO", "info": "INFO"}
_SEV_START_RE = re.compile(r"^\W*(critical|high|important|medium|moderate|low|informational|info)\b", re.I)
_SEV_ANYWHERE_RE = re.compile(r"\b(critical|high|medium|low)\b", re.I)


def score_in(text):
    """A CVSS score written in `text` -- "7.5", "CVSS: 9.8", "CVSS 3.1: 7.5",
    "High (7.5)" -- or None. A version number ("v3.1", the "3.1" of
    "CVSS 3.1: 7.5") is not a score."""
    t = _VECTOR_RE.sub(" ", str(text or ""))
    t = re.sub(r"(?i)\bv\d(?:\.\d)?\b", " ", t)
    t = re.sub(r"(?i)\bcvss\s*[23](?:\.\d)?\b(?=\D*\d)", "cvss ", t)
    m = re.search(r"(?<![\w.])(10(?:\.0+)?|\d(?:\.\d+)?)(?![\w.])", t)
    if not m:
        return None
    v = round(float(m.group(1)), 1)
    return v if 0.0 <= v <= 10.0 else None


def vector_in(text):
    m = _VECTOR_RE.search(str(text or ""))
    return m.group(0) if m else ""


def read_severity(text):
    """(SEVERITY, score or None) when `text` states a severity -- "High",
    "High (CVSS 7.5)", "3 - High", "P1 - Critical" -- else (None, None). The
    level must open a short value: "an attacker with high privileges" is not
    one."""
    t = one_line(text)
    if not t or len(t) > 60:
        return None, None
    t = re.sub(r"^(?:p\d|\d{1,2})\s*[-–:.)]?\s+", "", t, flags=re.I)
    m = _SEV_START_RE.match(t)
    if not m:
        return None, None
    return _SEVERITY_WORDS[m.group(1).lower()], score_in(t[m.end():])


def severity_of_score(score):
    """CVSS v3's own bands: 9.0+ Critical, 7.0+ High, 4.0+ Medium, 0.1+ Low."""
    if score is None:
        return None
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "INFO"


_NOT_A_VULNERABILITY_RE = re.compile(
    r"(?i)^\W*(?:false[\s-]*positive|not\s*applicable|n/?a|compliant|pass(?:ed)?|not\s*a\s*vulnerability)\W*$")


def read_status(text):
    """"Open", "Closed", or "skip" for a row the report itself says is not a
    vulnerability (false positive, not applicable)."""
    t = one_line(text)
    if not t:
        return "Open"
    if _NOT_A_VULNERABILITY_RE.match(t):
        return "skip"
    if _CLOSED_RE.search(t) and not _OPEN_RE.search(t):
        return "Closed"
    return "Open"


def _with_port(target, port):
    """The report's host with its port, when the port is in a column of its
    own: "10.0.0.5" and 443 are "10.0.0.5:443"; a URL takes it after its host.
    A port that is not a number, or several hosts, keep it as its own detail."""
    port = one_line(port)
    if not port:
        return target, ""
    m_port = re.fullmatch(r"(\d{1,5})(?:\s*/\s*(?:tcp|udp))?", port, re.I)
    if not m_port or not target or "," in target or "\n" in target:
        return target, port
    num = m_port.group(1)
    m = re.match(r"^([a-z][a-z0-9+.-]*://)([^/:?#\s]+)(:\d+)?(.*)$", target, re.I)
    if m:
        return (target if m.group(3) else f"{m.group(1)}{m.group(2)}:{num}{m.group(4)}"), ""
    if re.search(r":\d{1,5}$", target):
        return target, ""
    return f"{target}:{num}", ""


def _norm_title(t):
    t = _NUMBERING_RE.sub("", one_line(t)).lower()
    m = _TITLE_WITH_SEVERITY_RE.match(t)
    if m:
        t = m.group("title")
    return re.sub(r"[^a-z0-9]+", " ", t).strip()


def image_hash(data):
    return hashlib.sha1(data).hexdigest()


# ── one finding, as read ────────────────────────────────────────────────────

_TEXT_KINDS = ("description", "poc", "recommendation", "references", None)


class Draft:
    """A finding being read, field by field, in the report's own words."""

    def __init__(self, origin=""):
        self.origin = origin
        self.title = ""
        self.severity = None
        self.severity_text = ""
        self.score = None
        self.vector = ""
        self.targets = []
        self.port = ""
        self.refs = []
        self.description = []
        self.poc = []
        self.recommendation = []
        self.status_text = ""
        self.extra = []                  # [label as written, text]
        self.images = []                 # {"data", "ext", "description", "hash"}
        self.pairs = []                  # a finding table's rows
        self.cut, self.head = 2, None    # the heading level that ends it (_ends_findings)
        self._filled = set()
        self._last = None                # (kind, label) the next unlabelled line carries on

    def field(self, label, value, kind=None):
        """A labelled value -- or a label alone, its value on the lines after it."""
        kind = kind or kind_of(label)
        shown = one_line(label).strip(" :-–—")
        self._last = (kind, shown)
        value = clean_text(value)
        if value:
            self._put(kind, shown, value, more=False)

    def more(self, value):
        """A line with no label of its own: it carries on the field above it."""
        value = clean_text(value)
        if not value:
            return
        kind, shown = self._last if self._last else ("description", "")
        self._put(kind, shown, value, more=True)

    def in_text(self):
        """Whether the line being read is inside a description, proof of concept
        or recommendation that has begun."""
        if self._last is None or self._last[0] not in _TEXT_KINDS:
            return False
        kind = self._last[0]
        if kind is None:
            return bool(self.extra)
        return bool({"description": self.description, "poc": self.poc,
                     "recommendation": self.recommendation, "references": self.refs}[kind])

    def accepts(self, label, value="", block=None):
        """Whether a labelled line starts a new field here, or is a line of the
        text it is in (see the module's note)."""
        if not self.in_text():
            return True
        kind = kind_of(label)
        if kind in self._filled:
            return False
        if _STRONG_LABEL_RE.search(label_key(label)):
            return True
        if kind == "status" and _STATUS_VALUE_RE.match(value or ""):
            return True                                    # "Status: Closed", not "Status: 302 Found"
        block = block or {}
        return bool(block.get("lead_bold") or block.get("level") or block.get("head"))

    @staticmethod
    def _add(items, value, more):
        if more and items:
            items[-1] = items[-1] + "\n" + value
        else:
            items.append(value)

    def _put(self, kind, label, value, more):
        if kind == "num":
            return
        if kind == "observation":
            kind = "title" if (not self.title and len(one_line(value)) <= 200) else "description"
        if kind == "title":
            if not self.title:
                self.title = one_line(value)
                self._filled.add("title")
                self._last = ("description", "")
                return
            if _norm_title(value) == _norm_title(self.title):
                return                                     # the name again (the table's own row)
            kind = "description" if more else None
        if kind == "severity":
            sev, sc = read_severity(value)
            if not sev and _NO_SEVERITY_VALUE_RE.match(one_line(value)):
                # "Severity: Nil" / "None" / "-": the report rates nothing (finish()).
                self.severity_none = one_line(value)
                self._filled.add("severity")
                self._last = ("description", "")
                return
            if sev:
                if self.severity is None:
                    self.severity, self.severity_text = sev, one_line(value)
                if sc is not None and self.score is None:
                    self.score = sc
                self._filled.add("severity")
                # A severity is whole on its line. The paragraph after
                # "Severity: High" is the description -- carried on as the
                # severity's, it came out "Severity: The q parameter of ...".
                self._last = ("description", "")
                return
            kind = None
        if kind == "impact":
            sev, _sc = read_severity(value)
            if sev and self.severity is None and _BARE_SEVERITY_RE.match(one_line(value)):
                self.severity, self.severity_text = sev, one_line(value)
                self._filled.add("severity")
                return
            self._filled.add("impact")
            kind = None
        if kind == "score":
            sc, vec = score_in(value), vector_in(value)
            if sc is not None or vec:
                if sc is not None and self.score is None:
                    self.score = sc
                if vec and not self.vector:
                    self.vector = vec
                m = _SEV_ANYWHERE_RE.search(value)          # "7.5 (High)"
                if m and self.severity is None and len(one_line(value)) <= 40:
                    self.severity, self.severity_text = _SEVERITY_WORDS[m.group(1).lower()], one_line(value)
                self._filled.add("score")
                return
            kind = None
        if kind == "vector":
            vec = vector_in(value)
            if vec:
                self.vector = self.vector or vec
                self._filled.add("vector")
                return
            kind = None
        if kind == "target":
            for part in re.split(r"\n+", value):
                part = part.strip().strip(",;").strip()
                if part and part not in self.targets:
                    self.targets.append(part)
            self._filled.add("target")
            return
        if kind == "port":
            self.port = one_line(value)
            self._filled.add("port")
            return
        if kind == "refs":
            self.refs.append(value)
            self._filled.add("refs")
            return
        if kind == "references":
            self.refs.append(value)
            self._filled.add("references")
            self._add_extra(label or "References", value, more)
            return
        if kind == "status":
            self.status_text = (self.status_text + " " + value).strip() if more else value
            self._filled.add("status")
            return
        if kind in ("description", "poc", "recommendation"):
            self._add({"description": self.description, "poc": self.poc,
                       "recommendation": self.recommendation}[kind], value, more)
            self._filled.add(kind)
            return
        self._add_extra(label, value, more)

    def _add_extra(self, label, value, more):
        if more and self.extra and self.extra[-1][0] == label:
            self.extra[-1][1] = self.extra[-1][1] + "\n" + value
        elif label:
            self.extra.append([label, value])
        else:
            self._add(self.description, value, more)
            self._filled.add("description")

    def add_image(self, data, description=""):
        from src.backend.vapt import snapshots as _snap
        conv = _snap.as_png_or_jpeg(data)
        if not conv:
            return
        img, ext, (w, h) = conv
        if w < _snap.MIN_WIDTH or h < _snap.MIN_HEIGHT or len(self.images) >= MAX_SHOTS_PER_FINDING:
            return
        digest = image_hash(img)
        if any(i["hash"] == digest for i in self.images):
            return
        self.images.append({"data": img, "ext": ext, "description": str(description or "")[:500], "hash": digest})

    def absorb(self, other):
        """A summary-table row's facts the detailed table or section did not state."""
        if self.severity is None:
            self.severity, self.severity_text = other.severity, other.severity_text
        if self.score is None:
            self.score = other.score
        self.vector = self.vector or other.vector
        if not self.targets:
            self.targets = list(other.targets)
        self.port = self.port or other.port
        self.refs = self.refs + [r for r in other.refs if r not in self.refs]
        if not self.description:
            self.description = list(other.description)
        if not self.poc:
            self.poc = list(other.poc)
        if not self.recommendation:
            self.recommendation = list(other.recommendation)
        self.status_text = self.status_text or other.status_text
        have = {label for label, _ in self.extra}
        self.extra += [[label, text] for label, text in other.extra if label not in have]

    def finish(self):
        """(finding dict, None), or (None, why it was not read -- None when the
        row was never a finding: a severity count, a total)."""
        title = _NUMBERING_RE.sub("", one_line(self.title)).strip(" :-–—")
        m = _TITLE_WITH_SEVERITY_RE.match(title)
        severity, severity_text = self.severity, self.severity_text
        # No severity stated, only a score: its band, set by the tool ("Others").
        severity_source = ""
        if severity is None and self.score is not None:
            severity, severity_text = severity_of_score(self.score), f"CVSS {self.score:.1f}"
            from src.backend.vapt.severities import from_cvss
            severity_source = from_cvss(self.score)
        if m and severity and read_severity(m.group("sev"))[0] == severity:
            title = m.group("title").strip(" :-–—")          # "SQL Injection (High)": the level is its own field
        if not title or _BARE_SEVERITY_RE.match(title) or _TOTAL_RE.match(title):
            return None, None
        if len(title) < 3:
            return None, f"{self.origin}: no vulnerability name"
        none = getattr(self, "severity_none", None)
        if severity is None and none is None and not getattr(self, "severity_blank", False):
            return None, f"'{title[:80]}' ({self.origin}): no severity or CVSS score stated -- not read"
        if severity is None:
            # Its severity field or column says nothing ("Nil", "None", "-",
            # empty): read all the same, Informational, under Others for the
            # auditor to set (the owner's rule, 2026-10-28). Text with no
            # severity field at all is still not a finding: read so, a line
            # of prose ("The tester confirmed each finding by hand.") was one.
            from src.backend.vapt.severities import NO_SEVERITY, none_given
            severity, severity_text = "INFO", none or "Not stated"
            severity_source = none_given(none) if (none or "").lower() in NONE_WORDS else NO_SEVERITY
        status = read_status(self.status_text)
        if status == "skip":
            return None, f"'{title[:80]}' ({self.origin}): marked '{one_line(self.status_text)}' in the report -- not read"
        target, port_left = _with_port(", ".join(self.targets), self.port)
        extra = list(self.extra) + ([["Port", port_left]] if port_left else [])
        refs = []
        for text in self.refs + [title]:
            refs += [c.upper() for c in _CVE_RE.findall(text)]
            refs += ["CWE-" + n for n in _CWE_RE.findall(text)]
        description = "\n\n".join(d for d in self.description if d)
        tail = "\n\n".join(f"{label}: {text}" for label, text in extra if text)
        if tail:
            description = (description + "\n\n" + tail) if description else tail
        return {
            "title": title[:300],
            "severity": severity,
            "severity_text": severity_text,
            "severity_source": severity_source,
            "score": self.score,
            "vector": self.vector,
            "target": target,
            "refs": list(dict.fromkeys(refs)),
            "description": description,
            "poc": "\n\n".join(p for p in self.poc if p),
            "recommendation": "\n\n".join(r for r in self.recommendation if r),
            "status": status,
            "status_text": one_line(self.status_text),
            "images": self.images,
            "origin": self.origin,
        }, None


# ── layout 1: a findings table ──────────────────────────────────────────────

def table_header(rows):
    """(header row index, cell kinds) of a findings table -- a row within the
    table's first fifteen that names a vulnerability column and a severity
    column -- or None."""
    for h, row in enumerate(rows[:15]):
        kinds = [kind_of(c) for c in row]
        if "severity" in kinds and ({"title", "observation"} & set(kinds)):
            return h, kinds
    return None


def read_findings_table(rows, origin):
    """[Draft] from a findings table, or None when the table has no header
    naming a vulnerability and a severity column."""
    found = table_header(rows)
    if found is None:
        return None
    h, kinds = found
    header = [one_line(c) for c in rows[h]]
    title_col = kinds.index("title") if "title" in kinds else kinds.index("observation")
    drafts = []
    for r, cells in enumerate(rows[h + 1:], start=h + 2):
        if not any(clean_text(c) for c in cells):
            continue
        if [kind_of(c) for c in cells] == kinds:
            continue                                   # the header again, on the next page
        d = Draft(origin=f"{origin}, row {r}")
        sev_col = kinds.index("severity")
        # The row's severity cell left empty: the report rates nothing (finish()).
        d.severity_blank = sev_col < len(cells) and not clean_text(cells[sev_col])
        for i, value in enumerate(cells[:len(header)]):
            if i == title_col:
                d.field(header[i], value, kind="title")
            elif kinds[i] == "observation":
                d.field(header[i], value, kind="description")
            else:
                d.field(header[i], value, kind=kinds[i])
        drafts.append(d)
    return drafts


# ── layout 2: a table per finding ───────────────────────────────────────────

def label_pairs(rows):
    """[(label, value)] of a label table -- each row "label | value", or
    "label | value | label | value" -- or None when it is not one. A row of
    one cell (merged across the table) is ("", text), or (label, "") when the
    cell is a label whose value is in the rows below."""
    pairs, labelled = [], 0
    for row in rows:
        cells = []
        for c in row:
            c = clean_text(c)
            if c and cells and c == cells[-1]:
                continue                               # a merged cell repeats per column
            cells.append(c)
        while cells and not cells[-1]:
            cells.pop()
        while cells and not cells[0] and len(cells) > 2:
            cells.pop(0)
        if not cells:
            continue
        if len(cells) == 1:
            only = cells[0]
            if len(only) <= 60 and "\n" not in only and kind_of(only):
                pairs.append((only, ""))
                labelled += 1
            else:
                pairs.append(("", only))
            continue
        if len(cells) % 2:
            if kind_of(cells[0]) and not cells[1]:
                cells = [cells[0]] + cells[2:]
            else:
                return None
        for i in range(0, len(cells), 2):
            label, value = cells[i], cells[i + 1]
            if label and kind_of(label):
                labelled += 1
            elif label and i > 0:
                return None                            # "a | b | c | d" that is not label / value
            pairs.append((label, value))
    return pairs if labelled >= 2 or (labelled == 1 and len(pairs) <= 2) else None


def _pairs_state(pairs):
    """(has a readable severity or CVSS score, the name it gives or "")."""
    sev, title = False, ""
    for label, value in pairs:
        kind = kind_of(label) if label else None
        if ((kind == "severity" and (read_severity(value)[0] or _NO_SEVERITY_VALUE_RE.match(one_line(value))))
                or (kind == "score" and score_in(value) is not None)):
            sev = True
        elif kind in ("title", "observation") and not title and value and len(one_line(value)) <= 200:
            title = one_line(value)
    return sev, title


# ── a document as blocks ────────────────────────────────────────────────────
# Each block: {"type": "p", "text", "level" (Word heading level), "head" (a PDF
#              line's heading size), "lead_bold", "mono", "images"}
#             {"type": "t", "rows" (cells' text), "images"}
# Images: [(bytes, alt text, caption)], in reading order.

def _docx_blocks(data):
    import docx
    from docx.oxml.ns import qn
    from docx.table import Table
    from docx.text.paragraph import Paragraph
    doc = docx.Document(io.BytesIO(data))
    rels = doc.part.related_parts

    def images_in(el):
        out = []
        props = list(el.iter(qn("wp:docPr")))
        for k, blip in enumerate(el.iter(qn("a:blip"))):
            part = rels.get(blip.get(qn("r:embed")))
            if part is not None and getattr(part, "blob", None):
                alt = (props[k].get("descr") or props[k].get("title") or "").strip() if k < len(props) else ""
                out.append((part.blob, alt, ""))
        for im in el.iter("{urn:schemas-microsoft-com:vml}imagedata"):
            part = rels.get(im.get(qn("r:id")))
            if part is not None and getattr(part, "blob", None):
                out.append((part.blob, "", ""))
        return out

    def level_of(p):
        try:
            name = (p.style.name or "") if p.style is not None else ""
        except Exception:
            name = ""
        m = re.match(r"(?i)heading\s*(\d)", name)
        if m:
            return int(m.group(1))
        if name.lower() == "title":
            return 1
        ppr = p._p.pPr
        lvl = ppr.find(qn("w:outlineLvl")) if ppr is not None else None
        if lvl is not None:
            try:
                return int(lvl.get(qn("w:val"))) + 1
            except (TypeError, ValueError):
                return None
        return None

    def run_flags(p):
        """(the paragraph opens in bold, it is set in a code font)."""
        lead_bold, fonts = None, []
        for run in p.runs:
            if not (run.text or "").strip():
                continue
            if lead_bold is None:
                b = run.bold
                if b is None:
                    try:
                        b = bool(run.style is not None and run.style.font.bold) or bool(
                            p.style is not None and p.style.font.bold)
                    except Exception:
                        b = False
                lead_bold = bool(b)
            fonts.append(str(run.font.name or "").lower())
        try:
            style = (p.style.name or "").lower() if p.style is not None else ""
            style_font = str(p.style.font.name or "").lower() if p.style is not None else ""
        except Exception:
            style, style_font = "", ""
        mono = ("code" in style or "preformatted" in style
                or any(f in style_font for f in _MONO_FONTS)
                or (fonts and all(any(m in f for m in _MONO_FONTS) for f in fonts if f) and any(fonts)))
        return bool(lead_bold), bool(mono)

    def cell_content(tc, images):
        """A cell's text -- its paragraphs and any table inside it, in order --
        with its pictures (and their captions) put in `images`."""
        parts = []
        children = [c for c in tc.iterchildren() if c.tag.rsplit("}", 1)[-1] in ("p", "tbl")]
        k = 0
        while k < len(children):
            child = children[k]
            if child.tag.rsplit("}", 1)[-1] == "p":
                text = Paragraph(child, doc).text
                pics = images_in(child)
                if pics:
                    caption = ""
                    nxt = children[k + 1] if k + 1 < len(children) else None
                    if _CAPTION_RE.match(text or ""):
                        caption, text = text, ""
                    elif nxt is not None and nxt.tag.rsplit("}", 1)[-1] == "p" \
                            and _CAPTION_RE.match(Paragraph(nxt, doc).text or ""):
                        caption = Paragraph(nxt, doc).text
                        k += 1
                    elif parts and _CAPTION_RE.match(parts[-1]):
                        caption = parts.pop()
                    images += [(blob, alt, caption_text(caption) if caption else "") for blob, alt, _c in pics]
                if text and text.strip():
                    parts.append(text)
                elif not pics:
                    parts.append("")           # a blank line kept: it parts a request from its response
            else:
                for row in Table(child, doc).rows:
                    seen, cells = set(), []
                    for cell in row.cells:
                        if id(cell._tc) not in seen:
                            seen.add(id(cell._tc))
                            cells.append(cell_content(cell._tc, images))
                    parts.append(" | ".join(c for c in cells if c))
            k += 1
        return clean_text("\n".join(parts))

    blocks = []

    def walk(parent):
        for child in parent.iterchildren():
            tag = child.tag.rsplit("}", 1)[-1]
            if tag == "p":
                p = Paragraph(child, doc)
                lead_bold, mono = run_flags(p)
                blocks.append({"type": "p", "text": clean_text(p.text), "level": level_of(p),
                               "lead_bold": lead_bold, "mono": mono, "images": images_in(child)})
            elif tag == "tbl":
                rows, images = [], []
                for row in Table(child, doc).rows:
                    cells, seen = [], set()
                    for cell in row.cells:
                        if id(cell._tc) in seen:
                            continue
                        seen.add(id(cell._tc))
                        cells.append(cell_content(cell._tc, images))
                    rows.append(cells)
                blocks.append({"type": "t", "rows": rows, "images": images})
            elif tag in ("sdt", "sdtContent", "customXml"):
                walk(child)

    walk(doc.element.body)
    return blocks


def _pdf_blocks(data):
    """The PDF's text lines, ruled tables and pictures, page by page, top to
    bottom; a line's heading size is read from its font."""
    import pdfplumber
    from src.backend.shared.file_reader import pdf_aligned_page_tables, pdf_page_pictures
    pages, sizes, aligned_cols = [], [], None
    with pdfplumber.open(io.BytesIO(data)) as pdf:
        for pno, page in enumerate(pdf.pages, 1):
            if pno > MAX_PDF_PAGES:
                break
            entries, boxes = [], []
            try:
                tables = page.find_tables()
            except Exception:
                tables = []
            for t in tables:
                try:
                    rows = [[c if c is not None else "" for c in r] for r in (t.extract() or [])]
                except Exception:
                    continue
                if rows:
                    boxes.append(t.bbox)
                    entries.append((float(t.bbox[1]), 0, {"type": "t", "rows": rows, "images": [], "page": pno}))
            # A findings table set out in columns with no lines, read by its
            # header's columns (file_reader.pdf_aligned_page_tables).
            try:
                aligned, aligned_cols = pdf_aligned_page_tables(page, aligned_cols)
            except Exception:
                aligned, aligned_cols = [], None
            for top, bottom, rows in aligned:
                boxes.append((0, top - 1, float(page.width), bottom + 1))
                entries.append((float(top), 0, {"type": "t", "rows": rows, "images": [], "page": pno}))
            try:
                lines = page.extract_text_lines(return_chars=True)
            except Exception:
                lines = []
            for ln in lines:
                text = clean_text(ln.get("text"))
                if not text:
                    continue
                mid = (float(ln.get("top") or 0) + float(ln.get("bottom") or 0)) / 2
                x_mid = (float(ln.get("x0") or 0) + float(ln.get("x1") or 0)) / 2
                if any(b[0] - 1 <= x_mid <= b[2] + 1 and b[1] - 1 <= mid <= b[3] + 1 for b in boxes):
                    continue                               # read with its table
                chars = [c for c in (ln.get("chars") or []) if str(c.get("text") or "").strip()]
                fonts = [str(c.get("fontname") or "").lower() for c in chars]
                size = sorted(float(c.get("size") or 0) for c in chars)[len(chars) // 2] if chars else 0.0
                bold = bool(fonts) and sum("bold" in f for f in fonts) >= 0.8 * len(fonts)
                lead_bold = bool(fonts) and all("bold" in f for f in fonts[:3])
                mono = bool(fonts) and sum(any(m in f for m in _MONO_FONTS) for f in fonts) >= 0.8 * len(fonts)
                sizes.append(size)
                top, bottom = float(ln.get("top") or 0), float(ln.get("bottom") or 0)
                margin = top < page.height * 0.08 or bottom > page.height * 0.92
                entries.append((top, 1, {"type": "p", "text": text, "level": None, "_size": size, "_bold": bold,
                                         "_margin": margin, "lead_bold": lead_bold, "mono": mono, "images": [],
                                         "page": pno}))
            pics = []
            for im in page.images or []:
                x0, top, x1, bottom = (im.get(k) for k in ("x0", "top", "x1", "bottom"))
                if None in (x0, top, x1, bottom) or (x1 - x0) < 40 or (bottom - top) < 30:
                    continue
                pics.append((max(0, x0), max(0, top), min(page.width, x1), min(page.height, bottom)))
            if pics:
                # The embedded picture at its own resolution, under PDFium's
                # lock (file_reader.pdf_page_pictures).
                for (x0, top, x1, bottom), png in zip(pics, pdf_page_pictures(page, pics, 150)):
                    # Placed by its top, so a picture inside a finding's table
                    # comes after the table, with that finding.
                    entries.append((float(top), 2, {"type": "p", "text": "", "level": None,
                                                    "images": [(png, "", "")], "page": pno}))
            entries.sort(key=lambda e: (e[0], e[1]))
            pages.append([e[2] for e in entries])
    body = sorted(sizes)[len(sizes) // 2] if sizes else 0.0
    # Running heads and feet: the same line in a page's top or bottom margin
    # on three pages or more -- or on both pages of a two-page report, whose
    # "Example Shop - Confidential" foot was read as the last line of the
    # proof of concept it followed. Not anywhere on the page: a finding's own
    # label ("Steps to Reproduce") is on every page that has a finding.
    seen = Counter()
    for blocks in pages:
        for t in {b["text"] for b in blocks if b["type"] == "p" and b["text"] and b.get("_margin")}:
            seen[t] += 1
    repeated = {t for t, n in seen.items() if n >= min(3, len(pages))} if len(pages) >= 2 else set()
    out = []
    for blocks in pages:
        for b in blocks:
            if b["type"] == "p":
                size, bold, margin = b.pop("_size", 0.0), b.pop("_bold", False), b.pop("_margin", False)
                if b["text"] and margin and (b["text"] in repeated or re.fullmatch(
                        r"(?i)(?:page\s*)?\d{1,4}(?:\s*(?:of|/)\s*\d{1,4})?", b["text"])):
                    if not b["images"]:
                        continue
                    b["text"] = ""
                # A line's size says it is a heading ("head"), not how deep: a
                # finding's own bold sub-heading ("Request") can be the size of
                # its name, so only a larger heading ends a finding
                # (_ends_findings). Word's heading styles are "level".
                if body and b["text"] and len(b["text"]) <= 200:
                    if size >= body * 1.45:
                        b["head"] = 1
                    elif size >= body * 1.2:
                        b["head"] = 2
                    elif size >= body * 1.05 and bold:
                        b["head"] = 3
            out.append(b)
    return _join_split_tables(out)


def _starts_finding(rows):
    """A table of a finding's own labels that names it or rates it: the start
    of the next finding's table, not the rest of the one before."""
    pairs = label_pairs(rows)
    return pairs is not None and any(kind_of(l) in ("title", "observation", "severity") for l, _v in pairs if l)


def _join_split_tables(blocks):
    """A table the page break cut in two comes back as two: the part on the
    next page, with the same columns and nothing between but running heads,
    is joined to the first (its header row is not repeated, so read alone it
    was nothing)."""
    out = []
    for b in blocks:
        prev = out[-1] if out else None
        if (b["type"] == "t" and prev is not None and prev["type"] == "t"
                and b.get("page") and prev.get("page") and b["page"] == prev["page"] + 1
                and b["rows"] and prev["rows"]
                and len(b["rows"][0]) == len(prev["rows"][-1])
                and table_header(b["rows"]) is None and not _starts_finding(b["rows"])):
            rows = [list(r) for r in b["rows"]]
            # A row cut by the page break: its first cell is empty on the new page.
            if rows and not str(rows[0][0] or "").strip() and len(prev["rows"]) > 1:
                last = prev["rows"][-1]
                prev["rows"][-1] = [((a or "") + ("\n" if a and c else "") + (c or "")) for a, c in zip(last, rows[0])]
                rows = rows[1:]
            prev["rows"].extend(rows)
            prev["images"].extend(b["images"])
            prev["page"] = b["page"]
            continue
        out.append(b)
    return out


def _pptx_blocks(data):
    """A PowerPoint deck as the blocks a Word document gives: each slide's
    title a heading, then its text, tables and pictures, top to bottom (the
    slide's number is the "page")."""
    from pptx import Presentation
    from pptx.enum.shapes import MSO_SHAPE_TYPE
    prs = Presentation(io.BytesIO(data))
    blocks = []

    def shapes_of(group):
        for shape in group:
            if shape.shape_type == MSO_SHAPE_TYPE.GROUP:
                yield from shapes_of(shape.shapes)
            else:
                yield shape

    for sno, slide in enumerate(prs.slides, 1):
        title = slide.shapes.title
        order = sorted(shapes_of(slide.shapes),
                       key=lambda s: (title is None or s.shape_id != title.shape_id, int(s.top or 0), int(s.left or 0)))
        for shape in order:
            if title is not None and shape.shape_id == title.shape_id:
                text = one_line(shape.text_frame.text) if shape.has_text_frame else ""
                if text:
                    blocks.append({"type": "p", "text": text, "level": 1, "lead_bold": True, "mono": False,
                                   "images": [], "page": sno})
                continue
            if getattr(shape, "has_table", False) and shape.has_table:
                rows = [[clean_text(c.text) for c in r.cells] for r in shape.table.rows]
                blocks.append({"type": "t", "rows": rows, "images": [], "page": sno})
                continue
            if getattr(shape, "has_text_frame", False) and shape.has_text_frame:
                for para in shape.text_frame.paragraphs:
                    runs = [r for r in para.runs if (r.text or "").strip()]
                    text = clean_text("".join(r.text for r in para.runs))
                    if not text:
                        continue
                    fonts = [str(r.font.name or "").lower() for r in runs]
                    blocks.append({"type": "p", "text": text, "level": None,
                                   "lead_bold": bool(runs and runs[0].font.bold),
                                   "mono": bool(fonts) and all(any(m in f for m in _MONO_FONTS) for f in fonts),
                                   "images": [], "page": sno})
            try:
                blob = shape.image.blob
            except Exception:
                continue                               # not a picture
            alt = ""
            try:
                alt = (shape._element.xpath("./*[1]/p:cNvPr")[0].get("descr") or "").strip()
            except Exception:
                pass
            blocks.append({"type": "p", "text": "", "level": None, "lead_bold": False, "mono": False,
                           "images": [(blob, alt, "")], "page": sno})
    return blocks


# An HTML element that starts a paragraph of its own (its text is one block).
_HTML_BLOCK_TAGS = {"p", "div", "li", "dd", "dt", "blockquote", "section", "article", "header", "footer", "main",
                    "aside", "nav", "ul", "ol", "dl", "figure", "body", "html", "form", "fieldset", "details",
                    "summary", "center", "address"}


def _html_blocks(data):
    """An HTML report as the blocks a Word document gives: h1-h6 its headings,
    each paragraph, list item and pre block, its tables, and its pictures --
    those embedded in the page (data: URIs), each with its figure's caption."""
    import base64
    from bs4 import BeautifulSoup, Comment, NavigableString
    html = data.decode("utf-8", "replace") if isinstance(data, (bytes, bytearray)) else str(data or "")
    soup = BeautifulSoup(html, "html.parser")
    for el in soup(["script", "style", "head", "noscript", "template"]):
        el.decompose()
    blocks, buf, lead = [], [], {"bold": None}

    def flush():
        text = clean_text(re.sub(r"[ \t\f\v]+", " ", "".join(buf)).replace(" \n", "\n").replace("\n ", "\n"))
        if text:
            blocks.append({"type": "p", "text": text, "level": None, "lead_bold": bool(lead["bold"]),
                           "mono": False, "images": []})
        buf.clear()
        lead["bold"] = None

    def picture(img):
        m = re.match(r"data:image/[a-z+.-]+;base64,(.*)$", img.get("src") or "", re.I | re.S)
        if not m:
            return None                                # not in the page: nothing to read offline
        try:
            blob = base64.b64decode(re.sub(r"\s+", "", m.group(1)))
        except Exception:
            return None
        fig = img.find_parent("figure")
        cap = fig.find("figcaption") if fig else None
        caption = cap.get_text(" ", strip=True) if cap else ""
        return blob, (img.get("alt") or img.get("title") or "").strip(), \
            (caption_text(caption) if _CAPTION_RE.match(caption) else caption)

    def walk(node):
        for child in node.children:
            if isinstance(child, Comment):
                continue
            if isinstance(child, NavigableString):
                s = str(child)
                if s.strip():
                    if lead["bold"] is None:
                        lead["bold"] = child.parent is not None and child.parent.name in ("b", "strong")
                    buf.append(re.sub(r"\s+", " ", s))
                elif buf and s:
                    buf.append(" ")
                continue
            name = child.name
            if name in ("h1", "h2", "h3", "h4", "h5", "h6"):
                flush()
                text = one_line(child.get_text(" ", strip=True))
                if text:
                    blocks.append({"type": "p", "text": text, "level": int(name[1]), "lead_bold": True,
                                   "mono": False, "images": []})
            elif name == "table":
                flush()
                rows = [[clean_text(td.get_text("\n", strip=True)) for td in tr.find_all(["td", "th"], recursive=False)]
                        for tr in child.find_all("tr")]
                images = [p for p in (picture(img) for img in child.find_all("img")) if p]
                if any(any(r) for r in rows) or images:
                    blocks.append({"type": "t", "rows": [r for r in rows if any(r)], "images": images})
            elif name == "img":
                p = picture(child)
                if p:
                    flush()
                    blocks.append({"type": "p", "text": "", "level": None, "lead_bold": False, "mono": False,
                                   "images": [p]})
            elif name == "figcaption":
                continue                               # read with its picture
            elif name == "pre":
                flush()
                text = clean_text(child.get_text())
                if text:
                    blocks.append({"type": "p", "text": text, "level": None, "lead_bold": False, "mono": True,
                                   "images": []})
            elif name == "br":
                buf.append("\n")
            else:
                block = name in _HTML_BLOCK_TAGS
                if block:
                    flush()
                walk(child)
                if block:
                    flush()

    walk(soup)
    flush()
    return blocks


# ── reading a document's blocks ─────────────────────────────────────────────

def _caption_near(blocks, i):
    own = blocks[i].get("text") or ""
    if _CAPTION_RE.match(own):
        return caption_text(own)
    for j in (i + 1, i - 1):
        if 0 <= j < len(blocks) and blocks[j]["type"] == "p":
            text = blocks[j]["text"] or ""
            if _CAPTION_RE.match(text) and len(text) <= 300:
                return caption_text(text)
    return ""


def _is_heading(block):
    return bool(block.get("level") or block.get("head"))


def _is_title_candidate(block):
    text = block.get("text") or ""
    return (block["type"] == "p" and 3 <= len(text) <= 200 and "\n" not in text and not block.get("mono")
            and not label_line(text) and not _CAPTION_RE.match(text) and not _GENERIC_HEAD_RE.match(text)
            and not _END_SECTION_RE.match(text) and not _BARE_SEVERITY_RE.match(text))


def _ends_findings(block, cut_level, title_head=None):
    """A heading at or above the finding's own level, or a section that comes
    after the findings ("Conclusion"), ends the finding being read."""
    t = block.get("text") or ""
    if not t or label_line(t) or block.get("mono"):
        return False
    if block.get("level") and block["level"] <= cut_level:
        return True
    head = block.get("head")
    if head and ((title_head and head < title_head) or (not title_head and head == 1)):
        return True
    if len(t) <= 60 and _END_SECTION_RE.match(t):
        first = re.sub(r"^[\d.)\s]+", "", t)[:1]
        return _is_heading(block) or (first.isupper() and len(t) <= 40 and not t.endswith((".", ",", ";")))
    return False


def _alt_ok(alt):
    return bool(alt) and len(alt) >= 4 and not _EMPTY_ALT_RE.search(alt)


def _severity_follows(blocks, i):
    """Whether a "Severity: ..." (or CVSS score) line follows block i, with
    only other labelled lines between: block i is then a finding's name."""
    for j in range(i + 1, min(len(blocks), i + 8)):
        b = blocks[j]
        if b["type"] == "t":
            return False
        text = b.get("text") or ""
        if not text:
            continue
        ll = label_line(text) if not b.get("mono") else None
        if not ll:
            return False
        kind, value = kind_of(ll[0]), ll[1]
        if kind in ("severity", "score"):
            if not value and j + 1 < len(blocks) and blocks[j + 1]["type"] == "p":
                value = blocks[j + 1].get("text") or ""
            if (kind == "severity" and read_severity(value)[0]) or (kind == "score" and score_in(value) is not None):
                return True
    return False


def _section_start(blocks, i):
    """A Draft when block i begins a finding written as a section, else None."""
    b = blocks[i]
    text = b.get("text") or ""
    if b["type"] != "p" or not text or b.get("mono"):
        return None
    ll = label_line(text)
    if ll:
        # "Vulnerability: SQL Injection" over its "Severity:" line.
        if kind_of(ll[0]) in ("title", "observation") and ll[1] and len(ll[1]) <= 200 and _severity_follows(blocks, i):
            d = Draft(origin="a section per finding")
            d.field(ll[0], ll[1], kind="title")
            return d
        return None
    if not _is_title_candidate(b):
        return None
    if _severity_follows(blocks, i):
        d = Draft(origin="a section per finding")
        d.title = one_line(text)
        d._filled.add("title")
        m = _TITLE_WITH_SEVERITY_RE.match(_NUMBERING_RE.sub("", d.title))
        if m:
            # "SQL Injection (Critical)" over a "CVSS Score:" line: the heading's level.
            d.severity, d.severity_text = read_severity(m.group("sev"))[0], m.group("sev")
            d._filled.add("severity")
        return d
    m = _TITLE_WITH_SEVERITY_RE.match(text) if _is_heading(b) else None
    if m:
        nxt = next((x for x in blocks[i + 1:i + 4] if x["type"] == "t" or x.get("text")), None)
        if nxt is not None and ((nxt["type"] == "t" and label_pairs(nxt["rows"]) is not None)
                                or (nxt["type"] == "p" and label_line(nxt.get("text")))):
            d = Draft(origin="a section per finding")
            d.title = m.group("title")
            d.severity, d.severity_text = read_severity(m.group("sev"))[0], m.group("sev")
            d._filled.update(("title", "severity"))
            return d
    return None


def _summary_row_section(block, titles):
    """A Draft when block is the heading of a finding the summary table names:
    its section needs no "Severity:" line, the table's row rates it. Its words
    under the heading are the description -- they were dropped, and the finding
    kept only its row ("The username field is concatenated into the SQL query"
    was lost). A heading or a numbered line only: a list of the names in an
    overview does not start one."""
    text = block.get("text") or ""
    if not titles or not (_is_heading(block) or _NUMBERED_TITLE_RE.match(text)) or not _is_title_candidate(block):
        return None
    if _norm_title(text) not in titles:
        return None
    d = Draft(origin="a section per finding")
    d.title = one_line(text)
    d._filled.add("title")
    return d


def read_blocks(blocks):
    """(drafts, layouts used) from a Word or PDF document's blocks, read in
    the document's order."""
    summary, consumed = [], set()
    table_draft, head_of = {}, {}       # table index -> Draft; heading index -> its table
    n_tables = 0
    for i, b in enumerate(blocks):
        if b["type"] != "t":
            continue
        n_tables += 1
        found = read_findings_table(b["rows"], f"table {n_tables}")
        if found is not None:
            summary.extend(found)
            consumed.add(i)
            continue
        pairs = label_pairs(b["rows"])
        if pairs is None:
            continue
        has_sev, title = _pairs_state(pairs)
        if not has_sev:
            continue
        d = Draft(origin=f"table {n_tables}")
        # The line just above the table: its name when the table gives none,
        # and where the finding starts when it is the finding's heading -- left
        # to the finding before, it was read as that one's last line.
        above = None
        for j in range(i - 1, max(-1, i - 4), -1):
            if j in consumed or blocks[j]["type"] == "t":
                break
            if _is_title_candidate(blocks[j]):
                above = j
                break
            if blocks[j].get("text"):
                break
        from_above = False
        if not title:
            first = pairs[0]
            if not first[0] and first[1] and len(one_line(first[1])) <= 200 and not kind_of(first[1]) \
                    and not _GENERIC_HEAD_RE.match(one_line(first[1])):
                title = one_line(first[1])                 # a row merged across the table
                pairs = pairs[1:]
            elif above is not None:
                title, from_above = one_line(blocks[above]["text"]), True
        if above is not None and above not in head_of:
            a_key, t_key = _norm_title(blocks[above]["text"]), _norm_title(title)
            if from_above or _is_heading(blocks[above]) or (a_key and t_key and (a_key in t_key or t_key in a_key)):
                head_of[above] = i
        d.title = title
        if title:
            d._filled.add("title")
        d.pairs = pairs
        table_draft[i] = d

    drafts, current, started = [], None, set()
    summary_titles = {_norm_title(s.title) for s in summary if s.title}

    def begin(d, at):
        nonlocal current
        b = blocks[at]
        d.cut = b.get("level") or 2 if b["type"] == "p" else 2
        d.head = b.get("head") if b["type"] == "p" else None
        drafts.append(d)
        current = d

    for i, b in enumerate(blocks):
        if i in consumed:
            current = None                                 # a summary table ends the finding before it
            continue
        if i in head_of:
            t = head_of[i]
            begin(table_draft[t], i)
            started.add(t)
            continue
        if i in table_draft:
            d = table_draft[i]
            if i not in started:
                begin(d, i)
                started.add(i)
            current = d
            for label, value in d.pairs:
                if label:
                    d.field(label, value)
                else:
                    d.more(value)
            # Unlabelled text under the table carries on its proof of concept
            # (screenshots explained), else its description.
            d._last = ("poc", "Proof of Concept") if d.poc else ("description", "")
            for img, alt, cap in b["images"]:
                d.add_image(img, cap or (alt if _alt_ok(alt) else ""))
            continue
        if b["type"] == "p" and b.get("text") and (current is None or not current.in_text()
                                                    or _is_heading(b) or _NUMBERED_TITLE_RE.match(b["text"])):
            d = _section_start(blocks, i) or _summary_row_section(b, summary_titles)
            if d is not None:
                begin(d, i)
                continue
        if current is None:
            continue
        if b["type"] == "p" and _ends_findings(b, current.cut, current.head):
            current = None
            continue
        if b["type"] == "t":
            pairs = label_pairs(b["rows"])
            if pairs is not None:
                for label, value in pairs:
                    if label:
                        current.field(label, value)
                    else:
                        current.more(value)
            else:
                current.more("\n".join(" | ".join(c for c in row if c) for row in b["rows"] if any(row)))
            for img, alt, cap in b["images"]:
                current.add_image(img, cap or (alt if _alt_ok(alt) else ""))
            continue
        text = b.get("text") or ""
        if text and not _CAPTION_RE.match(text):
            ll = label_line(text) if not b.get("mono") else None
            if ll and current.accepts(ll[0], ll[1], b):
                current.field(ll[0], ll[1])
            else:
                current.more(text)
        for img, alt, cap in b.get("images") or []:
            current.add_image(img, cap or _caption_near(blocks, i) or (alt if _alt_ok(alt) else ""))

    layouts = []
    if summary:
        layouts.append("findings table")
    if table_draft:
        layouts.append("a table per finding")
    if any(d.origin == "a section per finding" for d in drafts):
        layouts.append("a section per finding")
    if not summary:
        return drafts, layouts
    # A summary row and the detailed table or section of the same finding are one finding.
    by_name = {}
    for s in summary:
        by_name.setdefault(_norm_title(s.title), []).append(s)
    joined = set()
    for d in drafts:
        key = _norm_title(d.title)
        cands = [s for s in by_name.get(key, []) if id(s) not in joined]
        if not cands:
            cands = [s for s in summary if id(s) not in joined and _same_start(_norm_title(s.title), key)]
            cands = cands if len(cands) == 1 else []
        if cands:
            d.absorb(cands[0])
            joined.add(id(cands[0]))
    return drafts + [s for s in summary if id(s) not in joined], layouts


def _same_start(a, b):
    """A name cut short in one table: one begins the other, and the shorter
    is long enough to mean something."""
    if not a or not b:
        return False
    short, long_ = (a, b) if len(a) <= len(b) else (b, a)
    return len(short) >= 12 and long_.startswith(short)


# ── spreadsheets ────────────────────────────────────────────────────────────

def _decoded(data):
    for enc in ("utf-8-sig", "cp1252", "latin-1"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return ""


def _sheets(filename, data):
    """[(sheet name, rows)] of a workbook or a CSV."""
    if filename.lower().endswith(".csv"):
        text = _decoded(data)
        first = text.splitlines()[0] if text.splitlines() else ""
        sep = max((",", ";", "\t"), key=first.count)
        return [("", [list(r) for r in csv.reader(io.StringIO(text), delimiter=sep)])]
    import pandas as pd
    out = []
    for sheet, df in pd.read_excel(io.BytesIO(data), sheet_name=None, header=None, dtype=str).items():
        out.append((str(sheet), [["" if (v is None or (isinstance(v, float) and v != v)) else str(v) for v in row]
                                 for row in df.itertuples(index=False, name=None)]))
    return out


# ── the report ──────────────────────────────────────────────────────────────

def read_report(filename, data):
    """{"findings": [dict], "notes": [str], "layouts": [str], "scanned": bool,
    "scanner": the scanner whose own report it is, or "", "empty_tables": int}.

    Raises ValueError, saying what to do, for a file it cannot read at all."""
    name = str(filename or "")
    low = name.lower()
    if low.endswith(".doc"):
        raise ValueError("A .doc file (Word 97-2003) cannot be read: open it in Word and save it as .docx.")
    if low.endswith(".ppt"):
        raise ValueError("A .ppt file (PowerPoint 97-2003) cannot be read: open it in PowerPoint and save it as .pptx.")
    if not low.endswith(ACCEPTED_EXTS):
        raise ValueError(f"Import {ACCEPTED_TEXT}.")
    notes, layouts, scanned, drafts = [], [], False, []
    empty_tables = 0                 # a findings table's header with nothing under it (the template, unfilled)
    scanner = ""                     # the scanner whose own report it is, when read as one
    try:
        if low.endswith((".csv", ".xlsx", ".xls")):
            for sheet, rows in _sheets(name, data):
                found = read_findings_table(rows, f"sheet '{sheet}'" if sheet else "the table")
                if found:
                    drafts.extend(found)
                elif found is not None and not any(
                        any(clean_text(c) for c in r) for r in rows[(table_header(rows) or (0,))[0] + 1:]):
                    empty_tables += 1
            if drafts:
                layouts.append("findings table")
        elif low.endswith((".docx", ".pptx", ".html", ".htm")):
            blocks = (_docx_blocks if low.endswith(".docx") else
                      _pptx_blocks if low.endswith(".pptx") else _html_blocks)(data)
            drafts, layouts = read_blocks(blocks)
            empty_tables = _empty_findings_tables(blocks)
        else:
            blocks = _pdf_blocks(data)
            if sum(len(b.get("text") or "") for b in blocks) + sum(
                    len(" ".join(" ".join(r) for r in b["rows"])) for b in blocks if b["type"] == "t") < 200:
                scanned = True
                blocks = _ocr_blocks(name, data)
            drafts, layouts = read_blocks(blocks)
            empty_tables = _empty_findings_tables(blocks)
    except ValueError:
        raise
    except Exception as e:
        raise ValueError(f"The file could not be read ({type(e).__name__}). Check that it opens and is not "
                         f"password-protected.")
    findings = []
    for d in drafts:
        f, why = d.finish()
        if f:
            findings.append(f)
        elif why:
            notes.append(why)
        if len(findings) >= MAX_FINDINGS:
            notes.append(f"Only the first {MAX_FINDINGS} vulnerabilities are read.")
            break
    # A scanner's own export is read by that scanner's parser, as a scan of
    # the same file reads it: the browser-printed PortSwigger Burp report has
    # no name beside each issue's Severity table, so nothing was read from
    # it, and a plainer Burp PDF gave one finding named "Next" (its page
    # link). Also tried for any file nothing was read from.
    documents = (".pdf", ".docx", ".pptx", ".html", ".htm")
    if low.endswith((".html", ".htm")):
        doc_text = _decoded(data)              # a scanner's HTML is known by its markup
    elif low.endswith(documents):
        doc_text = "\n".join(b.get("text") or "" for b in blocks if b["type"] == "p") + "\n" + "\n".join(
            " ".join(clean_text(c) for c in r) for b in blocks if b["type"] == "t" for r in b["rows"])
    else:
        doc_text = _decoded(data) if low.endswith(".csv") else "\n".join(
            ",".join(r) for _s, rows in _sheets(name, data) for r in rows)
    if not findings or export_tool(name, doc_text):
        ocr_text = "\n".join(b.get("text") or "" for b in blocks) if scanned else ""
        tool_findings, tool, unrated = read_scanner_report(name, data, ocr_text,
                                                           blocks if low.endswith(documents) else None)
        if unrated and not findings:
            notes.append(f"This is {unrated} output, which gives its findings no severity: it is not imported "
                         f"here. Upload it with the scan files instead, where the scan rates its findings.")
        if tool_findings and len(tool_findings) >= len(findings):
            findings, scanner = tool_findings[:MAX_FINDINGS], tool
            layouts, notes = [f"{tool} report"], []
            if len(tool_findings) > MAX_FINDINGS:
                notes.append(f"Only the first {MAX_FINDINGS} vulnerabilities are read.")
    # A workbook's screenshots, each pasted in the row of the vulnerability it
    # proves (vapt/snapshots.py, as the scan places them): they were dropped.
    if low.endswith(".xlsx") and findings:
        from src.backend.vapt import snapshots as _snap
        shots = _snap.from_report(name, data, findings)
        for f in findings:
            if shots.get(id(f)):
                f["images"] = [{"data": s["data"], "ext": s["ext"], "description": s.get("description") or ""}
                               for s in shots[id(f)]][:MAX_SHOTS_PER_FINDING]
    # The page says itself that a PDF was read by OCR ("scanned") and which
    # scanner's report it is: the notes are only what was not read.
    return {"findings": findings, "notes": notes, "layouts": layouts, "scanned": scanned, "scanner": scanner,
            "empty_tables": empty_tables if not findings else 0}


def _empty_findings_tables(blocks):
    """Findings tables (a Vulnerability and a Severity column) with no row under
    their header -- the template, or a report's table, not filled in yet."""
    n = 0
    for b in blocks:
        if b["type"] != "t":
            continue
        head = table_header(b["rows"])
        if head is not None and not any(any(clean_text(c) for c in r) for r in b["rows"][head[0] + 1:]):
            n += 1
    return n


def _ocr_blocks(name, data):
    """A scanned PDF's text, by OCR, one block per line -- sections only."""
    from src.backend.shared.file_reader import extract_text
    buf = io.BytesIO(data)
    buf.name = name
    text = extract_text(buf) or ""
    return [{"type": "p", "text": clean_text(line), "level": None, "images": []}
            for line in text.splitlines() if line.strip()]


# ── a scanner's own report ──────────────────────────────────────────────────

_SEVERITY_NAMES = {"CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low", "INFO": "Informational"}


def _scanner_texts(name, data, ocr_text=""):
    """[(name, text)]: the file's text as the VAPT scan reads it
    (jobs/runner.py) -- a workbook one sheet at a time, as CSV."""
    low = name.lower()
    if low.endswith(".csv"):
        return [(name, _decoded(data))]
    if low.endswith((".xlsx", ".xls")):
        sheets = [(s, rows) for s, rows in _sheets(name, data) if any(any(clean_text(c) for c in r) for r in rows)]
        out = []
        for sheet, rows in sheets:
            buf = io.StringIO()
            csv.writer(buf, lineterminator="\n").writerows(rows)
            out.append((f"{name}#{sheet}.csv" if len(sheets) > 1 else f"{name}.csv", buf.getvalue()))
        return out
    if low.endswith(".pdf"):
        text = ""
        try:
            from pypdf import PdfReader
            text = "\n".join((p.extract_text() or "") for p in PdfReader(io.BytesIO(data)).pages).strip()
        except Exception:
            text = ""
        if text:
            # A printed Burp report's collapsed request / response boxes.
            from src.backend.shared.file_reader import fill_burp_pdf_exchanges
            text = fill_burp_pdf_exchanges(text, data)
        if len(text.strip()) < 50:
            text = ocr_text
        return [(name, text)]
    if low.endswith((".html", ".htm")):
        return [(name, _decoded(data))]        # as the scan reads it: the markup, which the parsers know
    from src.backend.shared.file_reader import docx_text_in_order, extract_text
    if low.endswith(".docx"):
        # AppScan's report saved as Word: its tables where they stand (as the scan reads it).
        from src.backend.vapt.parsers import AppScanParser
        ordered = docx_text_in_order(data)
        if ordered and AppScanParser().can_parse(name, ordered):
            return [(name, ordered)]
    buf = io.BytesIO(data)
    buf.name = name
    # The document's own words, as the scan reads it: its pictures' are not.
    return [(name, extract_text(buf, picture_ocr=False) or "")]


def _stated_score(score, text):
    """The score when the file writes it, else None: a parser may work one out
    (Burp prints none), and the import keeps only what the report says."""
    if score is None:
        return None
    for form in {f"{float(score):.1f}", f"{float(score):g}"}:
        if re.search(r"(?<![\w.])" + re.escape(form) + r"(?!\d|\.\d)", text):
            return float(score)
    return None


# What a parser writes when the export has no solution: not the report's words.
_PARSER_FILLERS = {"Apply the vendor fix or mitigation described in the scanner result.",
                   "Apply vendor patch per Qualys solution guidance."}


def _from_scanner(f, text):
    """A parsed scanner finding (parsers/finding_schema.Finding) as an import
    finding: its name, severity, place and text as the parser read them from
    the file. The parser's own additions are left out -- a CVSS score or
    vector the file does not state, developer steps, the control mapping (the
    merge classifies it as any imported finding)."""
    refs = []
    for r in f.cve_list or []:
        r = str(r).strip().upper()
        if re.match(r"^(?:CVE|CWE)-\d", r) and r not in refs:
            refs.append(r)
    vector = str(f.cvss_vector or "").strip()
    description, poc = str(f.description or "").strip(), str(f.evidence or "").strip()
    recommendation = str(f.remediation or "").strip()
    if one_line(description) == one_line(f.title):
        description = ""                     # a parser's stand-in for a description the export lacks
    if recommendation in _PARSER_FILLERS:
        recommendation = ""
    closed = str(f.report_status or "").strip().lower() == "closed"
    tool = f.source_tool or "Scanner"
    return {
        "title": one_line(f.title)[:300],
        "severity": f.severity,
        "severity_text": _SEVERITY_NAMES.get(f.severity, f.severity.title()),
        "severity_source": getattr(f, "severity_source", "") or "",
        "score": _stated_score(f.severity_score, text),
        "vector": vector if vector and vector in text else "",
        "target": str(f.target or "").strip(),
        "refs": refs,
        "description": description,
        "poc": poc,
        "recommendation": recommendation,
        "status": "Closed" if closed else "Open",
        "status_text": "Closed" if closed else "",
        "images": [],
        "origin": f"{tool} report" + (f", {'issue' if tool == 'Burp Suite' else 'ID'} {f.plugin_id}"
                                      if f.plugin_id else ""),
        # Two of a scanner's issues can share a name and a place -- Burp's
        # 7.1 and 7.2, two DOM open redirections on one page from different
        # sources: told apart by what they say, so neither is taken for the
        # other listed twice.
        "instance": hashlib.sha1((description + "\x00" + poc).encode("utf-8", "replace")).hexdigest()[:16],
    }


_BURP_SECTION_RE = re.compile(r"(?mi)^\s*Issue (?:background|detail)\s*$")
_BURP_CONFIDENCE_RE = re.compile(r"(?mi)^\s*Confidence\s*:?\s*(?:Certain|Firm|Tentative)\s*$")


def export_tool(name, text):
    """The scanner whose own export `text` is -- by structure only that
    export has (Burp's "Issue detail" sections with "Confidence: Firm"
    lines; Nessus's, ZAP's or OpenVAS's own XML or CSV columns) -- or "".
    Naming a tool ("Tools: Nessus, Nmap"), or linking to portswigger.net, as
    a written report does, is not one: that report is read as written."""
    text = str(text or "")
    if _BURP_SECTION_RE.search(text) and _BURP_CONFIDENCE_RE.search(text):
        return "Burp Suite"
    from src.backend.vapt.parsers import AppScanParser, OpenVasParser, ZapParser
    from src.backend.vapt.parsers.nessus_parser import _is_nessus_csv
    low = text.lower()
    if "nessusclientdata_v2" in low or "<reporthost" in low or _is_nessus_csv(text):
        return "Nessus"
    # AppScan's "Issue n of m" blocks: read as written, its PDF gave one
    # finding of four.
    for parser, tool in ((ZapParser(), "OWASP ZAP"), (OpenVasParser(), "OpenVAS"), (AppScanParser(), "HCL AppScan")):
        try:
            if parser.can_parse(name, text):
                return tool
        except Exception:
            continue
    return ""


def _snapshot_items(blocks):
    """A document's blocks as vapt/snapshots.py reads a document: its text
    lines (a table's cells) and pictures, in order -- the document is not
    read a second time (16 s more on the PortSwigger Burp PDF)."""
    items = []
    for b in blocks:
        page = b.get("page")
        if b["type"] == "t":
            items += [("text", clean_text(c), page) for r in b["rows"] for c in r if clean_text(c)]
        elif b.get("text"):
            items.append(("text", b["text"], page))
        items += [("image", img, page, cap or alt or "") for img, alt, cap in b.get("images") or []]
    return items


# The scanners whose exports state each finding's severity. The others -- Nmap,
# Nikto, sqlmap, gobuster and the like -- print what they found and the
# parser rates it; the import adds no severity a report does not state.
RATED_TOOLS = ("Burp Suite", "Nessus", "OWASP ZAP", "OpenVAS", "Qualys", "Nuclei", "Trivy",
               "OWASP Dependency-Check", "testssl.sh", "Bandit", "Grype", "npm audit", "HCL AppScan")


def read_scanner_report(name, data, ocr_text="", blocks=None):
    """([finding dict], tool name, unrated tool name) of a scanner's own
    export (Burp, Nessus, ZAP, OpenVAS ...), with its screenshots, each with
    the finding whose section it is in (vapt/snapshots.py, as a scan places
    them); ([], "", "") for anything else, and the tool's name as the third
    for the output of a tool that rates nothing (RATED_TOOLS). `blocks`: the
    Word or PDF document as already read for its pictures. Never raises."""
    from src.backend.vapt.parsers import parse_tool_file
    from src.backend.vapt.parsers.finding_schema import raw_order
    out, tools, unrated = [], [], []
    try:
        for unit, text in _scanner_texts(name, data, ocr_text):
            if not (text or "").strip():
                continue
            actionable, info = parse_tool_file(unit, text, framework="vapt", scanners_only=True)
            for f in raw_order(list(actionable or []) + (info if isinstance(info, list) else [])):
                if len(one_line(f.title)) < 3:
                    continue
                if (f.source_tool or "") in RATED_TOOLS:
                    out.append(_from_scanner(f, text))
                    tools.append(f.source_tool)
                else:
                    unrated.append(f.source_tool or "scanner")
    except Exception as e:
        print(f"[MANUAL IMPORT] '{name}' not read as a scanner report: {type(e).__name__}: {e}", flush=True)
        return [], "", ""
    if not out:
        return [], "", (Counter(unrated).most_common(1)[0][0] if unrated else "")
    if name.lower().endswith((".pdf", ".docx", ".pptx", ".html", ".htm")):
        from src.backend.vapt import snapshots as _snap
        if blocks is None:
            shots = _snap.from_report(name, data, out)
        else:
            items = _snapshot_items(blocks)
            try:
                shots = _snap.assign(items, out) if any(it[0] == "image" for it in items) else {}
            except Exception as e:
                print(f"[MANUAL IMPORT] Screenshots of '{name}' not read: {type(e).__name__}: {e}", flush=True)
                shots = {}
        for f in out:
            f["images"] = [{"data": s["data"], "ext": s["ext"], "description": s.get("description") or ""}
                           for s in shots.get(id(f), [])]
    return out, Counter(tools).most_common(1)[0][0], ""


def finding_key(title, target):
    """What makes two manual findings the same one: the name and the place."""
    from src.backend.vapt import retest as _rt
    return _norm_title(title), _rt.location_key(target)
