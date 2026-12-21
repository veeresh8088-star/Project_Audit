# -*- coding: utf-8 -*-
"""Privacy notices and policies: the templates that ship, filling them in, importing the bank's own
from Word / PDF, and the difference between two versions.

A policy's text is plain text with three marks, so it reads well anywhere and exports to
HTML, PDF and Word alike: "# " a heading, "## " a sub-heading, "- " a list item; a blank
line ends a paragraph. {{placeholders}} are filled from the organisation profile (Settings);
one with no value stays as it is, for the author to fill in.

The templates are starting points in our own words, with the Act's section and rule numbers;
the bank's legal team reviews a notice before it is published (the workflow needs an
approver other than the author).
"""
import difflib
import html as _html
import io
import re
from typing import Dict, List, Tuple

POLICY_KINDS = {
    "privacy_notice": "Privacy notice",
    "privacy_policy": "Privacy policy",
    "retention_policy": "Retention and erasure policy",
    "grievance_policy": "Grievance redressal policy",
    "cookie_policy": "Cookie policy",
    "processor_addendum": "Data processing addendum",
    "other": "Other policy or notice",
}
POLICY_STATUSES = ("draft", "in_review", "approved", "published", "retired")
ORG_FIELDS = ("organisation", "address", "website", "contact_person", "contact_email", "contact_phone",
              "grievance_officer", "grievance_email", "dpo_name")

_REVIEW_NOTE = "Template: review with your legal team before publishing."

TEMPLATES = [
    {"code": "dpdp-notice", "kind": "privacy_notice", "title": "Privacy notice (DPDP Act 2023, Section 5 and Rule 3)",
     "body": """# Privacy notice

{{organisation}} asks for your consent to process the personal data listed below, for the purposes listed beside it. This notice is given on its own, before we ask for your consent, as Section 5 of the Digital Personal Data Protection Act, 2023 and Rule 3 of the DPDP Rules, 2025 require.

## The personal data and why we need it

- [Personal data, e.g. name and mobile number]: [the specific purpose, e.g. to open and operate your savings account]
- [Personal data]: [the specific purpose]
- [Personal data]: [the specific purpose]

## Withdrawing your consent

You may withdraw your consent at any time, as easily as you gave it: [how, e.g. in the mobile app under Profile > Privacy, or at any branch]. Withdrawal does not affect processing done before it. After you withdraw, we and our Data Processors stop processing your data for these purposes within a reasonable time, unless the law requires us to keep it.

## Your rights

- Access: ask for a summary of your personal data we process and the processing we do.
- Correction and erasure: ask us to correct, complete, update or erase your personal data.
- Grievance: raise a complaint with us about how we handle your personal data.
- Nomination: name a person to exercise your rights if you die or become incapable.

To exercise a right, write to {{contact_email}} or contact {{contact_person}} at {{contact_phone}}.

## Complaints to the Data Protection Board

If you are not satisfied with how we resolved your grievance, you may complain to the Data Protection Board of India.

## Contact

{{organisation}}, {{address}}. Website: {{website}}.
"""},
    {"code": "privacy-policy", "kind": "privacy_policy", "title": "Privacy policy",
     "body": """# Privacy policy

This policy explains how {{organisation}} processes personal data under the Digital Personal Data Protection Act, 2023 and the DPDP Rules, 2025.

## Personal data we process

We process personal data that you give us or that arises from the services we provide, for example identity and contact details, account and transaction details, and information needed by law (KYC).

## Why we process it

We process personal data with your consent, for the purposes stated in our notice, or for a legitimate use the Act allows (Section 7), such as complying with the law or a court order.

## How we protect it

We take reasonable security safeguards (Section 8(5), Rule 6), including encryption or masking of personal data, access control, logging and monitoring of access, and backups. We bind our Data Processors by contract to do the same (Section 8(2)).

## How long we keep it

We keep personal data only as long as the purpose needs or the law requires, and erase it after that (Section 8(7), Rule 8). See our retention and erasure policy.

## Personal data breaches

If a breach affects your personal data, we will tell you and the Data Protection Board as the Act and Rule 7 require.

## Your rights and grievances

You may access, correct, complete, update or erase your personal data, nominate a person, and raise a grievance (Sections 11 to 14). Contact {{grievance_officer}} at {{grievance_email}}.

## Contact

{{contact_person}}, {{contact_email}}, {{contact_phone}}.
"""},
    {"code": "retention-policy", "kind": "retention_policy", "title": "Retention and erasure policy",
     "body": """# Retention and erasure policy

## Purpose

This policy sets how long {{organisation}} keeps personal data and how it erases it, under Section 8(7) of the DPDP Act, 2023 and Rule 8 of the DPDP Rules, 2025.

## Rules

- Personal data is kept only while the purpose it was collected for is being served, or longer only where a law requires it.
- When the purpose is served, or consent is withdrawn, the personal data is erased, and our Data Processors are told to erase it too.
- Before erasing personal data because the Data Principal has not engaged with us, we inform them in advance as the Rules require.
- Logs of processing are kept as Rule 6 requires, to detect and investigate unauthorised access.

## Retention schedule

- [Record type]: [retention period] - [legal or business reason]
- [Record type]: [retention period] - [legal or business reason]

## Responsibilities

The owner of each system applies this schedule. {{dpo_name}} reviews this policy every year.
"""},
    {"code": "grievance-policy", "kind": "grievance_policy", "title": "Grievance redressal policy",
     "body": """# Grievance redressal policy

## Who may raise a grievance

Any Data Principal whose personal data {{organisation}} processes may raise a grievance about how we handle it (Section 13 of the DPDP Act, 2023).

## How

Write to {{grievance_email}}, or contact {{grievance_officer}} at {{contact_phone}}. We acknowledge every grievance and give it a reference number.

## Time limit

We answer every grievance within 90 days, as the DPDP Rules, 2025 require.

## If you are not satisfied

You may complain to the Data Protection Board of India after using this route.

## Records

We keep a record of each grievance, the steps taken and the answer given.
"""},
    {"code": "cookie-policy", "kind": "cookie_policy", "title": "Cookie policy",
     "body": """# Cookie policy

This policy explains the cookies and similar technologies on {{website}}.

## Categories

- Essential: needed for the website to work, for example to keep you signed in. Always on.
- Functional: remember your choices, such as language.
- Analytics: tell us how the website is used, so we can improve it.
- Marketing: used to show relevant offers. Off unless you agree.

## Your choice

Except for essential cookies, we set cookies only with your consent, which you can change at any time from the cookie settings link at the bottom of every page.

## Contact

{{contact_email}}
"""},
    {"code": "processor-addendum", "kind": "processor_addendum", "title": "Data processing addendum (Section 8(2))",
     "body": """# Data processing addendum

Between {{organisation}} (the Data Fiduciary) and [Vendor name] (the Data Processor).

## Instructions

The Data Processor processes personal data only on the Data Fiduciary's documented instructions and only to provide [the service].

## Security safeguards

The Data Processor takes reasonable security safeguards, including encryption, access control and logging, at least equal to those of Rule 6 of the DPDP Rules, 2025.

## Breaches

The Data Processor informs the Data Fiduciary of any personal data breach without delay, with the details the Data Fiduciary needs to inform the Data Protection Board and the affected Data Principals.

## Sub-processors

The Data Processor engages a sub-processor only with the Data Fiduciary's written approval, and binds it to the same terms.

## Erasure

At the end of the service, or on instruction, the Data Processor erases the personal data, and confirms the erasure in writing.

## Audit

The Data Fiduciary may audit the Data Processor, or receive its independent audit reports.
"""},
]


def template(code: str) -> dict:
    for t in TEMPLATES:
        if t["code"] == code:
            return t
    raise KeyError(code)


def fill(body: str, org: Dict[str, str]) -> str:
    """{{field}} replaced by the organisation profile's value; an empty one is left for the author."""
    def sub(m):
        v = (org or {}).get(m.group(1), "")
        return str(v) if str(v).strip() else m.group(0)
    return re.sub(r"\{\{\s*([a-z_]+)\s*\}\}", sub, body)


def placeholders(body: str) -> List[str]:
    return sorted(set(re.findall(r"\{\{\s*([a-z_]+)\s*\}\}", body or "")))


# ── import ───────────────────────────────────────────────────────────────────
def _docx_text(data: bytes) -> str:
    from docx import Document
    doc = Document(io.BytesIO(data))
    out = []
    for p in doc.paragraphs:
        t = p.text.strip()
        if not t:
            continue
        style = (p.style.name or "").lower() if p.style is not None else ""
        if style.startswith("heading 1") or style == "title":
            out.append(f"\n# {t}\n")
        elif style.startswith("heading"):
            out.append(f"\n## {t}\n")
        elif "list" in style:
            out.append(f"- {t}")
        else:
            out.append(f"\n{t}\n")
    for table in doc.tables:
        for row in table.rows:
            cells = [c.text.strip() for c in row.cells if c.text.strip()]
            if cells:
                out.append("- " + " | ".join(cells))
    return "\n".join(out)


def _pdf_text(data: bytes) -> str:
    import pdfplumber
    parts = []
    with pdfplumber.open(io.BytesIO(data)) as pdf:
        for page in pdf.pages:
            parts.append(page.extract_text() or "")
    return "\n\n".join(parts)


def _html_text(data: bytes) -> str:
    from html.parser import HTMLParser

    class P(HTMLParser):
        def __init__(self):
            super().__init__()
            self.out, self.skip = [], 0

        def handle_starttag(self, tag, attrs):
            if tag in ("script", "style"):
                self.skip += 1
            elif tag == "h1":
                self.out.append("\n# ")
            elif tag in ("h2", "h3", "h4"):
                self.out.append("\n## ")
            elif tag == "li":
                self.out.append("\n- ")
            elif tag in ("p", "br", "div"):
                self.out.append("\n")

        def handle_endtag(self, tag):
            if tag in ("script", "style"):
                self.skip = max(0, self.skip - 1)
            elif tag in ("h1", "h2", "h3", "h4", "p"):
                self.out.append("\n")

        def handle_data(self, d):
            if not self.skip:
                self.out.append(d)
    p = P()
    p.feed(data.decode("utf-8", errors="replace"))
    return "".join(p.out)


def import_text(filename: str, data: bytes) -> str:
    """The text of an uploaded policy (Word, PDF, HTML or text), in the policy text format."""
    name = (filename or "").lower()
    if name.endswith(".docx"):
        text = _docx_text(data)
    elif name.endswith(".pdf"):
        text = _pdf_text(data)
    elif name.endswith((".html", ".htm")):
        text = _html_text(data)
    elif name.endswith((".txt", ".md")):
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = data.decode("cp1252", errors="replace")
    else:
        raise ValueError("Import a Word (.docx), PDF, HTML or text file.")
    text = re.sub(r"[ \t]+\n", "\n", text.replace("\r\n", "\n"))
    text = re.sub(r"\n{3,}", "\n\n", text).strip()
    if not text:
        raise ValueError("No text could be read from the file (a scanned PDF needs its text first).")
    return text


# ── differences ──────────────────────────────────────────────────────────────
def diff(old: str, new: str) -> List[dict]:
    """Line blocks: equal / delete / insert / replace, for a side-by-side view."""
    a, b = (old or "").splitlines(), (new or "").splitlines()
    out = []
    for op, i1, i2, j1, j2 in difflib.SequenceMatcher(a=a, b=b, autojunk=False).get_opcodes():
        out.append({"op": op, "old": a[i1:i2], "new": b[j1:j2]})
    return out


def diff_counts(blocks: List[dict]) -> Tuple[int, int]:
    added = sum(len(b["new"]) for b in blocks if b["op"] in ("insert", "replace"))
    removed = sum(len(b["old"]) for b in blocks if b["op"] in ("delete", "replace"))
    return added, removed


# ── rendering ────────────────────────────────────────────────────────────────
def blocks(body: str) -> List[Tuple[str, str]]:
    """(kind, text): h1, h2, li, p."""
    out, para = [], []

    def flush():
        if para:
            out.append(("p", " ".join(para)))
            para.clear()
    for raw in (body or "").splitlines():
        line = raw.strip()
        if not line:
            flush()
        elif line.startswith("## "):
            flush()
            out.append(("h2", line[3:].strip()))
        elif line.startswith("# "):
            flush()
            out.append(("h1", line[2:].strip()))
        elif line.startswith("- ") or line.startswith("* "):
            flush()
            out.append(("li", line[2:].strip()))
        else:
            para.append(line)
    flush()
    return out


def to_html(title: str, body: str, footer: str = "") -> str:
    parts, in_list = [], False
    for kind, text in blocks(body):
        t = _html.escape(text)
        if kind == "li":
            if not in_list:
                parts.append("<ul>")
                in_list = True
            parts.append(f"<li>{t}</li>")
            continue
        if in_list:
            parts.append("</ul>")
            in_list = False
        parts.append({"h1": f"<h1>{t}</h1>", "h2": f"<h2>{t}</h2>"}.get(kind, f"<p>{t}</p>"))
    if in_list:
        parts.append("</ul>")
    foot = f'<footer>{_html.escape(footer)}</footer>' if footer else ""
    return ("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            f"<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>{_html.escape(title)}</title>"
            "<style>body{font-family:Calibri,Arial,sans-serif;max-width:820px;margin:32px auto;padding:0 20px;"
            "color:#1f2937;line-height:1.55}h1{font-size:1.7em;color:#1F4E79}h2{font-size:1.2em;color:#1F4E79;"
            "margin-top:1.6em}footer{margin-top:3em;font-size:.85em;color:#6b7280;border-top:1px solid #e5e7eb;"
            "padding-top:.8em}</style></head><body>" + "".join(parts) + foot + "</body></html>")
