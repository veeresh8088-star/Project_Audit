# -*- coding: utf-8 -*-
"""Build src/backend/knowledge/owasp_top10_2025.json from the OWASP Top 10:2025.

Run on a machine with internet, before a release -- never on the appliance:

    python dev_only/scripts/knowledge/build_owasp_top10_2025.py            # downloads the ten pages
    python dev_only/scripts/knowledge/build_owasp_top10_2025.py path/to/2025/docs/en

Source: the English pages of the OWASP Top 10:2025 in github.com/OWASP/Top10
(2025/docs/en/A01_2025-...md to A10_2025-...md), published at
https://owasp.org/Top10/2025/.

What it keeps, per category: its ID and title, the first sentence of its
"Description" exactly as OWASP writes it (a link kept as its text), and its
"List of Mapped CWEs". A VAPT finding's report shows that sentence as the
generic description of its vulnerability (src/backend/vapt/owasp2025.py).

Licence: "Copyright (c) 2003-2025 The OWASP Foundation, Inc. This document is
released under the Creative Commons Attribution Share-Alike 4.0 license. For
any reuse or distribution, you must make it clear to others the license terms
of this work." The sentences are copied unchanged, and the report that prints
them says once where they come from and under which licence.
"""
import io
import json
import os
import re
import sys
import urllib.request

RAW = "https://raw.githubusercontent.com/OWASP/Top10/master/2025/docs/en/"
PAGES = ("A01_2025-Broken_Access_Control", "A02_2025-Security_Misconfiguration",
         "A03_2025-Software_Supply_Chain_Failures", "A04_2025-Cryptographic_Failures", "A05_2025-Injection",
         "A06_2025-Insecure_Design", "A07_2025-Authentication_Failures",
         "A08_2025-Software_or_Data_Integrity_Failures", "A09_2025-Security_Logging_and_Alerting_Failures",
         "A10_2025-Mishandling_of_Exceptional_Conditions")
OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(
                   os.path.abspath(__file__))))), "src", "backend", "knowledge", "owasp_top10_2025.json")
NOTICE = ("OWASP Top 10:2025, Copyright (c) 2003-2025 The OWASP Foundation, Inc., released under the "
          "Creative Commons Attribution Share-Alike 4.0 license (CC BY-SA 4.0, "
          "https://creativecommons.org/licenses/by-sa/4.0/). Each definition is the first sentence of the "
          "category's Description at https://owasp.org/Top10/2025/, unchanged.")
CREDIT = ("The generic vulnerability descriptions are quoted from the OWASP Top 10:2025, "
          "© The OWASP Foundation, licensed under CC BY-SA 4.0.")


def _text(raw):
    """UTF-8, with any stray Windows-1252 byte (a curly quote) read as such."""
    out, i = [], 0
    while i < len(raw):
        try:
            out.append(raw[i:].decode("utf-8"))
            break
        except UnicodeDecodeError as e:
            out.append(raw[i:i + e.start].decode("utf-8"))
            out.append(raw[i + e.start:i + e.start + 1].decode("cp1252", errors="replace"))
            i += e.start + 1
    return "".join(out)


def _section(md, name):
    m = re.search(r"^##\s*%s\.?\s*$(.*?)(?=^##\s|\Z)" % re.escape(name), md, re.S | re.M)
    return m.group(1).strip() if m else ""


def _first_sentence(paragraph):
    """Up to the first full stop that ends a sentence: one followed by a space
    and a capital letter (so "e.g. a browser" does not end it), a closing quote
    after it kept."""
    flat = " ".join(paragraph.split())
    m = re.search(r"[.!?][”\"']?(?=\s+[A-Z“\"(])", flat)
    return flat[:m.end()] if m else flat


def parse(code, md):
    title = re.sub(r"!\[.*$", "", md.splitlines()[0]).lstrip("# ").strip()
    m = re.match(r"(A\d\d:2025)\s*-?\s*(.+)$", title)
    if not m:
        raise ValueError(f"{code}: unexpected title {title!r}")
    desc = _section(md, "Description")
    desc = re.sub(r"!\[[^\]]*\]\([^)]*\)", "", desc)              # pictures
    desc = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", desc)          # a link: its text
    first = next((p for p in re.split(r"\n\s*\n", desc) if p.strip()), "")
    cwes = sorted({"CWE-" + n for n in re.findall(r"\[CWE-(\d+)", _section(md, "List of Mapped CWEs"))},
                  key=lambda c: int(c[4:]))
    return {"id": m.group(1), "title": m.group(2).strip(), "definition": _first_sentence(first),
            "url": "https://owasp.org/Top10/2025/%s/" % next(p for p in PAGES if p.startswith(code)),
            "cwes": cwes}


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else None
    categories, cwe = {}, {}
    for page in PAGES:
        if src:
            raw = io.open(os.path.join(src, page + ".md"), "rb").read()
        else:
            print("downloading", RAW + page + ".md")
            raw = urllib.request.urlopen(RAW + page + ".md", timeout=60).read()
        code = page[:3]
        entry = parse(code, _text(raw))
        for c in entry["cwes"]:
            if c in cwe and cwe[c] != code:
                raise ValueError(f"{c} is mapped to both {cwe[c]} and {code}")
            cwe[c] = code
        categories[code] = entry
    out = {"source": "OWASP Top 10:2025 (https://owasp.org/Top10/2025/)", "notice": NOTICE, "credit": CREDIT,
           "categories": categories, "cwe": dict(sorted(cwe.items(), key=lambda kv: int(kv[0][4:])))}
    with io.open(OUT, "w", encoding="utf-8") as fh:
        json.dump(out, fh, ensure_ascii=False, indent=1)
    print("OWASP Top 10:2025: %d categories, %d mapped CWEs -> %s" % (len(categories), len(cwe), OUT))


if __name__ == "__main__":
    main()
