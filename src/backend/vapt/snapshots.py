# -*- coding: utf-8 -*-
"""Screenshots as a VAPT finding's proof of concept.

A penetration-test report proves most findings with a screenshot -- the alert
box, the dumped table, the response in Burp -- and usually says what it shows
in a caption ("Figure 3: ..."). The scan read only the report's text: the
screenshots were OCR'd for words and then dropped, so the finding card and the
reports showed the scanner's text or nothing at all.

Each finding now keeps its screenshots (Finding.poc_snapshots, a JSON list):

  - from the report it was read from: a Word document, a PDF or an HTML
    report. An image belongs to the finding whose title last appeared above it
    in the document (its section); its description is the report's caption
    beside it, else the picture's alt text when that says something;
  - added by the auditor on the card, each with its own description.

Images too small to be a screenshot, and images the document repeats (logos in
a header), are left out. Every image is stored as PNG or JPEG, which both
reports embed.

Each entry: {"id", "file", "description", "source" ("report" | "auditor"),
"source_file", "page", "added_by", "added_at", "round"}.
"""
import base64
import hashlib
import io
import json
import os
import re
import uuid
from collections import Counter
from datetime import datetime, timezone

IMAGE_EXTS = (".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".tif", ".tiff")
REPORT_EXTS = (".docx", ".pdf", ".html", ".htm")
MIN_WIDTH, MIN_HEIGHT = 120, 80          # pixels: icons and logos are smaller
MAX_PER_FINDING = 12
MAX_PER_FILE = 120
MAX_UPLOAD_BYTES = 10 * 1024 * 1024
MAX_PDF_PAGES = 150

# A caption: "Figure 3: ...", "Fig. 2 - ...", "Screenshot: ...", "Snapshot 1 ...".
_CAPTION_RE = re.compile(r"^\s*(?:fig(?:ure)?\.?|screen\s*shot|snapshot|image|evidence|exhibit|proof of concept|poc)"
                         r"\s*\d*\s*[:.\-–—)]", re.I)
# Alt text Word writes on its own, or a file name: says nothing.
_EMPTY_ALT_RE = re.compile(r"automatically generated|^\s*(?:image|picture|screenshot)\s*\d*\s*$|\.(?:png|jpe?g|gif|bmp)$", re.I)


def _norm(text):
    return re.sub(r"\s+", " ", str(text or "").strip().lower())


def as_png_or_jpeg(data):
    """(bytes, ext, (width, height)) a report can embed -- PNG and JPEG as they
    are, any other image converted to PNG -- or None when `data` is not an
    image."""
    try:
        from PIL import Image
        im = Image.open(io.BytesIO(data))
        im.load()
    except Exception:
        return None
    fmt = (im.format or "").upper()
    size = im.size
    if fmt == "PNG":
        return data, "png", size
    if fmt == "JPEG":
        return data, "jpg", size
    if im.mode not in ("RGB", "RGBA", "L", "LA"):
        im = im.convert("RGBA")
    out = io.BytesIO()
    im.save(out, "PNG")
    return out.getvalue(), "png", size


# ── a document as text and pictures, in reading order ───────────────────────

def _docx_items(data):
    """[("text", str, None) | ("image", bytes, None, alt)] in document order."""
    import docx
    from docx.oxml.ns import qn
    doc = docx.Document(io.BytesIO(data))
    items = []

    def paragraph(p):
        text = "".join(t.text or "" for t in p.iter(qn("w:t"))).strip()
        if text:
            items.append(("text", text, None))
        blips = list(p.iter(qn("a:blip")))
        props = list(p.iter(qn("wp:docPr")))
        for k, blip in enumerate(blips):
            part = doc.part.related_parts.get(blip.get(qn("r:embed")))
            if part is None or not getattr(part, "blob", None):
                continue
            alt = ""
            if k < len(props):
                alt = (props[k].get("descr") or props[k].get("title") or "").strip()
            items.append(("image", part.blob, None, alt))

    for child in doc.element.body.iterchildren():
        tag = child.tag.rsplit("}", 1)[-1]
        if tag == "p":
            paragraph(child)
        elif tag == "tbl":
            for p in child.iter(qn("w:p")):
                paragraph(p)
    return items


def _pdf_items(data):
    """Each page's text lines and pictures, top to bottom."""
    import pdfplumber
    from src.backend.shared.file_reader import pdf_page_crops
    items = []
    with pdfplumber.open(io.BytesIO(data)) as pdf:
        for pno, page in enumerate(pdf.pages, 1):
            if pno > MAX_PDF_PAGES:
                break
            entries = []
            try:
                lines = page.extract_text_lines()
            except Exception:
                lines = []
            for ln in lines:
                if (ln.get("text") or "").strip():
                    entries.append((float(ln.get("top") or 0), 0, "text", ln["text"]))
            boxes = []
            for im in page.images or []:
                x0, top, x1, bottom = (im.get(k) for k in ("x0", "top", "x1", "bottom"))
                if None in (x0, top, x1, bottom) or (x1 - x0) < 40 or (bottom - top) < 30:
                    continue
                boxes.append((max(0, x0), max(0, top), min(page.width, x1), min(page.height, bottom)))
            if boxes:
                # Drawn under PDFium's lock, and a very large page one picture
                # at a time (file_reader.pdf_page_crops).
                for (x0, top, x1, bottom), crop in zip(boxes, pdf_page_crops(page, boxes, 150)):
                    buf = io.BytesIO()
                    crop.save(buf, "PNG")
                    entries.append((float(top), 1, "image", buf.getvalue()))
            entries.sort(key=lambda e: (e[0], e[1]))
            for _top, _o, kind, obj in entries:
                items.append(("text", obj, pno) if kind == "text" else ("image", obj, pno, ""))
    return items


def _html_items(data):
    from bs4 import BeautifulSoup, NavigableString
    soup = BeautifulSoup(data if isinstance(data, str) else data.decode("utf-8", "replace"), "html.parser")
    for el in soup(["script", "style"]):
        el.decompose()
    items = []
    for node in soup.descendants:
        if isinstance(node, NavigableString):
            text = str(node).strip()
            if text and not (node.parent and node.parent.name == "figcaption"):
                items.append(("text", text, None))
        elif getattr(node, "name", None) == "img":
            src = node.get("src") or ""
            m = re.match(r"data:image/[a-z+.-]+;base64,(.*)$", src, re.I | re.S)
            if not m:
                continue
            try:
                blob = base64.b64decode(re.sub(r"\s+", "", m.group(1)))
            except Exception:
                continue
            alt = (node.get("alt") or node.get("title") or "").strip()
            fig = node.find_parent("figure")
            cap = fig.find("figcaption") if fig else None
            if cap and cap.get_text(strip=True):
                alt = cap.get_text(" ", strip=True)          # the figure's own caption
            items.append(("image", blob, None, alt))
    return items


def document_items(filename, data):
    name = str(filename or "").lower()
    if name.endswith(".docx"):
        return _docx_items(data)
    if name.endswith(".pdf"):
        return _pdf_items(data)
    if name.endswith((".html", ".htm")):
        return _html_items(data)
    return []


# ── which finding a picture belongs to ──────────────────────────────────────

def _caption(items, i):
    """The report's words for the picture at items[i]: the caption beside it,
    else its alt text when that says something."""
    for j in (i + 1, i - 1):
        if 0 <= j < len(items) and items[j][0] == "text":
            text = str(items[j][1]).strip()
            m = _CAPTION_RE.match(text)
            if len(text) <= 300 and m:
                # Without the report's own number ("Figure 3:"): the card and
                # both reports number a finding's screenshots themselves.
                return text[m.end():].strip() or text
    alt = str(items[i][3] if len(items[i]) > 3 else "").strip()
    if alt and len(alt) >= 4 and not _EMPTY_ALT_RE.search(alt):
        return alt[:300]
    return ""


def assign(items, findings):
    """{id(finding dict): [{"data", "ext", "description", "page"}]}.

    A picture belongs to the finding whose title last appeared above it, as a
    heading or a table cell -- a line that is the title, or not much longer.
    A long paragraph that mentions another finding's title does not move it.
    """
    titles = sorted(((_norm(f.get("title")), f) for f in findings if len(_norm(f.get("title"))) >= 4),
                    key=lambda t: -len(t[0]))
    seen = Counter(hashlib.sha1(it[1]).hexdigest() for it in items if it[0] == "image")
    out, current, kept = {}, None, 0
    for i, it in enumerate(items):
        if it[0] == "text":
            line = _norm(it[1])
            for title, f in titles:
                if title in line and len(line) <= len(title) + 60:
                    current = f
                    break
            continue
        if current is None or kept >= MAX_PER_FILE:
            continue
        if seen[hashlib.sha1(it[1]).hexdigest()] > 1:
            continue                                   # a logo repeated on every page
        conv = as_png_or_jpeg(it[1])
        if not conv:
            continue
        data, ext, (w, h) = conv
        if w < MIN_WIDTH or h < MIN_HEIGHT:
            continue
        mine = out.setdefault(id(current), [])
        if len(mine) >= MAX_PER_FINDING:
            continue
        mine.append({"data": data, "ext": ext, "description": _caption(items, i), "page": it[2]})
        kept += 1
    return out


def from_report(filename, data, findings):
    """The screenshots of a report file, by finding: {id(finding dict): [...]}.
    Never raises: a document it cannot read gives none."""
    if not data or not str(filename or "").lower().endswith(REPORT_EXTS) or not findings:
        return {}
    try:
        return assign(document_items(filename, data), findings)
    except Exception as e:
        print(f"[VAPT SNAPSHOTS] Screenshots of '{filename}' not read: {type(e).__name__}: {e}", flush=True)
        return {}


# ── stored with the finding ─────────────────────────────────────────────────

def snapshots_dir(report_id):
    return os.path.join(os.getcwd(), "data", "evidence", str(report_id), "snapshots")


def store(report_id, finding_id, data, ext, description="", source="report", source_file="",
          page=None, added_by="", round_no=None):
    """Writes one picture beside the session's evidence; returns its entry."""
    folder = snapshots_dir(report_id)
    os.makedirs(folder, exist_ok=True)
    sid = uuid.uuid4().hex[:12]
    path = os.path.join(folder, f"{finding_id}_{sid}.{ext}")
    with open(path, "wb") as fh:
        fh.write(data)
    return {"id": sid, "file": os.path.abspath(path), "description": str(description or "")[:500],
            "source": source, "source_file": source_file or "", "page": page,
            "added_by": added_by or "", "added_at": datetime.now(timezone.utc).strftime("%d %b %Y"),
            "round": round_no}


def load(raw):
    try:
        data = json.loads(raw) if raw else []
    except (TypeError, ValueError):
        return []
    return [s for s in data if isinstance(s, dict) and s.get("id")] if isinstance(data, list) else []


def dump(entries):
    return json.dumps(entries or [])


# The scan image a finding was read from is its evidence file, not a stored
# copy, so its description has no entry of its own: it is kept among the
# stored ones as {"id": "source", "kind": "caption", "description": ...}.
SOURCE_CAPTION_KIND = "caption"


def is_caption_only(entry):
    return isinstance(entry, dict) and entry.get("kind") == SOURCE_CAPTION_KIND


def source_caption(entries):
    """The auditor's description of the scan image, or "" when there is none."""
    for e in entries or []:
        if is_caption_only(e) and e.get("id") == "source":
            return str(e.get("description") or "")
    return ""


def with_description(entries, snap_id, description):
    """The entries with screenshot `snap_id`'s description set (empty clears
    it), or None when the finding has no such screenshot. The scan image
    ("source") keeps its description in a caption entry."""
    entries = [dict(e) for e in (entries or [])]
    if snap_id == "source":
        entries = [e for e in entries if not (is_caption_only(e) and e.get("id") == "source")]
        if description:
            entries.append({"id": "source", "kind": SOURCE_CAPTION_KIND, "description": description})
        return entries
    for e in entries:
        if e.get("id") == snap_id and not is_caption_only(e):
            e["description"] = description
            return entries
    return None


def public(entry):
    """What the page is told: everything but where the file is on disk."""
    return {k: entry.get(k) for k in ("id", "description", "source", "source_file", "page", "added_by",
                                      "added_at", "round")}
