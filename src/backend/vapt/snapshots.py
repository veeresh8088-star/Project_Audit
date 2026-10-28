# -*- coding: utf-8 -*-
"""Screenshots as a VAPT finding's proof of concept.

A penetration-test report proves most findings with a screenshot -- the alert
box, the dumped table, the response in Burp -- and usually says what it shows
in a caption ("Figure 3: ..."). The scan read only the report's text: the
screenshots were OCR'd for words and then dropped, so the finding card and the
reports showed the scanner's text or nothing at all.

Each finding now keeps its screenshots (Finding.poc_snapshots, a JSON list):

  - from the report it was read from: a Word document, a PDF, an HTML report,
    a PowerPoint deck or an Excel workbook. An image belongs to the finding
    whose title last appeared above it in the document (its section, its slide,
    its row); its description is the report's caption beside it, else the
    picture's alt text when that says something;
  - the picture it was read from, when a document is only screenshots (an
    nmap console pasted into Word): each picture is read as the same picture
    uploaded on its own is, and is its finding's proof;
  - added by the auditor on the card, each with its own description.

A screenshot is the proof: the words OCR reads in it are not shown beside it.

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
REPORT_EXTS = (".docx", ".pdf", ".html", ".htm", ".pptx", ".xlsx")
MIN_WIDTH, MIN_HEIGHT = 120, 80          # pixels: icons and logos are smaller
MAX_PER_FINDING = 12
MAX_PER_FILE = 120
MAX_UPLOAD_BYTES = 10 * 1024 * 1024
MAX_PDF_PAGES = 150
PAGE_SCAN_SHARE = 0.5                    # a PDF picture covering this much of its page is the page, scanned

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
    """[("text", str, None[, "cell"]) | ("image", bytes, None, alt)] in
    document order; a table cell's text is marked "cell"."""
    import docx
    from docx.oxml.ns import qn
    doc = docx.Document(io.BytesIO(data))
    items = []

    def paragraph(p, cell=False):
        text = "".join(t.text or "" for t in p.iter(qn("w:t"))).strip()
        if text:
            items.append(("text", text, None, "cell") if cell else ("text", text, None))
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
                paragraph(p, cell=True)
    return items


def _pdf_items(data):
    """Each page's text lines and pictures, top to bottom."""
    import pdfplumber
    from src.backend.shared.file_reader import pdf_page_pictures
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
                # The embedded picture at its own resolution, under PDFium's
                # lock (file_reader.pdf_page_pictures).
                for (x0, top, x1, bottom), png in zip(boxes, pdf_page_pictures(page, boxes, 150)):
                    entries.append((float(top), 1, "image", png))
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
                items.append(("text", text, None, "cell") if node.find_parent(["td", "th"]) else ("text", text, None))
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


def _pptx_items(data):
    """Each slide's words and pictures, its title first, then top to bottom
    (the page is the slide's number); a table cell's text is marked "cell"."""
    from pptx import Presentation
    from pptx.enum.shapes import MSO_SHAPE_TYPE
    prs = Presentation(io.BytesIO(data))
    items = []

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
            if getattr(shape, "has_table", False) and shape.has_table:
                for row in shape.table.rows:
                    for cell in row.cells:
                        if cell.text.strip():
                            items.append(("text", " ".join(cell.text.split()), sno, "cell"))
                continue
            if getattr(shape, "has_text_frame", False) and shape.has_text_frame:
                for para in shape.text_frame.paragraphs:
                    text = "".join(r.text for r in para.runs).strip()
                    if text:
                        items.append(("text", text, sno))
            try:
                blob = shape.image.blob
            except Exception:
                continue                       # not a picture
            alt = ""
            try:
                alt = (shape._element.xpath("./*[1]/p:cNvPr")[0].get("descr") or "").strip()
            except Exception:
                pass
            items.append(("image", blob, sno, alt))
    return items


def _xlsx_items(data, sheet=None):
    """A workbook's cells row by row, each row's text and then the pictures
    anchored in that row (all sheets, or only `sheet`)."""
    import openpyxl
    wb = openpyxl.load_workbook(io.BytesIO(data), data_only=True)
    items = []
    for ws in wb.worksheets:
        if sheet is not None and ws.title != sheet:
            continue
        pictures = {}
        for img in getattr(ws, "_images", None) or []:
            start = getattr(getattr(img, "anchor", None), "_from", None)
            try:
                pictures.setdefault(start.row + 1 if start is not None else None, []).append(img._data())
            except Exception:
                continue
        for row in ws.iter_rows():
            r = row[0].row if row else None
            for c in row:
                if c.value is not None and str(c.value).strip():
                    items.append(("text", " ".join(str(c.value).split()), None, "cell"))
            for blob in pictures.pop(r, []):
                items.append(("image", blob, None, ""))
        for rest in pictures.values():
            items += [("image", blob, None, "") for blob in rest]
    return items


def document_items(filename, data, sheet=None):
    name = str(filename or "").lower()
    if name.endswith(".docx"):
        return _docx_items(data)
    if name.endswith(".pdf"):
        return _pdf_items(data)
    if name.endswith((".html", ".htm")):
        return _html_items(data)
    if name.endswith(".pptx"):
        return _pptx_items(data)
    if name.endswith(".xlsx"):
        return _xlsx_items(data, sheet)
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
        m = _CAPTION_RE.match(alt)            # an HTML figure's caption keeps its number too
        return ((alt[m.end():].strip() or alt) if m else alt)[:300]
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


def from_report(filename, data, findings, sheet=None):
    """The screenshots of a report file, by finding: {id(finding dict): [...]}.
    `sheet`: only that worksheet of a workbook. Never raises: a document it
    cannot read gives none."""
    if not data or not str(filename or "").lower().endswith(REPORT_EXTS) or not findings:
        return {}
    try:
        return assign(document_items(filename, data, sheet), findings)
    except Exception as e:
        print(f"[VAPT SNAPSHOTS] Screenshots of '{filename}' not read: {type(e).__name__}: {e}", flush=True)
        return {}


# ── a document that is only screenshots ─────────────────────────────────────

def pictures_of(filename, data):
    """{"pictures": [{"data", "ext", "description", "page"}], "words": n,
    "text": its own words} -- a document's screenshots in order (no icons, no
    logo repeated on every page) and the words of its own. Never raises."""
    try:
        items = document_items(filename, data)
    except Exception as e:
        print(f"[VAPT SNAPSHOTS] Pictures of '{filename}' not read: {type(e).__name__}: {e}", flush=True)
        return {"pictures": [], "words": 0, "text": ""}
    seen = Counter(hashlib.sha1(it[1]).hexdigest() for it in items if it[0] == "image")
    pictures = []
    for i, it in enumerate(items):
        if it[0] != "image" or seen[hashlib.sha1(it[1]).hexdigest()] > 1 or len(pictures) >= MAX_PER_FILE:
            continue
        conv = as_png_or_jpeg(it[1])
        if not conv or conv[2][0] < MIN_WIDTH or conv[2][1] < MIN_HEIGHT:
            continue
        pictures.append({"data": conv[0], "ext": conv[1], "description": _caption(items, i), "page": it[2]})
    text = "\n".join(str(it[1]) for it in items if it[0] == "text")
    return {"pictures": pictures, "words": len(text.split()), "text": text}


def pdf_picture_kinds(data):
    """(screenshots, scanned pages) of a PDF: a picture covering most of its
    page is the page itself, scanned; a smaller one is a screenshot."""
    import pdfplumber
    shots = scans = 0
    try:
        with pdfplumber.open(io.BytesIO(data)) as pdf:
            for pno, page in enumerate(pdf.pages, 1):
                if pno > MAX_PDF_PAGES:
                    break
                area = float(page.width or 0) * float(page.height or 0) or 1.0
                for im in page.images or []:
                    x0, top, x1, bottom = (im.get(k) for k in ("x0", "top", "x1", "bottom"))
                    if None in (x0, top, x1, bottom) or (x1 - x0) < 40 or (bottom - top) < 30:
                        continue
                    if (x1 - x0) * (bottom - top) / area >= PAGE_SCAN_SHARE:
                        scans += 1
                    else:
                        shots += 1
    except Exception as e:
        print(f"[VAPT SNAPSHOTS] Pictures of a PDF not measured: {type(e).__name__}: {e}", flush=True)
    return shots, scans


# ── a finding's own words in its section ────────────────────────────────────

def section_texts(filename, data, findings):
    """{id(finding): the words under its heading} -- for a report read as
    words and pictures (.pptx, .html): what follows the line naming the
    finding, up to its first picture or the next finding; never a table cell
    or a caption. A finding with no section of its own is left out."""
    try:
        items = document_items(filename, data)
    except Exception as e:
        print(f"[VAPT SNAPSHOTS] Sections of '{filename}' not read: {type(e).__name__}: {e}", flush=True)
        return {}
    titles = sorted(((_norm(f.get("title") if isinstance(f, dict) else getattr(f, "title", "")), f)
                     for f in findings), key=lambda t: -len(t[0]))
    titles = [t for t in titles if len(t[0]) >= 4]
    out, current, taking = {}, None, False
    for it in items:
        if it[0] != "text":
            taking = False                     # a picture ends the description
            continue
        # A row of a table typed with tabs or wide spaces ("Directory listing
        # <tab> Low <tab> https://...") is a table row, not a heading: taken as
        # one, the rows below it became that finding's description.
        if len(re.findall(r"\t+| {3,}", str(it[1]).strip())) >= 2:
            taking = False
            continue
        line = _norm(it[1])
        hit = next((f for t, f in titles if t in line and len(line) <= len(t) + 60), None)
        # A heading opens its section; a table cell does not. A short line in
        # the section that names its own finding ("How SQL injection in login
        # works") is the section's text, not a new heading.
        if hit is not None and not (hit is current and taking and len(it) < 4):
            current, taking = hit, len(it) < 4
            continue
        if current is None or not taking or len(it) > 3 or _CAPTION_RE.match(str(it[1])):
            continue
        out.setdefault(id(current), []).append(" ".join(str(it[1]).split()))
    return {k: "\n".join(v)[:3000] for k, v in out.items() if v}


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
