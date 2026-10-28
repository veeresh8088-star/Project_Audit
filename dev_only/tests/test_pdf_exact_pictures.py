# -*- coding: utf-8 -*-
"""A PDF's screenshots are the pictures the PDF holds, at their own resolution.

    pytest dev_only/tests/test_pdf_exact_pictures.py -v

A finding's snapshot from a PDF was cut from the page drawn at 150 dpi
(file_reader.pdf_page_crops): a 1600-pixel screenshot set four inches wide
kept 600 pixels and its text came out blurred on the card and in the report.
file_reader.pdf_page_pictures takes the embedded image itself; a Word,
PowerPoint, Excel or HTML report's pictures were already taken as they are.
"""
import io

import numpy as np
import pdfplumber
from PIL import Image, ImageDraw
from reportlab.lib.pagesizes import A4
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen import canvas

import src.backend.shared.file_reader as fr
from src.backend.vapt import snapshots


def _screenshot(w=1600, h=900, mode="RGB"):
    """A picture with fine detail: one-pixel lines and small text."""
    im = Image.new(mode, (w, h), (255, 255, 255, 255) if mode == "RGBA" else "white")
    d = ImageDraw.Draw(im)
    for x in range(0, w, 3):
        d.line([(x, 0), (x, h // 3)], fill=(0, 0, 0, 255) if mode == "RGBA" else "black")
    for y in range(h // 3, h, 14):
        d.text((10, y), "HTTP/1.1 503 Service Unavailable  x-frame-options: SameOrigin  " * 3,
               fill=(20, 20, 20, 255) if mode == "RGBA" else "black")
    return im


def _pdf(images, width_in=4.0):
    """A page with each image placed `width_in` inches wide, one under another."""
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    y = A4[1] - 72
    for im in images:
        w = width_in * 72
        h = w * im.size[1] / im.size[0]
        y -= h + 20
        c.drawString(72, y + h + 6, "Figure: the response")
        c.drawImage(ImageReader(im), 72, y, width=w, height=h, mask="auto")
    c.save()
    return buf.getvalue()


def _pictures(data):
    return [it[1] for it in snapshots._pdf_items(data) if it[0] == "image"]


def test_a_pdf_screenshot_is_the_picture_itself_not_the_page_drawn_at_150_dpi():
    shot = _screenshot()
    (png,) = _pictures(_pdf([shot]))
    got = Image.open(io.BytesIO(png)).convert("RGB")
    assert got.size == shot.size                                   # 1600 x 900, not 600 x 338
    assert np.array_equal(np.asarray(got), np.asarray(shot))       # every pixel as it was put in


def test_transparency_and_several_pictures_on_a_page():
    a, b = _screenshot(800, 400, "RGBA"), _screenshot(1200, 500)
    got = [Image.open(io.BytesIO(p)) for p in _pictures(_pdf([a, b], width_in=3.0))]
    assert [g.size for g in got] == [a.size, b.size]
    assert np.array_equal(np.asarray(got[1].convert("RGB")), np.asarray(b))


def test_the_import_takes_the_same_picture():
    from src.backend.vapt import manual_report
    shot = _screenshot()
    blocks = manual_report._pdf_blocks(_pdf([shot]))
    pngs = [img[0] for page in (blocks if isinstance(blocks, list) else [blocks]) for b in
            (page if isinstance(page, list) else [page]) if isinstance(b, dict) for img in b.get("images") or []]
    assert pngs and Image.open(io.BytesIO(pngs[0])).size == shot.size


def test_a_picture_too_large_is_still_cut_from_the_page(monkeypatch):
    data = _pdf([_screenshot()])
    monkeypatch.setattr(fr, "_OCR_MAX_PIXELS", 1_000_000)          # the 1.44 M-pixel picture is now too large
    with pdfplumber.open(io.BytesIO(data)) as pdf:
        page = pdf.pages[0]
        boxes = [(i["x0"], i["top"], i["x1"], i["bottom"]) for i in page.images]
        (png,) = fr.pdf_page_pictures(page, boxes, 150)
    w, h = Image.open(io.BytesIO(png)).size
    assert abs(w - 600) <= 2 and abs(h - 338) <= 2                 # 4 inches at 150 dpi


def test_a_pdf_pdfium_cannot_read_still_gives_the_page_cut(monkeypatch):
    import pypdfium2
    data = _pdf([_screenshot()])

    def broken(*a, **k):
        raise RuntimeError("cannot open")
    with pdfplumber.open(io.BytesIO(data)) as pdf:
        page = pdf.pages[0]
        boxes = [(i["x0"], i["top"], i["x1"], i["bottom"]) for i in page.images]
        crops = fr.pdf_page_crops(page, boxes, 150)                 # before PDFium is broken
        monkeypatch.setattr(pypdfium2, "PdfDocument", broken)
        monkeypatch.setattr(fr, "pdf_page_crops", lambda p, b, r: crops)
        (png,) = fr.pdf_page_pictures(page, boxes, 150)
    assert Image.open(io.BytesIO(png)).size == crops[0].size
