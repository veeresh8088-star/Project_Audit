# -*- coding: utf-8 -*-
"""The VAPT report's cover (export._vapt_docx_cover), which the Word report on
the owner's template and the programmatic Word report share; the template's PDF
is that Word report rendered.

    pytest dev_only/tests/test_vapt_cover.py -v

The owner, 2026-11-03: the Registered Office / Corporate Office / Report
Submitted by block stood at the top of the Word cover. It belongs along the
foot of the page, where the PDF cover always had it.
"""
import io

from docx import Document
from docx.oxml.ns import qn

import src.backend.reports.export as rx

META = {"brand_firm": "Acme Security Labs", "brand_client": "Bank of Testland",
        "brand_address": "1 Test Road, Pune", "brand_email": "audit@acme.test"}
FINDING = {"control_id": "VAPT-1", "title": "Telnet open", "severity": "MEDIUM", "target": "10.0.0.5:23/tcp",
           "description": "Telnet sends credentials in clear text.", "recommendation": "Disable telnet.",
           "status": "Non-Compliant", "final_result": "NON_COMPLIANT", "source_tool": "Nessus"}

# CT_TblPr's children in the order the schema requires; Word will not open a
# file whose table properties are out of it.
TBLPR_ORDER = ["tblStyle", "tblpPr", "tblOverlap", "bidiVisual", "tblStyleRowBandSize", "tblStyleColBandSize",
               "tblW", "jc", "tblCellSpacing", "tblInd", "tblBorders", "shd", "tblLayout", "tblCellMar",
               "tblLook", "tblCaption", "tblDescription"]


def _cover():
    data = rx._export_vapt_docx("VAPT - shop", [dict(FINDING)], [], "Final", metadata=META)
    doc = Document(io.BytesIO(data if isinstance(data, (bytes, bytearray)) else data.getvalue()))
    body = list(doc.element.body)
    end = next(i for i, el in enumerate(body) if el.tag == qn("w:p") and any(
        br.get(qn("w:type")) == "page" for br in el.iter(qn("w:br"))))
    return body[:end + 1]


def _text(el):
    return " ".join("".join(t.text or "" for t in el.iter(qn("w:t"))).split())


def test_the_offices_stand_along_the_foot_of_the_cover():
    cover = _cover()
    offices = cover[0]
    assert offices.tag == qn("w:tbl")
    text = _text(offices)
    for words in ("Registered Office:", "Corporate Office:", "Report Submitted by:",
                  "Acme Security Labs", "1 Test Road, Pune", "Email: audit@acme.test"):
        assert words in text, words
    place = offices.tblPr.find(qn("w:tblpPr"))
    assert place is not None, "the offices are not positioned: they print where they stand, at the top"
    assert place.get(qn("w:vertAnchor")) == "margin" and place.get(qn("w:tblpYSpec")) == "bottom"
    assert place.get(qn("w:horzAnchor")) == "margin" and place.get(qn("w:tblpXSpec")) == "center"


def test_a_light_rule_runs_above_the_offices():
    offices = _cover()[0]
    rule = offices.tblPr.find(qn("w:tblBorders")).find(qn("w:top"))
    assert rule.get(qn("w:val")) == "single" and rule.get(qn("w:color")) == "C8C8C8"
    # The rule of underscores that stood under the offices at the top is gone.
    assert not any(set(_text(el)) == {"_"} for el in _cover())


def test_the_table_properties_keep_the_schemas_order():
    tbl_pr = _cover()[0].tblPr
    names = [child.tag.split("}")[1] for child in tbl_pr]
    assert names == sorted(names, key=TBLPR_ORDER.index), names


def test_the_title_client_logo_and_date_follow_on_the_same_page():
    texts = [_text(el) for el in _cover()[1:]]
    joined = " ".join(texts)
    assert texts[0], "the title no longer follows the offices table: the table would anchor elsewhere"
    assert "For: Bank of Testland" in joined and "Submitted on:" in joined
