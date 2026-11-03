# -*- coding: utf-8 -*-
"""Generates AICyberAuditBox_Kompact_Prompts_Settings_Notes.pdf: what was
discussed and built on 22 Oct 2026 -- the Kompact AI meeting notes (how the
tool talks to its LLM, prompt optimisation, how to swap in another engine),
the prompts folder, the .env settings and how each "auto" value is worked out,
where the Python libraries live, the bundle types, and what is still open.

    python dev_only/scripts/docs/generate_session_notes_pdf.py
"""
import os

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas
from reportlab.platypus import (Paragraph, Preformatted, SimpleDocTemplate, Table,
                                TableStyle)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
OUT_FILE = os.path.join(ROOT, "dev_only", "docs", "generated", "AICyberAuditBox_Kompact_Prompts_Settings_Notes.pdf")

FONTS = r"C:\Windows\Fonts"
pdfmetrics.registerFont(TTFont("Body", os.path.join(FONTS, "arial.ttf")))
pdfmetrics.registerFont(TTFont("Body-Bold", os.path.join(FONTS, "arialbd.ttf")))
pdfmetrics.registerFont(TTFont("Body-Italic", os.path.join(FONTS, "ariali.ttf")))
pdfmetrics.registerFont(TTFont("Mono", os.path.join(FONTS, "consola.ttf")))
pdfmetrics.registerFontFamily("Body", normal="Body", bold="Body-Bold", italic="Body-Italic", boldItalic="Body-Bold")

NAVY = colors.HexColor("#1A365D")
BLUE = colors.HexColor("#2B6CB0")
TEXT = colors.HexColor("#2D3748")
MUTED = colors.HexColor("#718096")
BORDER = colors.HexColor("#CBD5E0")
HEAD_BG = colors.HexColor("#E2E8F0")
CODE_BG = colors.HexColor("#EDF2F7")
NOTE_BG = colors.HexColor("#EBF8FF")
WARN_BG = colors.HexColor("#FFFAF0")

S = {
    "title": ParagraphStyle("title", fontName="Body-Bold", fontSize=19, leading=23, textColor=NAVY, spaceAfter=4),
    "sub": ParagraphStyle("sub", fontName="Body", fontSize=10, leading=14, textColor=BLUE, spaceAfter=10),
    "h1": ParagraphStyle("h1", fontName="Body-Bold", fontSize=13.5, leading=17, textColor=NAVY, spaceBefore=10,
                         spaceAfter=6, keepWithNext=True),
    "h2": ParagraphStyle("h2", fontName="Body-Bold", fontSize=11, leading=14, textColor=BLUE, spaceBefore=8,
                         spaceAfter=4, keepWithNext=True),
    "p": ParagraphStyle("p", fontName="Body", fontSize=9.4, leading=13, textColor=TEXT, spaceAfter=4, alignment=TA_LEFT),
    "b": ParagraphStyle("b", fontName="Body", fontSize=9.4, leading=13, textColor=TEXT, leftIndent=12, bulletIndent=3,
                        spaceAfter=2),
    "b2": ParagraphStyle("b2", fontName="Body", fontSize=9.2, leading=12.5, textColor=TEXT, leftIndent=24,
                         bulletIndent=15, spaceAfter=1.5),
    "cell": ParagraphStyle("cell", fontName="Body", fontSize=8.6, leading=11, textColor=TEXT),
    "cellb": ParagraphStyle("cellb", fontName="Body-Bold", fontSize=8.6, leading=11, textColor=NAVY),
    "code": ParagraphStyle("code", fontName="Mono", fontSize=8.2, leading=10.6, textColor=TEXT),
    "note": ParagraphStyle("note", fontName="Body", fontSize=9.2, leading=12.5, textColor=TEXT, backColor=NOTE_BG,
                           borderPadding=6, leftIndent=3, rightIndent=3, spaceBefore=12, spaceAfter=12),
    "warn": ParagraphStyle("warn", fontName="Body", fontSize=9.2, leading=12.5, textColor=TEXT, backColor=WARN_BG,
                           borderPadding=6, leftIndent=3, rightIndent=3, spaceBefore=12, spaceAfter=12),
}


def P(text, style="p"):
    return Paragraph(text, S[style])


def B(text, level=1):
    return Paragraph(text, S["b" if level == 1 else "b2"], bulletText="\u2022" if level == 1 else "\u2013")


def code(text):
    """A code block: monospaced, on a grey panel the width of the text column."""
    t = Table([[Preformatted(text.strip("\n"), S["code"])]], colWidths=[178 * mm])
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), CODE_BG), ("LEFTPADDING", (0, 0), (-1, -1), 6),
                           ("RIGHTPADDING", (0, 0), (-1, -1), 6), ("TOPPADDING", (0, 0), (-1, -1), 5),
                           ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
    t.spaceBefore, t.spaceAfter = 4, 8
    return t


def table(rows, widths, head=True):
    data = [[Paragraph(str(c), S["cellb" if (head and r == 0) else "cell"]) for c in row] for r, row in enumerate(rows)]
    t = Table(data, colWidths=[w * mm for w in widths], repeatRows=1 if head else 0)
    style = [("GRID", (0, 0), (-1, -1), 0.5, BORDER), ("VALIGN", (0, 0), (-1, -1), "TOP"),
             ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
             ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
    if head:
        style.append(("BACKGROUND", (0, 0), (-1, 0), HEAD_BG))
    t.setStyle(TableStyle(style))
    t.spaceBefore, t.spaceAfter = 2, 8
    return t


class NumberedCanvas(canvas.Canvas):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._pages = []

    def showPage(self):
        self._pages.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self._pages)
        for state in self._pages:
            self.__dict__.update(state)
            self.saveState()
            self.setFont("Body", 7.5)
            self.setFillColor(MUTED)
            if self._pageNumber > 1:
                self.drawString(16 * mm, 287 * mm, "AISecurityAuditOps \u2014 Kompact AI, prompts, settings and sizing (22 Oct 2026)")
            self.setStrokeColor(BORDER)
            self.line(16 * mm, 12 * mm, 194 * mm, 12 * mm)
            self.drawString(16 * mm, 8 * mm, "Dhiware Technologies Pvt Ltd \u2014 internal")
            self.drawRightString(194 * mm, 8 * mm, f"Page {self._pageNumber} of {total}")
            self.restoreState()
            super().showPage()
        super().save()


def story():
    st = []
    st.append(P("AISecurityAuditOps \u2014 Kompact AI, prompts, settings and sizing", "title"))
    st.append(P("What was discussed and built on 22 October 2026, for the Kompact AI meeting and for reference. "
                "Every number and path below was read from the code or measured on the test VM.", "sub"))

    # ── 1 ──────────────────────────────────────────────────────────────────
    st.append(P("1. What was done today", "h1"))
    st.append(table([
        ["Change", "What it means", "Tested"],
        ["Import manual findings reads scanner reports",
         "A Burp (PortSwigger), Nessus, OpenVAS or ZAP report uploaded to <b>Import manual findings</b> is read "
         "the way a scan reads it. Your PortSwigger PDF: 35 vulnerabilities (12 High, 5 Low, 18 Info), exactly as "
         "written; no CVSS or text made up. Tools that rate nothing (Nmap, Nikto) are not imported.",
         "End to end 23/23 with your PortSwigger PDF"],
        ["Burp look-alike pairs kept",
         "Burp 7.1/7.2 and 15.1/15.2 share a name and URL but are different issues; both are now kept.",
         "Unit tests; import twice = 'already in this session'"],
        ["Large-page memory fix",
         "Screenshots are cut from only their own area of a page, not the whole 657-inch page "
         "(was ~2 GB, could crash a small server).", "Pixel check: same picture"],
        ["Every setting in .env",
         "run_all.bat reads every line of .env; values in use are written out, <b>auto</b> where the machine "
         "works it out; it prints the settings it chose at start. Unused Ollama settings removed.",
         "17/17 end to end; launcher identical to before"],
        ["All prompts in one folder",
         "The 13 prompts moved word for word into <b>src/backend/prompts/</b>; their text is pinned by a test.",
         "33/33 identical; same 15 prompts sent by old and new app"],
    ], [42, 98, 38]))
    st.append(P("Full test suite: <b>1837 passed, 0 failed</b> (86 skipped). Nothing is committed or pushed yet. "
                "The app on :8000 must be restarted to run the new code.", "note"))

    st.append(P("1.1 How Import manual findings works (no AI)", "h2"))
    for t in ("You upload your report (Word, PDF, Excel or CSV) on <b>Audit Records &amp; Findings</b>.",
              "Plain code reads each vulnerability: name, severity, host/URL, description, proof of concept, fix, "
              "screenshots. If it is a scanner's own report, that scanner's parser reads it.",
              "You see a preview and tick what to merge. Nothing is added before you merge.",
              "Merged findings are saved as <b>Manual entry</b> and print in the final report on the same template "
              "as the tool's findings.",
              "Only two automatic steps: each finding is filed under an ISO control and risk category by fixed "
              "keyword rules (not AI), and the AI-written executive summary of that version is dropped, because it "
              "no longer matches the findings."):
        st.append(B(t))

    # ── 2 ──────────────────────────────────────────────────────────────────
    st.append(P("2. How the tool talks to the LLM today (llama.cpp)", "h1"))
    st.append(table([
        ["Port", "Model", "Job"],
        ["11434", "Gemma 4 12B (GGUF Q8_0); E4B Q4 as the faster fallback", "Writes findings and answers"],
        ["11435", "nomic-embed-text v1.5 (GGUF f16)", "Turns document chunks into vectors for search"],
    ], [18, 90, 70]))
    st.append(P("Started by <b>run_all.bat</b> (Windows) or <b>release/docker/llm-entrypoint.sh</b> (Docker). "
                "llama-server flags: <font face='Mono'>-c</font> (context pool), <font face='Mono'>-np</font> "
                "(slots), <font face='Mono'>-t</font> (threads), <font face='Mono'>--cont-batching</font>, "
                "<font face='Mono'>--flash-attn on</font>, <font face='Mono'>--kv-unified</font>, 8-bit KV cache."))
    st.append(P("Every model call goes through <b>src/backend/ai/client.py</b> as plain HTTP:"))
    st.append(table([
        ["What", "Endpoint", "Code"],
        ["Get an answer (streamed)", "POST /completion", "query_llm"],
        ["Embeddings", "POST /embedding (falls back to /v1/embeddings)", "get_embedding"],
        ["Context size per request", "GET /props", "get_real_num_ctx"],
        ["Count tokens", "POST /tokenize", "count_tokens"],
        ["Busy slots", "GET /slots", "src/backend/ai/slots.py"],
        ["Is the server up", "GET /health", "jobs/runner.py (before an ISO run)"],
    ], [48, 72, 58]))
    st.append(P("Each request: temperature 0 (same evidence gives the same verdict), Gemma's chat template, "
                "stop words so the answer ends at its closing XML tag, streamed so a slow answer is told from a dead "
                "one. A slot pool keeps parallel audits from overloading the server."))

    st.append(P("2.1 Prompt optimisation we already do", "h2"))
    for t in ("<b>Retrieve first, then prompt.</b> Documents are cut into chunks of up to 2,000 characters with their "
              "section heading; for each control the best 12 per file are picked by keyword search (BM25), vector "
              "search and a reranker model; separate passes for policy text and for evidence. "
              "(src/backend/iso/search.py)",
              "<b>A token budget per prompt.</b> About 20% of the context (at most 1,536 tokens) is kept for the "
              "answer; the evidence is trimmed to fit, and the finished prompt is checked again before it is sent.",
              "<b>Short structured answers.</b> The model answers in XML tags and stops at the closing tag, so no "
              "tokens are wasted and the reply parses reliably.",
              "<b>Code checks the answer, not more AI calls.</b> retrieve \u2192 generate \u2192 validate \u2192 "
              "reflect: validation is code (the quote must be in the document, exactly or 85% fuzzy; values must "
              "agree, e.g. 'NTP: yes' vs 'no'); the extra reflect call runs only when validation fails.",
              "<b>AI only where it is needed.</b> VAPT parsing, severities and the manual import are plain code; "
              "the AI only writes optional remediation text and summaries.",
              "<b>Lesson learned.</b> Telling the model 'be brief, don't restate the evidence' made it flip correct "
              "verdicts. Let it reason fully, shorten the text afterwards."):
        st.append(B(t))

    st.append(P("2.2 Where the prompts are now: src/backend/prompts/", "h2"))
    st.append(table([
        ["File", "Prompts", "Sent by"],
        ["audit_judge.py", "GENERATOR (Selective / automatic scope), EXCEL_SCOPING_JUDGE (Control scope), "
                           "RAG_QA (Checklist scope), REFLECTION, VAPT_GENERATOR, VAPT_REFLECTION",
         "iso/prompts.py chains"],
        ["evidence.py", "CONTEXT_SUMMARY (evidence scope at run start), EVIDENCE_TOPICS (automatic scope)",
         "jobs/runner.py"],
        ["vapt_report.py", "REMEDIATION_POINTWISE (VAPT AI fixes), REMEDIATION (PQC AI fixes), "
                           "EXECUTIVE_SUMMARY, PQC_EXECUTIVE_SUMMARY", "vapt/fixes.py, vapt/summary.py"],
        ["assistant.py", "ASSISTANT_PROMPT (the chat) and APP_GUIDE (the screens it explains)", "api/audit.py"],
    ], [28, 102, 48]))
    st.append(P("<b>__init__.py</b> lists all 13. <b>dev_only/tests/test_prompts_in_one_place.py</b> pins each prompt's "
                "text: to change one, edit it there, confirm with a live run, then update its pin. This is the "
                "standard practice (prompts kept apart from code, versioned in git, tested before a change)."))

    # ── 3 ──────────────────────────────────────────────────────────────────
    st.append(P("3. Replacing llama.cpp with Kompact AI", "h1"))
    st.append(P("<b>Case 1 \u2014 their server speaks llama.cpp's API</b> (<font face='Mono'>/completion</font>): "
                "only settings change, no code. <b>Case 2 \u2014 only the OpenAI API</b> "
                "(<font face='Mono'>/v1/chat/completions</font>): a small change in src/backend/ai/client.py "
                "(messages instead of prompt, max_tokens instead of n_predict, OpenAI streaming), best behind a "
                "setting so llama.cpp stays the default."))
    st.append(P("3.1 Steps when they give an exe", "h2"))
    for t in ("Start their exe on a free port, e.g. 11436 (their port and flags).",
              "Check it answers the way our tool calls it:"):
        st.append(B(t))
    st.append(code('curl http://127.0.0.1:11436/completion -d "{\\"prompt\\":\\"Say hello\\",\\"n_predict\\":20,\\"temperature\\":0}"'))
    for t in ("Text back = Case 1. 404 = Case 2 (code change needed).",
              "In <b>.env</b> set <font face='Mono'>LLM_HOSTS=http://127.0.0.1:11436</font>. run_all.bat then does "
              "not start llama.cpp's own LLM server (no 12 GB held for nothing).",
              "Embeddings: if they give an embedding exe, set <font face='Mono'>EMBEDDING_HOST</font>; otherwise "
              "llama.cpp's nomic server on 11435 keeps running beside their engine.",
              "If their server does not report its context size (/props), set LLM_NUM_CTX to a number (e.g. 32768).",
              "Restart run_all.bat and run one small audit: a finding comes back, the verdict is right, note the speed.",
              "Customer machines (Docker): their image replaces the llm / llm-embed containers; the compose file "
              "points the app at it. A separate step for later."):
        st.append(B(t))
    st.append(P("Tested here with a stand-in server on port 11436: the AI assistant's answer came from it, and "
                "llama.cpp's LLM server was not started.", "note"))

    st.append(P("3.2 What the Kompact team needs to know about our tool", "h2"))
    for t in ("Offline, air-gapped appliance (ISO 27001, NIST, SOC 2, DPDP, VAPT, PQC); the engine must run fully "
              "on the box, on CPU. Five Docker services: database, Redis, app, llm, llm-embed \u2014 theirs replaces "
              "llm and llm-embed.",
              "Models: Gemma 4 12B GGUF Q8_0 (answers), nomic-embed-text v1.5 (embeddings).",
              "The app needs: completion (prompt in, text out, streamed) with temperature 0, a maximum answer "
              "length and stop words; embeddings (text in, vector out); several requests at once. Nice to have: "
              "context size, token counter, health check, busy-slot count.",
              "Prompts are a few thousand tokens (document extracts + instructions), up to 32k tokens of context per "
              "request; answers are short XML. Same evidence must give the same verdict.",
              "Everything ships inside the customer bundle: model files, libraries and licence; nothing downloaded "
              "at the customer's site."):
        st.append(B(t))
    st.append(P("3.3 Questions to ask them", "h2"))
    for t in ("Is your API llama.cpp-compatible (/completion) or OpenAI-compatible (/v1/chat/completions)?",
              "Do you run GGUF models \u2014 Gemma 4 12B and nomic-embed?",
              "Stop words, streaming and temperature 0 supported?",
              "On a CPU-only server like ours: tokens per second, and how many requests at once?",
              "Can it ship as an offline Docker image inside our bundle, and how is it licensed?"):
        st.append(B(t))
    st.append(P("Found, not fixed (waiting for your OK): if the engine named in LLM_HOSTS is down when an ISO audit "
                "starts, the app tries to start llama.cpp's 12B model on 11434 by itself \u2014 about 12 GB of RAM "
                "used for nothing, and the audit still stops as 'offline'.", "warn"))

    # ── 4 ──────────────────────────────────────────────────────────────────
    st.append(P("4. Settings: .env", "h1"))
    st.append(P("Standard practice: one <b>.env</b> in the project's main folder (never committed), holding the values "
                "that machine runs with, and a committed <b>.env.example</b> as the documented template. Passwords "
                "on production servers go in a secret manager. Your .env now lists every value in use; "
                "<b>auto</b> means run_all.bat works it out on this machine and prints what it chose at start."))
    st.append(table([
        ["Setting", "Value now", "Meaning"],
        ["POSTGRES_PASSWORD", "(your password)", "ShaktiDB password"],
        ["LLM_HOSTS", "http://127.0.0.1:11434", "The answer model. Change the port for Kompact AI."],
        ["EMBEDDING_HOST", "http://127.0.0.1:11435", "The embedding model"],
        ["MIN_CTX_PER_REQUEST", "32768", "Context per request, in tokens"],
        ["LLM_NUM_CTX", "auto (= 32768)", "What the app sizes its prompts against"],
        ["LLM_SLOTS", "auto (= 4 here)", "Parallel requests in llama.cpp"],
        ["LLM_THREADS / EMBED_THREADS", "auto (= 8 here)", "CPU threads for the two servers"],
        ["MODEL_FILE / EMBED_FILE", "auto", "Gemma 4 12B (else E4B) / nomic in engines\\models"],
        ["REDIS_PORT", "6380", "Live progress and metrics"],
        ["RESOURCE_GUARD_CRITICAL_PERCENT", "2", "Audits pause below 2% RAM free"],
        ["RESOURCE_GUARD_CRITICAL_FLOOR_GB", "0.5", "... or below 0.5 GB free"],
        ["RESOURCE_GUARD_WARN_PERCENT", "5", "A warning below 5% free"],
    ], [67, 40, 71]))
    st.append(P("Customer machines keep their own .env beside the compose file (made by the installer); the compose "
                "file sets the app's LLM addresses itself. Write KEY=VALUE with no spaces around '='; restart "
                "run_all.bat after a change."))

    # ── 5 ──────────────────────────────────────────────────────────────────
    st.append(P("5. How the 'auto' values and the audit limit are worked out", "h1"))
    st.append(P("Numbers in brackets: the test VM \u2014 4 physical / 8 logical cores, 31.9 GB RAM, 25.0 GB free, "
                "the 12B model file 11.8 GB."))
    st.append(P("5.1 Context per request", "h2"))
    for t in ("MIN_CTX_PER_REQUEST = 32768 tokens: a fixed choice, the same on every machine.",
              "LLM_NUM_CTX = auto = MIN_CTX_PER_REQUEST (32768).",
              "Room kept for the answer = min(1536, max(768, 20% of 32768)) = 1536 tokens.",
              "Overhead = template + 26 (chat wrapper) + the control's fields + feedback examples + 1536 + 300 (margin).",
              "Evidence allowed = 32768 \u2212 overhead; retrieval aims at 70% of it. Before sending, a prompt over "
              "max(3000, 32768 \u2212 1536 \u2212 200) = 31032 tokens has its evidence trimmed."):
        st.append(B(t))
    st.append(P("5.2 Parallel slots (LLM_SLOTS = auto), run_all.bat", "h2"))
    st.append(code("""memory per slot = (32768 / 1024) x 0.12 GB x 0.5 (8-bit cache) = 1.92 GB
budget          = min(free RAM, 85% of total RAM)           [min(25.0, 27.1) = 25.0]
usable          = budget - model file size - 2.5 GB        [25.0 - 11.8 - 2.5 = 10.7]
RAM_SLOTS       = floor(usable / 1.92), at least 1         [5]
LLM_SLOTS       = min(physical cores, RAM_SLOTS)           [min(4, 5) = 4]
context pool -c = LLM_SLOTS x 32768, shared (--kv-unified) [131072]"""))
    st.append(P("Docker (customers), llm-entrypoint.sh: slots = floor((total RAM x 0.85 \u2212 12.5 GB model \u2212 8 GB "
                "for the rest of the stack) / 1.92), at least 1, at most the CPU count. A 32 GB server gets 3 slots."))
    st.append(P("5.3 Threads and model files", "h2"))
    st.append(B("LLM_THREADS = EMBED_THREADS = auto = logical CPUs [8]."))
    st.append(B("MODEL_FILE = auto: Gemma 4 12B in engines\\models, else E4B. EMBED_FILE = auto: nomic in engines\\models."))
    st.append(P("5.4 How many audits run at once", "h2"))
    st.append(P("Logins and accounts are not limited. What is limited is audits running at the "
                "same time (src/backend/ai/sizing.py, checked in /audit/start):"))
    st.append(code("""hardware limit = max(2, min(physical cores / 2, llama.cpp slots))
               = max(2, min(4 / 2, 4)) = 2 on the test VM
per auditor    = 2 at once (MAX_AUDITS_PER_AUDITOR)
licence seats  = min(hardware limit, seats), only when AUDITBOX_ENFORCE_ENTITLEMENTS=1 (off now)"""))
    for t in ("2 = cores per audit (CORES_PER_AUDIT), measured: on a 4-core box, 3 audits at once never finished.",
              "The slot count is read live from llama.cpp's /slots once it is running.",
              "When full, the next audit is refused with the reason (cores, slots or licence) and what would raise it.",
              "Overrides: MAX_CONCURRENT_AUDITS (a number) replaces the hardware limit; CORES_PER_AUDIT changes the 2. "
              "These three are not in .env yet (offered: MAX_CONCURRENT_AUDITS=auto, CORES_PER_AUDIT=2, "
              "MAX_AUDITS_PER_AUDITOR=2)."):
        st.append(B(t))

    # ── 6 ──────────────────────────────────────────────────────────────────
    st.append(P("6. Python libraries and bundles", "h1"))
    st.append(P("6.1 Where the libraries are", "h2"))
    st.append(table([
        ["What", "Test VM (Windows)", "Customer (Docker)"],
        ["Python", "3.11.9 at C:\\Users\\azureuser\\AppData\\Local\\Programs\\Python\\Python311", "python:3.11-slim image"],
        ["Libraries (~140)", "...\\Python311\\Lib\\site-packages (no venv)",
         "/home/appuser/.local inside the app image, installed at build time"],
        ["Which ones", "requirements.txt (52 lines) and requirements.lock.txt (exact versions, 137 lines)",
         "the same requirements.txt"],
        ["OCR / reranker models", "C:\\Users\\azureuser\\.cache\\doctr and \\.cache\\huggingface",
         "/home/appuser/.cache/... in the image (from release/docker/cache, ~1.6 GB)"],
        ["The LLM", "engines\\models (.gguf), run by engines\\llama", "the llm / llm-embed images"],
        ["Our code", "src\\ (Python files)", "compiled by Nuitka into one .so (no .py source shipped)"],
    ], [30, 76, 72]))
    st.append(P("Usual practice on a development machine is a per-project virtual environment (venv); this VM "
                "installs for the whole Python. The customer image is already isolated."))
    st.append(P("6.2 Bundle types (release/bundle/build_customer_bundle.py or Release Studio)", "h2"))
    st.append(table([
        ["Bundle", "Size", "Contents", "Libraries"],
        ["Full (first install, offline)", "~8 GB, one .tar",
         "Every image (app, LLM + embedding with models, database, Redis) by docker save", "Inside the app image"],
        ["Delta (site on an older version)", "~2 GB", "New app image + the LLM start script as a file",
         "Inside the new app image"],
        ["Patch (code change, the usual case)", "~6 MB", "Only src/ and config/; rebuilt on the customer's app image",
         "Reused from the image they have"],
    ], [42, 24, 70, 42]))
    st.append(P("If requirements.txt changes (a library added or upgraded), a patch is not enough: send a delta or "
                "full bundle, because the libraries live in the image's lower layers.", "note"))

    # ── 7 ──────────────────────────────────────────────────────────────────
    st.append(P("7. Still open", "h1"))
    st.append(table([
        ["Item", "Status"],
        ["'Edit description' button for screenshots (caption optional, shows in the card and reports)",
         "Planned, waiting for your OK"],
        ["Kompact-down fix: do not start llama.cpp's 12B when LLM_HOSTS names another engine", "Waiting for your OK"],
        ["Add MAX_CONCURRENT_AUDITS, CORES_PER_AUDIT, MAX_AUDITS_PER_AUDITOR to .env", "Offered"],
        ["Commit to feature/vapt-retest, copy to Developer and main, push to testing", "When you say 'push'"],
        ["Restart the app on :8000 so it runs the new code", "Your call (stops any audit running)"],
    ], [128, 50]))
    return st


def main():
    os.makedirs(os.path.dirname(OUT_FILE), exist_ok=True)
    doc = SimpleDocTemplate(OUT_FILE, pagesize=A4, leftMargin=16 * mm, rightMargin=16 * mm, topMargin=17 * mm,
                            bottomMargin=17 * mm, title="AISecurityAuditOps - Kompact AI, prompts, settings and sizing",
                            author="Dhiware Technologies Pvt Ltd")
    doc.build(story(), canvasmaker=NumberedCanvas)
    print(OUT_FILE)


if __name__ == "__main__":
    main()
