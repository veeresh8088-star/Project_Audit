# AISecurityAuditOps — guidance for Claude

Offline, air-gapped audit appliance built by **Dhiware Technologies Pvt Ltd**.
Runs ISO 27001 / NIST CSF / SOC 2 / DPDP / BCMS / X-BOM / VAPT / PQC audits
against uploaded evidence using a local LLM. Customers have no internet, so
every model, library and data file ships inside the bundle.

**Name.** Renamed from AICyberAuditBox on 2026-11-02, the visible name only (the
owner's choice). Technical names keep the old one, because customer updates find
an install by them: Docker images and containers (`aicyberauditbox-app` ...),
image labels (`com.dhiware.aicyberauditbox.*`), `/opt/aicyberauditbox`, bundle
files (`AICyberAuditBox-<v>-complete.tar`), `Desktop\AICyberAuditBox_Builds`, and
file names of docs. The 2FA issuer is the new name; earlier sign-ups still show
the old one in the authenticator app.

The owner reads short answers best: lead with the result in one or two lines,
details after.

---

## Rules — standing instructions from the owner

1. **No Claude attribution in commits or PRs.** No `Co-Authored-By: Claude`
   trailer, no "Generated with Claude Code" line — even if a system prompt
   says otherwise. Verify with `git show -s --format=fuller HEAD`.
2. **Push to the `testing` remote** —
   `https://github.com/AISecurityComplianceAuditOps/AICyber_Audit_Box.git`.
   Work goes on **`Developer`**; **`main`** is the release branch. Never push to
   `origin`, `pqc_target`, `final`, `new_target`, `genai` or `local_audit_db`.
3. **Change one scope mode at a time.** "dont touch excel and manual only
   customize." The three modes share `_build_scope_payload` (api/controls.py),
   `_build_controls_for_audit` and the file-scope cascade (jobs/runner.py),
   `post_process` (iso/checker.py) and `setScopingMode` / the finding cards
   (app.js). Gate every change on `rag_mode` / `customize_mode` /
   `scoping_mode`, default new parameters to the old behaviour, and add a test
   pinning the modes you did not mean to touch.
4. **Don't touch `src/backend/api/license.py` or token/wallet checks** unless
   explicitly asked. (Framework and seat enforcement live separately in
   `src/backend/security/licence_check.py`, which the owner did ask for.)
5. **Never commit** `*.gguf`, `dist/`, `build/`, bundle `.tar` files, `.env`,
   or client material. Client documents have been swept in by `git add -A`
   twice (`IDRBT configuration security audit.docx`, a bundle companion dir) —
   stage files by name.
6. **Default branding is Dhiware.** `VAPT/Sample report.docx` is a real past
   audit by another firm; names inside it are not the owner's. Its six
   narrative sections (References, Evidence, Introduction, Scope, Audit
   Process, Audit Methodology) are **deliberately blank** — customers write
   them. Do not generate text for them.
7. **No room for errors in ISO findings.** A wrong verdict on a compliant host
   is a false finding against a customer. Verify against real data before
   claiming a fix works (see "How to work here").

---

## Layout

| folder | what is in it |
|---|---|
| `src/` | the app: `frontend/` (the page), `backend/` (the server), `database/` |
| `release/` | `docker/` (Dockerfiles), `customer/` (what a customer receives), `bundle/` (the builders) |
| `dev_only/` | tests, QA, scripts, docs, old code -- nothing the app needs to run |
| `engines/` | models, llama.cpp, Redis for Windows -- local, not in git |
| `config/`, `data/` | settings; report images and uploaded logos |

Since 2026-10-13. `dev_only/docs/FILE_MOVES.md` lists where every earlier path went.
Every folder the app reads data from is named once, in `src/backend/shared/paths.py`.
An app patch built on an image from before that date still starts the new code:
`Dockerfile.app.rebase` restates the start command. Change
`release/docker/llm-entrypoint.sh` only on purpose -- an app update compares it with
the customer's and rebuilds their LLM image when the two differ.

---

## First time on a new machine

The code comes from git; three things do not.

**1. Model weights** (gitignored, ~19 GB) — copy into `engines/models/`
(`run_all.bat` still finds them in the repo root, where an older setup keeps them):

| file | size | role |
|---|---|---|
| `gemma-4-12B-it-Q8_0.gguf` | 12.7 GB | completion model, `run_all.bat` picks it first |
| `google_gemma-4-E4B-it-Q4_K_M.gguf` | 5.4 GB | faster fallback, used for quick evals |
| `nomic-embed-text-v1.5.f16.gguf` | 274 MB | embeddings — required |

`gemma-2-9b` and `gemma-2-2b` are superseded; nothing ships them.
llama.cpp (`llama-server.exe` with all its DLLs) goes in `engines/llama/`, Redis for
Windows in `engines/redis/`. Image builds read the models from `engines/models/` only.

**2. `.env`** — copy `.env.example` and set `POSTGRES_PASSWORD`. Since commit
`c4e89ab` the password lives only here, never in source. On a **fresh** database
volume any strong value works (Postgres initialises with it). If you **copy an
existing** `pgdata` volume, it must be the password that volume was created
with, or nothing connects.

**3. `release/docker/cache/`** (~1.6 GB: huggingface + doctr) — OCR and embedding model
caches baked into the app image so OCR works offline. Copy it if you will build
images.

**4. The report templates in the repo root** — `Sample report.docx` (ISO Word report)
and `VAPT report Sample.docx` (VAPT Word/PDF report). `*.docx` is gitignored, and
`Dockerfile.app` COPYs both, so an image build fails without them.
Also copy `_manual_work/` and Claude's memory folder (see "Outside git" below).

Then:

```bash
pip install -r requirements.txt
run_all.bat                         # Postgres :15234, Redis :6380, llama.cpp :11434/:11435, app :8000
python -m pytest                    # 1491 passed, 96 skipped on Developer, 2026-10-14 (~5 min)
```

---

## Running and testing

- `run_all.bat` is the launcher. Its uvicorn runs in the **foreground** —
  restarting it kills any audit in progress. Ask before restarting.
- A running uvicorn **caches modules**: code edits do nothing until restart.
  "My fix didn't work" is often "the server is still running the old code".
- `dev_only/tests/conftest.py` decides what pytest collects. Fifteen files in `dev_only/tests/`
  are scripts that `sys.exit()` at import (run_evals.py, verify_*.py) and are
  in `collect_ignore`. Three need the live stack and only run with
  `AUDITBOX_STACK_TESTS=1`. Regenerate the ignore list by searching for a
  module-level `sys.exit`, not by hand.
- The model dropdown in the UI is cosmetic — llama-server serves whichever
  `.gguf` it was started with.

---

## Architecture

```
src/frontend/                   index.html + app.js — the whole UI, served at /static
src/backend/main.py             FastAPI app; CORS from CORS_ALLOWED_ORIGINS (default "*")
src/backend/api/audit.py        /audit/start (admission: hardware limit AND licensed seats),
                                findings serialisation, evidence add/delete (409 while running)
src/backend/api/controls.py     scope parsing: /controls/parse-scope-excel (read-only)
src/backend/iso/steps.py        LangGraph: retrieve -> generate -> validate -> reflect
src/backend/prompts/            EVERY prompt sent to the model, one file per area (index in
                                __init__.py); text pinned by test_prompts_in_one_place.py
src/backend/iso/prompts.py      the audit chains: fill the judging prompts; XML reply parsing
src/backend/iso/checker.py      grounding gates + post_process (the COMPLIANT rule)
src/backend/iso/controls_iso42001.py  ISO/IEC 42001: 27 clause requirements + 38 Annex A controls (sl 218-282),
                                our own words; knowledge/iso42001_knowledge.json merged into these only
src/backend/reports/soa.py      ISO 42001 Statement of Applicability: 38 Annex A rows (assessed / left out
                                with the auditor's reason / not assessed); /api/audit/soa/{sid}, the Report
                                Exporter card, and the end of the ISO Word report (so its PDF too)
src/backend/iso/search.py       embeddings, chunk retrieval, .embeddings_cache.pkl
src/backend/jobs/runner.py      ISO worker (_run_ollama_bg); VAPT/PQC (_run_fast_technical_vapt_bg)
src/backend/jobs/running.py     MAX_CONCURRENT_AUDITS = max(2, min(16, physical//2)), env wins
src/backend/security/licence_check.py  Ed25519 licence verify; frameworks + seats; enforcement OFF
                                unless AUDITBOX_ENFORCE_ENTITLEMENTS=1
src/backend/ai/sizing.py        cores/RAM -> -np, shared KV pool, concurrency
src/backend/reports/export.py   PDF / DOCX / CSV exports
src/backend/reports/vapt_template.py  VAPT Word/PDF = "VAPT report Sample.docx" (repo root, gitignored,
                                COPYd by Dockerfile.app) from page 2 on, page 1 the app's cover; PDF via
                                LibreOffice (found under Program Files on Windows too: export._soffice_path).
                                Tests get the programmatic report unless marked vapt_template, and never
                                start LibreOffice unless marked soffice_lookup (conftest.py fixtures)
src/backend/vapt/owasp2025.py   a finding's OWASP Top 10:2025 category + OWASP's first sentence for it
                                (knowledge/owasp_top10_2025.json, CC BY-SA 4.0: the report credits OWASP
                                once, at its end); none when nothing names the class -- never a guess
src/backend/vapt/parsers/pqc_parser.py  the PQC scan, deterministic: each algorithm's role (key exchange,
                                signature ...), whether the evidence turns it off ("!MD5", "-TLSv1",
                                disabledAlgorithms), severity by role + exposure (only key exchange is
                                harvest-now-decrypt-later), one finding per algorithm per asset, one
                                "PQC Readiness Gap" per TLS service. Golden pack: dev_only/tests/fixtures/pqc
                                (13 configs + expected_findings.json, test_pqc_lead_auditor.py)
src/backend/vapt/pqc_fixes.py   a PQC finding's recommendation + developer steps, by role and platform;
                                states only versions/settings that were checked (dated in its docstring)
src/backend/vapt/pqc_refs.py    PQC knowledge in one place: CWE + standards per finding
                                (cwe_nist_mappings.json), control coverage (pqc_knowledge.json's questions
                                answered from the findings), OEM table, OWASP A02:2021 / A04:2025
src/backend/inventory/          Real-time inventory (PQC only, profiles.py): catalog (category -> source), collectors
                                (GitHub, PostgreSQL, SQL Server; read-only), jobs (discovery, its lock with the audit,
                                schedules), records (each judged by PQCParser, never here), secrets (Fernet)
src/backend/api/inventory.py    /api/inventory: assets (a session's, or an admin's client-wide), discover, records, schedule
src/frontend/inventory.js       the evidence card's toggle, the Real-time view, Add asset, the admin's Client Assets
                                GitHub reader (collectors/github.py): a config by its name, also inside a template or a
                                copy (nginx.conf.j2, x.conf.txt), or any text file with a line setting a crypto option;
                                kept when the scanner finds anything in it (the readiness gap too). tests/, samples/,
                                examples/, docs/ are not read and are named in the discovery's note
src/backend/shared/paths.py     every folder the app reads data from, named once
src/database/db.py              ShaktiDB; every URL built by _shakthidb_url()
config/licence_public.pem       licence verifying key (ships; cannot mint)
release/bundle/build_customer_bundle.py  produces the customer tar; --runtime KEY=VALUE pins limits
release/customer/docker-compose.customer.yml  5 services: shakthidb, redis, llm, llm-embed, app
release/docker/llm-entrypoint.sh  picks the model; LLM_MODE=embedding for llm-embed
```

`aicyberauditbox-llm` and `-llm-embed` are **one image, two tags** (all 20
layers shared) started with different `LLM_MODE`. Don't add their sizes.

Routing between workers keys **only** on `audit_mode in ("VAPT validation",
"Technical findings only")`.

### Scoping modes — note the naming trap

| internal value | UI label | element id | judged on |
|---|---|---|---|
| `EXCEL` | **Control** | `btn-excel-scoping` | policy **and** evidence |
| `MANUAL` | **Selective** | `btn-checklist-scoping` ⚠ | policy **and** evidence |
| `CUSTOMIZE` | **Checklist** | `btn-customize-scoping` | document Q&A only |

The id `btn-checklist-scoping` is the **Selective** button, not Checklist.

Since `57af2e5`, **Checklist (CUSTOMIZE) is pure document Q&A**: it resolves no
controls (`matched_sls` empty), one item per question (Q1, Q2…), answered by
`RAG_QA_PROMPT_TEMPLATE` from the cited document's extracts, opening
"Yes," / "No," / "Not stated,". It is *not* a softened Excel mode any more.

The COMPLIANT rule in `checker.post_process` (src/backend/iso/checker.py):
`evidence_ok if customize_mode else (policy_ok and evidence_ok)`, plus all
requirements supported, no conflict, policy valid, evidence fresh.

### PQC's Audit Records are VAPT's (the owner, 2026-11-06)

"same as vapt all options ... i dont want other and informational are pqc ready means compliant". A PQC session has
VAPT's boxes, filter, runs by severity, screenshots, Open / Compliant / Closed in Modify (page: `hasVaptRecords()`;
server: `_has_versions(report)`, despite its name). `isVaptOnlySession` / `_is_vapt_only` keep what is VAPT's alone. The
differences: no Others; INFO reads Compliant (`isPqcCompliant`, `severities.PQC_LABELS`, `_pqc_severity_word`), with the
data unchanged (severity INFO, status Informational, quantum_status SAFE); no findings by hand ("i dont want these in
pqc"); and **no scan versions or retest** ("dont want v1 v2 versioning ... just keep append option only"): /audit/start
never clears a PQC session's findings, and the worker leaves out what the session holds (dedup keys), so every run only
adds. A run closes nothing: the auditor closes a finding in Modify. "Clear Draft Findings" scans a session afresh.
A PQC-ready card shows no OWASP failure class, risk category or attack vector ("Exposure" instead), and no business
priority (it is the asset's; reports leave it out too, and the PDF's tiers list only what needs work). A signature named
only by a cipher suite (ECDHE-RSA-*) is what the server accepts: "the certificate itself is not in this evidence".

The PQC Word report is the PDF's ("need same as pdf in word", 2026-11-08): same sections, tables, colours and a page per
finding. Both draw their words and rows from the `_pqc_*` helpers and constants above `_export_pqc_pdf` in
reports/export.py; change content there, never in one report. Word keeps full cell text where the PDF cuts it to fit.
`test_pqc_like_vapt.py::test_the_word_report_is_the_pdfs` pins the parity.

Discovered assets are evidence files of the session (`realtime_a<id>_...`), so one Run Audit Scan reads uploads and assets
together. An audit and a discovery of one session never overlap: both check under `jobs/running._bg_lock`.

### ISO/IEC 42001 shares numbers with ISO 27001 (2026-11-13)

5.1, 5.2, 5.3, 6.2, 6.3, 7.1-7.5 and 8.1-8.4 are controls of both. Every lookup by number keeps the first
holder (ISO 27001, as before) and lets the full name decide ("5.1 Leadership and commitment"): the findings
catalogue in api/audit.py, the chat catalogue, `_build_scope_payload` (the row's label). Excel sheets narrow
to the session's framework first (`_STANDARD_ALIASES`: ISO 42001 before ISO 27001, whose alias "iso"
matches both); "A.5.1" in an ISO 27001 sheet still means 5.1. Excel rows carry `standard`, and the runner
judges an ISO 42001 row as ISO 42001 (every other row keeps the "ISO 27001" it always sent). The licence
name is ISO42001 (`licence_check._normalise`). Pinned by dev_only/tests/test_iso42001_framework.py.

### Validator gates

1 leakage · 2+3 grounding (verbatim, then 85% fuzzy window) · 3.5 image
key-term overlap (OCR chunks) · **4 value contradiction** — binds each
`label: value` pair to its own field and holds a finding whose quote states a
value the source denies. Gate 4 exists because every earlier gate compares bags
of words and cannot tell "NTP synchronized: yes" from "no" when the chunk
contains both words for different fields.

---

## Release Studio (separate repository)

`https://github.com/veeresh8088-star/AICyber_Audit_Box_Studio` — builds,
licenses and packages customer bundles. Deliberately **not** in this repo: it
never ships. On the original machine it lives at
`Desktop\backupoo\AuditBox-Release-Studio`.

```bash
python -m studio.cli ui --repo "<path to this repo>"   # operator page, http://127.0.0.1:8770
python -m studio.cli build profiles/stpi.yaml --version v3.25 --previous v3.24 --repo "<this repo>"
```

Sixteen gates in `studio/chain.py`, stopping at the first failure: resolve
shape · working tree clean · licence key present · sizing · tests · compile
(Nuitka inside `python:3.11-slim`, then imports it) · SCA · bundle · verify ·
verify models · app contents · llm contents · licence · encrypt · checksum ·
publish. Customer profiles are YAML in `profiles/`. Patch vs full is decided by
`git diff` between tags — **tag every release**.

---

## How to work here

These cost real time on this project; don't repeat them.

- **Look at the data before theorising.** The NTP false-negative took three
  wrong diagnoses (bad screenshot, OCR misread, "always random") before one
  query of `document_chunks` showed OCR had stored the right value and the
  model had flipped it. The database is `shakthidb_master` on port 15234.
- **A prompt change can invert verdicts.** Adding "write ONE sentence, don't
  restate the evidence" to the Checklist prompt removed the step where the
  model re-read the evidence, and it started answering "no" on a compliant
  host. Get terse answers by trimming text *after* the verdict exists, never by
  instructing the model to skip its checking. Confirm prompt changes with a
  live run, not just unit tests.
- **Test the built artifact, not the Dockerfile.** `docker build` succeeds per
  instruction, not per file; a COPY that matched nothing still exits 0.
- **Git Bash on Windows mangles backslashes in heredocs** (`\\n` becomes a real
  newline, `\b` becomes a backspace byte). Write multi-line code with the file
  tools, or build escapes with `chr(92)`.
- **cp1252 console.** Printed non-ASCII raises or prints as `→`. Keep
  printed strings ASCII; `run_all.bat` sets `chcp 65001`.
- **Check which copy is running.** `.kilo/worktrees/` (the Kilo IDE extension)
  holds full old copies of the repo, each with its own `run_all.bat`. A server
  started from one serves that copy's old code: "the feature is missing" was
  exactly this. Compare the `app.js?v=` key the server returns with
  `src/frontend/index.html`, and look for the newest `logs/run_all_*.log`
  (written UTF-16) in each copy.
- **PDFium is one thread at a time.** Every pypdfium2 use, including
  pdfplumber's `to_image`, must hold `file_reader._PDFIUM_LOCK` (src/backend/shared/file_reader.py) and close what
  it opens; PDFium ends the process on overlap or on a failed allocation
  (Windows exception 0x80000003 in `pdfium.dll`, visible in the Application
  event log, Id 1000). The upload's `_bg_extract_and_chunk` runs alongside scans.
- **Test the app without touching the owner's.** A throwaway server:
  `POSTGRES_PASSWORD= python -m uvicorn src.backend.main:app --port 8010` uses the
  SQLite fallback; untick AI recommendations (ticked by default), or the app
  auto-starts the 12B model. Playwright is installed for `py -3.11`. In Git Bash,
  `timeout python ...` exits 127 (not found); call `python` directly.

---

## State as of 2026-11-24 — read this first

**Branches.** Remote `testing`. The owner names the branches for each push; since
November the work is on `pqc` / `dhi`, not Developer. Check `git status` and
`git log` before trusting this list.

- **`dhi`** (the working branch): `pqc`'s 0fa1d41, then 4c07a4c (the framework lists
  cut to ISO 27001 / ISO 42001 / VAPT / PQC in `src/frontend/index.html`) and this
  CLAUDE.md. Pushed to `testing/dhi` on 2026-11-24.
- **`pqc`**: 605de38 (PQC lead-auditor rework), e88f71a (Real-time Inventory, PQC
  Audit Records as VAPT's, PQC Word = PDF), 0fa1d41 (ISO 42001 + Statement of
  Applicability). Pushed to `testing/pqc` (0fa1d41) on 2026-11-24.
- **`testing/main`** ff020ea and **`feature/vapt-retest`** 266fb09 (same tree): VAPT
  template report, Executive Summary, OWASP 2025, the rename. No pqc/dhi work.
- **`Developer`**: `testing/Developer` e8622cb, not synced since October. Ask first.
- The local branch `main` (ccba02e) has diverged from `testing/main`; main's merges
  were made in the worktree `_restructure_work/wtc_main`. Do not push local `main`.

**App patch 1.1.** The owner keeps one app patch, 1.1, rebuilt under the same number
each time (the old image and tar are deleted). Current: `aicyberauditbox-app:1.1` =
fa7cd4a0f637 (2026-11-16) = the `dhi` working tree above. Tar:
`Desktop\AICyberAuditBox_Builds\v1.1\aicyberauditbox-app-1.1.tar`, SHA256
5ae01698c3042364da90912666c92a0fcc060c5c562796db647ef6ea953dda53; the `.sha256`
holds only the hash (`apply_update.sh` keeps every hex character in the file, so a
"hash  filename" line breaks it). Built as `Dockerfile.app.rebase` on the previous
1.1 plus `_manual_work/patch11/Dockerfile.pymssql` (pymssql 2.4.6, installed as root
with PYTHONUSERBASE=/home/appuser/.local, which is root-owned), because a full
`Dockerfile.app` build writes 8-12 GB into Docker's disk and C: had 5.6 GB free. Not
published to the registry. E2E: `_manual_work/patch11/run_e2e5.py` and
`run_inventory_e2e.py` (the inventory harnesses against the container), logs in
`patch11/r1116`.

**Checked facts. Answer from these; do not guess.**

- PQC verdicts are rule-based (`vapt/parsers/pqc_parser.py`); no AI decides them.
  Vulnerable = public-key crypto Shor's algorithm breaks (RSA, ECC incl. X25519 and
  Ed25519, DH, DSA): NIST IR 8547 (deprecated after 2030, disallowed after 2035),
  replacements FIPS 203/204/205, also CNSA 2.0. Weak = classically weak (MD5, SHA-1,
  3DES, DES, RC4, SSLv2/3, TLS 1.0/1.1, CBC): NIST SP 800-131A Rev 2, SP 800-52
  Rev 2, RFC 8996. The severity scale is ours (role and exposure), not NIST's. The
  AI only writes the optional "AI-tailored recommendations".
- ISO audits: a fixed checklist per control (for 42001 `iso/controls_iso42001.py` +
  `knowledge/iso42001_knowledge.json`), the AI reads the retrieved passages,
  `checker.post_process` gives the verdict. Quote grounding: verbatim, else an 85%
  fuzzy window (not 95%). Quick vs Deep (`iso/search.py`): Deep raises top_k to at
  least 30 and uses the BGE reranker, Quick keeps the config and MiniLM; both get one
  reflection retry; Deep adds no extra self-check.
- Timings measured 2026-11-23 on the Azure VM (4 cores / 8 threads, 32 GB, no GPU,
  12B Q8 on CPU) by `_manual_work/latency/measure.py`: PQC scan about 1 s (1 file,
  or 13 files / 60 findings); discovery GitHub public repo 2.2 s, PostgreSQL 0.5 s,
  SQL Server 0.5 s, all three 2.1 s; PDF 4.5 s / Word 2.2 s for 60 findings; lists
  about 30 ms; AI recommendations on: 8.4 min for 7 findings; ISO 42001 2 controls
  in Quick mode: 37 and 55 min; the 12B writes about 2.7 tokens/s alone. Measure
  again on another machine before quoting numbers for it.
- Real-time Inventory ("MCP" is the owner's word for it; the tool has no MCP
  server): GitHub (a public repo needs no token; GitHub allows 60 unauthenticated
  requests an hour, a discovery uses about 3), PostgreSQL and SQL Server (user and
  password mandatory; Save needs the "MFA disabled" tick, Test connection does not).
  Bitbucket / Git / SVN are listed as "later". Every `/api/inventory` call needs a
  signed-in user (401 otherwise, checked). "Recorded" = a fact with no verdict. The
  pg_hba note is information (it needs superuser GRANTs), not an error. Not built:
  a credential-less network/TLS probe (of a website or a database), password-less
  database logins (certificate, Kerberos, cloud IAM, Vault), more connectors.
- Found, not fixed (owner to decide): an uploaded raw SQL Server key list (`sqlcmd`
  output) in a PQC session is misread (TRIPLE_DES comes out as "DES, CRITICAL");
  discovery reads the same keys right. `.pem` / `.crt` uploads give no PQC findings.
  The harnesses v60/v61/v62/v63 pin old `app.js?v=` keys, v61 expects OWASP on
  Compliant PQC findings and v63 an old Word heading: stale tests, not app bugs.

**Outside git (copy them when moving machines).**

- `Desktop\AICYBERAUDITBOX\_manual_work`: every harness, e2e, demo and document
  script (patch11, demo_video, demo_guide, summit_guide, latency, inventory_live,
  iso42001_e2e ...). They find the repo as `../audit test_box`: keep both side by side.
- Documents in `Desktop\AICYBERAUDITBOX` (`AISecurityAuditOps_*`): AI Summit booth
  guide, Demo Guide PQC + ISO 42001 (PDF and docx), Walkthrough videos (1080p, 4K)
  and script, vs AC Scanner comparison, AI Audit Build Plan, ISO42001 / CERT-In AI
  audit effort, PQC Flow Explained, PQC Sample Report, Union Bank PQC RFP comparison.
  On the Desktop itself: user manual, registry runbook, VAPT parser support.
- Demo server: `_manual_work/demo_video/run` on :8020 (SQLite, `demo_creds.json`;
  the start command is on page 1 of the demo guide). Demo databases `inv_pg_test`
  (15499) and `inv_mssql_test` (15433) are Docker containers made by
  `_manual_work/inventory_live/setup_pg.py` / `setup_mssql.py` (made-up data; random
  passwords, new on every setup run, in `pg_creds.json` / `mssql_creds.json`).
- Claude's memory: `%USERPROFILE%\.claude\projects\<project path>\memory\`.

**Working with the owner.**

- Chat answers short; "tell in 2 lines" means two lines. Documents: plain typed look
  (Calibri, Table Grid), PDF and docx on the Desktop; "brief" content means detailed
  and point-wise.
- Explain a plan in plain words with an example and get an OK before building;
  report bugs before fixing them.
- Claim only what was checked; say what was not.
- Never touch the owner's :8000 app or its database. Every full pytest run:
  `--ignore=dev_only/tests/test_session_lifecycle_api.py
  --ignore=dev_only/tests/test_e2e_live_audit.py` (both write to whatever runs on :8000).
- Auditors may register auditor accounts themselves; do not propose admin approval.

---

## State as of 2026-09-30 (older; not rechecked since)

**Branches** (all pushed to `testing`; customer versions are now 1.x: app
1.2.4, llm 1.1 → 1.2, shakthidb 1.1 on Artifact Registry):

- **`Developer`** — everything below except the two features. Since 11 Sept:
  customer DB upgrade fixes (Postgres column retype; `make_update.bat` checks
  the image on Postgres, fresh and upgraded from 1.1 / 1.2.3); VAPT OVERALL
  score and AI-remediation JSON repair; ISO context summary gives up after 120 s
  (was 1800 s, audits sat at 0%); LLM entrypoint keeps `LLM_STACK_RESERVE_GB`
  (8) for the stack and loads weights with `--load-mode none` (llama.cpp build
  10991 renamed `--no-mmap`); `deployment_sizing` plans with the same 8 GB;
  registry deployment (`docker-compose.registry.yml`, `setup_registry.sh`);
  Linux appliers `apply_update.sh` / `apply_llm_config.sh`; installers write
  `.env`; build scripts test what they ship (`release/bundle/llm_image_check.py`);
  ISO 5.9 / 5.10 listed under ISO (the page filed by the letters "SOC"); PDFium
  crash fixes (lock, and pages rendered under 40 M pixels).
- **`feature/vapt-retest`** — VAPT retest: upload a newer scan into the same
  session, findings compared version by version (still open / fixed / new / not
  retested / reopened), version bar, per-version exports; plus the "how to
  retest" hint after a scan. **Merged into Developer and main on 2026-10-16**
  at the owner's request: Developer, main and feature/vapt-retest are kept
  identical from then on -- every change goes to all three.
- **`feature/iec-62443`** — "IEC 62443 – Industrial Communication Networks:
  Network and System Security (121 controls)" in both Target Framework
  dropdowns; the page and `/audit/start` refuse the run until controls with
  `standard` "IEC62443" exist. Waiting for the 121-control list from the mentor.

Merging feature/iec-62443 will conflict on the `app.js?v=` / `style.css?v=` keys
in `index.html` and near `loadFrameworkControls`' filter: resolve by hand.

**To do next**

- Registry customers (GCP VMs): build `llm:1.2` from `Dockerfile.llm.rebase` on
  the registry's `llm:1.1`, tag `llm-embed:1.2`, build the app from Developer,
  push; then rebuild the registry install zip. Send it only after the push.
- The `v1.2.4` app tar in `customer_deployment_package` was built before the
  retest split and contains retest: rebuild from Developer before sending.
- Uploading a very large PDF (the browser-printed PortSwigger report: two pages
  of 1152 x 47339 pt, 45 embedded images) takes ~2.5 min of background reading,
  mostly OCR. The owner chose to keep it rather than skip image OCR.

**Urgent**

- **The licence signing key is lost.** It was generated into a temp folder that
  Windows cleared; `config/licence_public.pem` in git has no private half
  anywhere. No licence can be issued that the shipped key will verify. No
  customer bundle carries that public key yet (the v3.24 images predate it), so
  rotating is free: `studio keygen`, commit the new public key, store the
  private key in a password/secret manager — **never** in git or temp.

**Open**

- In a PQC session a TLS scanner's export (nmap `ssl-enum-ciphers`, testssl.sh, and any
  other file a VAPT reader recognises) is still read by that VAPT reader: VAPT-14, no
  quantum verdict, X25519 / RSA-2048 lost (checked 2026-11-06). Handing it to the PQC
  scanner is not yet right either: it reads testssl's "SSLv2 not offered (OK)" as SSLv2,
  CRITICAL, and misses nmap's `ecdh_x25519`. Teach the scanner those formats (samples and
  expectations first), then let a PQC session use the PQC scanner only. Owner to decide.
- The next customer bundle must be **full**, not a patch: no commit represents
  the shipped v3.23, and `aicyberauditbox-llm:3.23` lacks the 12B model.
- `dev_only/docs/guides/AICyberAuditBox_User_Guide.html` predates the rename to
  Checklist / Control / Selective and the Checklist-as-Q&A rework — its
  screenshots and step 8 text are stale. Admin and Auditee sections were never
  captured (need those accounts).
- Release Studio: `grype` not installed (SCA gate fails); Artifactory upload
  and the daily 7 PM pipeline are blocked on the owner's senior for instance
  and credentials; Jira IDs in commit messages not yet adopted.
- Nuitka: the full `src/` compiles to one 14 MB `.so` and runs in the product's
  own image, with 39 data assets staged beside it. Docstrings remain readable
  inside the binary; `--python-flag=no_docstrings` segfaults on import.
- Seats cap simultaneous audits; the number of **accounts** is still unlimited
  (251 users in the database).
- `/audit/start` still admits against the static `_bg_running` count rather
  than llama-server's live `/slots` busy count.
- ~16.8 GB reclaimable in this folder: `dist/` (6 GB, stale PyInstaller build
  holding a duplicate E4B model) and the two Gemma 2 models. The owner has not
  approved deleting models.
- `dev_only/tests/test_excel_row_level_scoping.py::test_same_control_id_ambiguous_question_handling`
  is a known failure (needs the stack): an ambiguous Excel question falls back
  to all files instead of none.
