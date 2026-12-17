# 🛡️ AISecurityAuditOps — Local AI Cyber Audit

> **Agentic RAG · ISO 27001 / VAPT / PQC Compliance Audit Intelligence**  
> Powered by **llama.cpp** (offline GGUF LLMs) · **FastAPI** · **ShaktiDB (PostgreSQL)** · **Vanilla HTML/JS UI**

---

---

## Features

### 🔍 AI-Powered Auditing
- **ISO 27001**, **VAPT** (Nessus, Nmap, Burp Suite, Qualys, Trivy, Kali), and **PQC** (Post-Quantum Cryptography) audit modes
- **Dual evaluation**: Policy vs Evidence assessed independently — `FOUND`/`NOT_FOUND` + `COMPLIANT`/`NON_COMPLIANT`
- **Deterministic validator** (`src/backend/iso/checker.py`) overrides LLM self-reported status — no hallucinated compliance
- False positive / false negative prevention built into every prompt chain
- **Applicability scoping** — controls automatically excluded if not relevant to the uploaded documents

### 📁 Evidence Upload
| Format | Support |
|---|---|
| PDF | ✅ Native text + OCR for scanned pages |
| Word (.docx / .doc) | ✅ |
| Excel (.xlsx / .xls) | ✅ All sheets |
| Excel Scoping Sheet | ✅ Separate Policy + Evidence columns per control |
| CSV | ✅ |
| PowerPoint (.pptx / .ppt) | ✅ All slides |
| Plain Text (.txt) | ✅ |
| PNG / JPG / JPEG | ✅ OCR (pytesseract / doctr) |
| ZIP (folder upload) | ✅ Recursively extracts all supported files |

### ⚡ Crash-Resilient Checkpointing
- Progress saved to ShaktiDB / SQLite after every control batch
- On restart, a **"Resume Interrupted Audit"** banner appears automatically
- One click resumes from the last completed batch — prior results are preserved and merged

### 📊 Audit Report
- Interactive finding cards with Evidence Found badge, Evidence Snippet, Compliance Status, Auditor Reasoning, Gaps
- Filter by severity (P1 Critical / P2 High / P3 Medium / P4 Low / Compliant)
- Accept / Modify / Delete / Auditor Notes per finding
- Export to **PDF** and **DOCX** full audit reports
- Interactive **HTML Proof Sheet** for each audit run

### 🗄️ Database — ShaktiDB (PostgreSQL Master-Slave)
- **Master**: `localhost:15234` — all writes
- **Slave 1**: `localhost:15235` — synchronous replica
- **Slave 2**: `localhost:15236` — synchronous replica
- **Auto-failover**: If ShaktiDB is unreachable, app silently switches to local SQLite
- **Docker required** to run ShaktiDB (started automatically by `run_all.bat`)

---

## Quick Start (Windows)

### 1. Install dependencies
```bat
pip install -r requirements.txt
```

### 2. Run everything (API + llama.cpp LLM server + ShaktiDB)
```bat
run_all.bat
```

### 3. Or run just the API (with llama.cpp already running externally)
```bat
dev_only\scripts\launchers\run_api_llamacpp.bat
```

Then open your browser at: **`http://localhost:8000`**

---




---

## Ports Used

| Port | Service |
|---|---|
| `8000` | FastAPI / Web UI |
| `11434` | llama.cpp LLM server (Gemma audit model) |
| `11435` | llama.cpp Embedding server (Nomic embed) |
| `15234` | ShaktiDB PostgreSQL Master |
| `15235` | ShaktiDB PostgreSQL Slave 1 |
| `15236` | ShaktiDB PostgreSQL Slave 2 |

---


---
|
