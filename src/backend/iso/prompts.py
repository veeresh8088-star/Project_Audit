# -*- coding: utf-8 -*-
"""
Audit Chains Module
Builds the audit chains that send the judging prompts to the model and read
its replies. The prompts themselves are in src/backend/prompts/.
"""

import json
import re
try:
    import ollama
except ImportError:
    ollama = None
from pydantic import ValidationError
from src.backend.iso.answers import AuditFindingSchema

# The judging prompts are in src/backend/prompts/audit_judge.py, with every
# other prompt the app sends. Imported here under their own names, which the
# chains below and the rest of the app use.
from src.backend.prompts.audit_judge import (  # noqa: F401
    EXCEL_SCOPING_JUDGE_PROMPT_TEMPLATE,
    GENERATOR_PROMPT_TEMPLATE,
    RAG_QA_PROMPT_TEMPLATE,
    REFLECTION_PROMPT_TEMPLATE,
    VAPT_GENERATOR_PROMPT_TEMPLATE,
    VAPT_REFLECTION_PROMPT_TEMPLATE,
)

def get_num_ctx(model_name: str) -> int:
    import os
    backend = os.environ.get("LLM_BACKEND", "ollama").strip().lower()
    if backend in ("llama.cpp", "llamacpp"):
        from src.backend.ai.client import get_real_num_ctx
        return get_real_num_ctx()
    env_ctx = os.environ.get("LLM_NUM_CTX", "").strip()
    if env_ctx and env_ctx.isdigit():
        return int(env_ctx)
    return 16384


# A tag name must start with a letter or underscore; Gemma's <|channel> does not.
_XML_TAG_START_RE = re.compile(r"<[A-Za-z_]")
# The markers come in both orders: <|channel> ... <channel|>.
_CHANNEL_MARKER_RE = re.compile(r"<\|[^<>]*>|<[^<>]*\|>")


class NativeOllamaChain:
    """
    A drop-in replacement wrapper for LangChain's PromptTemplate + ChatOllama.
    Provides the .invoke(dict) interface expected by LangGraph.
    """
    def __init__(self, model_name: str, prompt_template: str, url: str = None):
        self.model_name = model_name
        self.prompt_template = prompt_template
        self.last_token_stats = {"prompt_tokens": 0, "completion_tokens": 0}

        import os
        host_env = os.environ.get("OLLAMA_HOST", "").strip()
        if host_env:
            if not host_env.startswith("http://") and not host_env.startswith("https://"):
                resolved_url = f"http://{host_env}" if ":" in host_env else f"http://{host_env}:11434"
            else:
                resolved_url = host_env
        else:
            resolved_url = url or "http://127.0.0.1:11434"
            
        # Set a 9 minute timeout -- allows local llama.cpp CPU inference to complete without freezing.
        if ollama is not None:
            try:
                self.client = ollama.Client(host=resolved_url, timeout=540.0)
            except Exception:
                self.client = None
        else:
            self.client = None
        
    def invoke(self, input_dict: dict) -> AuditFindingSchema:
        import re
        import xml.etree.ElementTree as ET
        
        # Extract default severity from input_dict (falls back to Medium if not specified)
        default_severity = input_dict.get("severity", "Medium")
        # Normalize default severity string (e.g. "HIGH" -> "High", "P2 High" -> "High")
        def normalize_severity(sev):
            s = str(sev).upper().strip()
            if "CRIT" in s or "P1" in s: return "Critical"
            if "HIGH" in s or "P2" in s: return "High"
            if "MED" in s or "P3" in s: return "Medium"
            if "LOW" in s or "P4" in s: return "Low"
            return "Medium"
            
        control_default_severity = normalize_severity(default_severity)
        
        # Helper to clean and normalize parsed dictionaries to prevent validation errors
        def clean_and_normalize_data(data: dict) -> dict:
            if not isinstance(data, dict):
                return {}
                
            normalized = {}
            
            # 1. status
            status = str(data.get("status", "NON_COMPLIANT")).upper().strip()
            if status in ("COMPLIANT", "NON_COMPLIANT", "FALSE_POSITIVE"):
                normalized["status"] = status
            elif "FALSE_POSITIVE" in status or "FALSE POSITIVE" in status or "OUT_OF_SCOPE" in status or "OUT OF SCOPE" in status:
                normalized["status"] = "FALSE_POSITIVE"
            elif "PARTIAL_COMPLIANT" in status or "PARTIALLY_COMPLIANT" in status or "PARTIALLY" in status or "PARTIAL" in status:
                normalized["status"] = "NON_COMPLIANT"
            elif "NON_COMPLIANT" in status or "NON-COMPLIANT" in status or "FAIL" in status:
                normalized["status"] = "NON_COMPLIANT"
            elif "COMPLIANT" in status or "PASS" in status:
                normalized["status"] = "COMPLIANT"
            else:
                normalized["status"] = "NON_COMPLIANT"
                
            # 2. severity
            # If status is COMPLIANT or FALSE_POSITIVE, severity is always N/A
            if normalized["status"] in ("COMPLIANT", "FALSE_POSITIVE"):
                normalized["severity"] = "N/A"
            else:
                # Respect LLM/model explicitly returned severity if valid
                model_sev = str(data.get("severity", "")).strip().capitalize()
                if model_sev in ("Critical", "High", "Medium", "Low"):
                    normalized["severity"] = model_sev
                else:
                    # Assign default control severity
                    normalized["severity"] = control_default_severity

                    
            # 3. evidence_strength
            strength = str(data.get("evidence_strength", "None")).strip()
            str_upper = strength.upper()
            if str_upper in ("STRONG", "MODERATE", "WEAK", "NONE"):
                normalized["evidence_strength"] = str_upper.capitalize()
            else:
                normalized["evidence_strength"] = "None"
                
            # 4. control_coverage
            try:
                coverage = int(str(data.get("control_coverage", 0)).strip())
                normalized["control_coverage"] = max(0, min(100, coverage))
            except (TypeError, ValueError):
                # Try to extract any digits if LLM returned text like "65%"
                digits = re.findall(r'\d+', str(data.get("control_coverage", "")))
                if digits:
                    normalized["control_coverage"] = max(0, min(100, int(digits[0])))
                else:
                    normalized["control_coverage"] = 0
                
            # 5. evidence
            evidence = data.get("evidence", [])
            if not isinstance(evidence, list):
                if isinstance(evidence, dict):
                    evidence = [evidence]
                else:
                    evidence = []
                    
            root_excerpt = data.get("evidence_quote") or data.get("evidence_snippet") or data.get("excerpt") or ""
            root_source = data.get("evidence_source") or data.get("source") or "Policy Document"
            root_page = data.get("page") or data.get("page_number") or "N/A"
            
            normalized_evidence = []
            for item in evidence:
                if isinstance(item, dict):
                    src = item.get("source") or item.get("document") or root_source or "Policy Document"
                    pg = item.get("page") or item.get("page_number") or root_page or "N/A"
                    exc = item.get("excerpt") or item.get("quote") or item.get("text") or root_excerpt or ""
                    if exc:
                        normalized_evidence.append({
                            "source": str(src),
                            "page": str(pg),
                            "excerpt": str(exc)
                        })
                        
            if not normalized_evidence and root_excerpt:
                normalized_evidence.append({
                    "source": str(root_source),
                    "page": str(root_page),
                    "excerpt": str(root_excerpt)
                })
                
            normalized["evidence"] = normalized_evidence
            
            # 6. evidence_count
            try:
                count = int(str(data.get("evidence_count", len(normalized["evidence"]))).strip())
                normalized["evidence_count"] = max(0, count)
            except (TypeError, ValueError):
                normalized["evidence_count"] = len(normalized["evidence"])
                
            # 7. business_impact
            normalized["business_impact"] = str(data.get("business_impact") or data.get("impact") or "")
            
            # 8. remediation_priority
            priority = str(data.get("remediation_priority", "Medium")).strip().upper()
            if priority in ("LOW", "MEDIUM", "HIGH", "IMMEDIATE"):
                normalized["remediation_priority"] = priority.capitalize()
            else:
                if "IMM" in priority:
                    normalized["remediation_priority"] = "Immediate"
                elif "HIGH" in priority:
                    normalized["remediation_priority"] = "High"
                elif "LOW" in priority:
                    normalized["remediation_priority"] = "Low"
                else:
                    normalized["remediation_priority"] = "Medium"
                    
            # 9. justification
            normalized["justification"] = str(data.get("justification") or data.get("reasoning") or data.get("explanation") or "")
            if not normalized["justification"].strip():
                normalized["justification"] = "No compliance justification was provided by the model."
                
            # 10. missing_requirements
            missing = data.get("missing_requirements", [])
            if isinstance(missing, str):
                missing = [missing]
            elif not isinstance(missing, list):
                missing = []
            normalized["missing_requirements"] = [str(m) for m in missing]
            
            # 11. recommendation
            normalized["recommendation"] = str(data.get("recommendation") or data.get("suggested_action") or "")
            
            # 12. policy_present
            p_pres = str(data.get("policy_present") or "No").strip()
            p_pres_lower = p_pres.lower()
            if "found" in p_pres_lower and "not" not in p_pres_lower:
                p_pres = "Found"
            elif "not" in p_pres_lower or "absent" in p_pres_lower or "no" in p_pres_lower:
                p_pres = "Not Found"
            elif "compliant" in p_pres_lower or "yes" in p_pres_lower or "pass" in p_pres_lower:
                p_pres = "Compliant"
            else:
                p_pres = "Not Found"
            normalized["policy_present"] = p_pres

            # 13. evidence_present
            e_pres = str(data.get("evidence_present") or "No").strip()
            e_pres_lower = e_pres.lower()
            if "found" in e_pres_lower and "not" not in e_pres_lower:
                e_pres = "Found"
            elif "not" in e_pres_lower or "absent" in e_pres_lower or "no" in e_pres_lower:
                e_pres = "Not Found"
            elif "compliant" in e_pres_lower or "yes" in e_pres_lower or "pass" in e_pres_lower:
                e_pres = "Compliant"
            else:
                e_pres = "Not Found"
            normalized["evidence_present"] = e_pres

            # 14. severity_score
            try:
                sev_score_str = str(data.get("severity_score") or "0.0").strip()
                matches = re.findall(r'\d+\.\d+|\d+', sev_score_str)
                if matches:
                    normalized["severity_score"] = float(matches[0])
                else:
                    normalized["severity_score"] = 0.0
            except Exception:
                normalized["severity_score"] = 0.0

            # ── 15-24. Policy vs Evidence split (Phase 5) ───────────────────────
            def _norm_found(raw, default="NOT_FOUND"):
                v = str(raw or "").strip().lower()
                if "not" in v or "absent" in v or "missing" in v or not v:
                    return "NOT_FOUND"
                if "found" in v or "present" in v or "yes" in v:
                    return "FOUND"
                return default

            def _norm_compliant(raw, default="NON_COMPLIANT"):
                v = str(raw or "").strip().lower()
                if "non" in v or "not compliant" in v or "no" in v:
                    return "NON_COMPLIANT"
                if "compliant" in v or "yes" in v:
                    return "COMPLIANT"
                return default

            def _norm_enum(raw, allowed, default):
                v = str(raw or "").strip().upper().replace(" ", "_").replace("-", "_")
                return v if v in allowed else default

            normalized["policy_status"] = _norm_found(data.get("policy_status"))
            normalized["policy_assessment"] = _norm_compliant(data.get("policy_assessment"))
            normalized["policy_name"] = str(data.get("policy_name") or "")
            normalized["policy_version"] = str(data.get("policy_version") or "")
            normalized["policy_clause"] = str(data.get("policy_clause") or "")
            normalized["policy_effective_date"] = str(data.get("policy_effective_date") or "")
            normalized["policy_review_date"] = str(data.get("policy_review_date") or "")
            normalized["policy_expiry_date"] = str(data.get("policy_expiry_date") or "")
            normalized["policy_validity"] = _norm_enum(
                data.get("policy_validity"), {"CURRENT", "EXPIRED", "REVIEW_OVERDUE", "UNKNOWN"}, "UNKNOWN"
            )
            normalized["policy_finding"] = str(data.get("policy_finding") or "")
            normalized["policy_gap"] = str(data.get("policy_gap") or "").strip() or "No policy gap identified."

            normalized["evidence_status"] = _norm_found(data.get("evidence_status"))
            normalized["evidence_assessment"] = _norm_compliant(data.get("evidence_assessment"))
            normalized["evidence_file"] = str(data.get("evidence_file") or "")
            normalized["evidence_location"] = str(data.get("evidence_location") or "")
            normalized["evidence_type"] = str(data.get("evidence_type") or "")
            normalized["evidence_date"] = str(data.get("evidence_date") or "")
            normalized["evidence_freshness"] = _norm_enum(
                data.get("evidence_freshness"), {"CURRENT", "STALE", "EXPIRED", "UNKNOWN"}, "UNKNOWN"
            )
            normalized["evidence_finding"] = str(data.get("evidence_finding") or "")
            normalized["evidence_gap"] = str(data.get("evidence_gap") or "").strip() or "No evidence gap identified."
            normalized["evidence_relevance"] = _norm_enum(
                data.get("evidence_relevance"), {"DIRECT", "PARTIAL", "RELATED", "IRRELEVANT"}, "IRRELEVANT"
            )

            normalized["final_result"] = _norm_compliant(data.get("final_result"), default="NON_COMPLIANT")
            normalized["final_reason"] = str(data.get("final_reason") or "")

            return normalized

        # Parse XML helper
        def parse_xml_to_dict(xml_text: str) -> dict:
            parsed_data = {}
            expected_tags = ["status", "severity", "evidence_strength", "control_coverage", "evidence_count",
                             "business_impact", "remediation_priority", "justification", "recommendation",
                             "policy_present", "evidence_present", "severity_score",
                             # Policy vs Evidence split (Phase 5)
                             "policy_status", "policy_assessment", "policy_name", "policy_version",
                             "policy_clause", "policy_effective_date", "policy_review_date",
                             "policy_expiry_date", "policy_validity", "policy_finding", "policy_gap",
                             "evidence_status", "evidence_assessment", "evidence_file", "evidence_location",
                             "evidence_type", "evidence_date", "evidence_freshness", "evidence_finding",
                             "evidence_gap", "evidence_relevance", "final_result", "final_reason"]

            
            # Tag Repair Logic (pre-processing unclosed tags)
            repaired_text = xml_text.strip()
            
            for tag in expected_tags:
                if f"<{tag}>" in repaired_text and f"</{tag}>" not in repaired_text:
                    start_pos = repaired_text.find(f"<{tag}>") + len(tag) + 2
                    next_tag_pos = repaired_text.find("<", start_pos)
                    if next_tag_pos != -1:
                        repaired_text = repaired_text[:next_tag_pos] + f"</{tag}>" + repaired_text[next_tag_pos:]
                    else:
                        repaired_text = repaired_text + f"</{tag}>"

            if "<requirement>" in repaired_text and "</requirement>" not in repaired_text:
                repaired_text = re.sub(r'<requirement>([^<]+)(?!</requirement>)', r'<requirement>\1</requirement>', repaired_text)
                
            # Wrap in single root tag to parse with ElementTree
            xml_body = repaired_text
            # Gemma prefixes its reply with channel markers:
            #
            #     <|channel>thought <channel|><status>NON_COMPLIANT</status>
            #
            # find("<") landed on "<|channel>", and "|" cannot start an XML name,
            # so ElementTree failed at column 7 on EVERY call and the regex
            # fallback silently ran the whole audit. Confirmed against the live
            # model, not inferred. Skip to the first tag that could actually be
            # one, and drop any marker left further in.
            xml_body = _CHANNEL_MARKER_RE.sub("", xml_body)
            first_tag = _XML_TAG_START_RE.search(xml_body)
            if first_tag:
                xml_body = xml_body[first_tag.start():]
            last_tag_idx = xml_body.rfind(">")
            if last_tag_idx != -1:
                xml_body = xml_body[:last_tag_idx+1]
                
            root_wrapped = f"<root>{xml_body}</root>"
            
            def regex_get_tag(t, txt):
                m = re.search(rf'<{t}>(.*?)</{t}>', txt, re.DOTALL)
                if m:
                    return m.group(1).strip()
                # Fallback: if closing tag is missing, match up to the next tag or end of string
                m_fallback = re.search(rf'<{t}>(.*?)(?:<|\Z)', txt, re.DOTALL)
                if m_fallback:
                    return m_fallback.group(1).strip()
                return ""
                
            parsed_successfully = False
            try:
                root_el = ET.fromstring(root_wrapped)
                parsed_successfully = True
                
                for tag in expected_tags:
                    el = root_el.find(tag)
                    parsed_data[tag] = el.text.strip() if (el is not None and el.text) else ""
                    
                missing_reqs = []
                mr_el = root_el.find("missing_requirements")
                if mr_el is not None:
                    for req in mr_el.findall("requirement"):
                        if req.text:
                            missing_reqs.append(req.text.strip())
                else:
                    for req in root_el.findall("requirement"):
                        if req.text:
                            missing_reqs.append(req.text.strip())
                parsed_data["missing_requirements"] = missing_reqs
                
                evidence_items = []
                ei_el = root_el.find("evidence_items")
                targets = ei_el.findall("evidence_item") if ei_el is not None else root_el.findall("evidence_item")
                for item in targets:
                    src = item.find("source")
                    pg = item.find("page")
                    exc = item.find("excerpt")
                    if exc is None:
                        exc = item.find("quote")
                    src_txt = src.text.strip() if (src is not None and src.text) else ""
                    pg_txt = pg.text.strip() if (pg is not None and pg.text) else ""
                    exc_txt = exc.text.strip() if (exc is not None and exc.text) else ""
                    if exc_txt:
                        evidence_items.append({
                            "source": src_txt,
                            "page": pg_txt,
                            "excerpt": exc_txt
                        })
                parsed_data["evidence"] = evidence_items
                
            except Exception as e:
                print(f"[XML PARSER WARNING] ElementTree failed ({e}). Falling back to pure regex parser...", flush=True)
                
            if not parsed_successfully or not any(parsed_data.values()):
                for tag in expected_tags:
                    parsed_data[tag] = regex_get_tag(tag, repaired_text)
                    
                missing_reqs = re.findall(r'<requirement>(.*?)</requirement>', repaired_text, re.DOTALL)
                parsed_data["missing_requirements"] = [r.strip() for r in missing_reqs]
                
                evidence_items = []
                items_raw = re.findall(r'<evidence_item>(.*?)</evidence_item>', repaired_text, re.DOTALL)
                for item in items_raw:
                    src = regex_get_tag("source", item)
                    pg = regex_get_tag("page", item)
                    exc = regex_get_tag("excerpt", item) or regex_get_tag("quote", item)
                    if exc:
                        evidence_items.append({
                            "source": src,
                            "page": pg,
                            "excerpt": exc
                        })
                parsed_data["evidence"] = evidence_items
                
            return parsed_data

        # Format the prompt using standard-specific templates if framework is VAPT
        is_vapt = "VAPT" in str(input_dict.get("standard", "")) or "vapt" in str(input_dict.get("control_id", "")).lower()
        active_template = self.prompt_template
        if is_vapt:
            if self.prompt_template == GENERATOR_PROMPT_TEMPLATE:
                active_template = VAPT_GENERATOR_PROMPT_TEMPLATE
            elif self.prompt_template == REFLECTION_PROMPT_TEMPLATE:
                active_template = VAPT_REFLECTION_PROMPT_TEMPLATE

        # GENERATOR_PROMPT_TEMPLATE/REFLECTION_PROMPT_TEMPLATE are framework-parameterized
        # (persona, "evaluate against {framework_name} control", etc.) so the same templates
        # serve ISO 27001, NIST CSF 2.0, and future frameworks without a separate copy each.
        # Unrecognized/empty standard values fall back to "ISO 27001" -- today's exact wording
        # -- so this is a no-op for every existing ISO 27001 audit. VAPT_* templates don't
        # reference these keys, so passing them is harmless there (str.format ignores unused
        # kwargs).
        # USE_CASES stores the short dropdown-value form ("SOC2", "DPDP", "BCMS", "XBOM") as
        # `standard` so app.js's category filters keep working -- expand it to a readable
        # display name here so the persona line doesn't read "specializing in XBOM".
        _framework_display_names = {
            "SOC2": "SOC 2 Type II", "DPDP": "DPDP Act 2023 (India's Digital Personal Data Protection Act and Rules 2025)",
            "BCMS": "ISO 22301 BCMS", "XBOM": "X-BOM / SBOM",
            "PQC": "Post-Quantum Cryptography (PQC) Readiness",
            "ISO 42001": "ISO/IEC 42001:2023 AI Management System",
        }
        _raw_standard = str(input_dict.get("standard") or "").strip()
        framework_name = _framework_display_names.get(_raw_standard.upper(), _raw_standard) or "ISO 27001"
        _other_framework_candidates = ["NIST", "CIS Controls", "SOC 2", "PCI DSS"]
        # Compare with whitespace stripped -- USE_CASES stores standard values like "SOC2"
        # (no space) while the example list reads "SOC 2" (with space); a plain substring
        # check on either side misses that match and would tell a SOC2 audit not to
        # introduce "SOC 2" requirements while auditing SOC 2.
        _fw_norm = framework_name.upper().replace(" ", "")
        other_frameworks_examples = ", ".join(
            f for f in _other_framework_candidates
            if f.upper().replace(" ", "") not in _fw_norm and _fw_norm not in f.upper().replace(" ", "")
        ) or "other unrelated frameworks"
        # The model has no idea what today's date is -- it answers from its training
        # cutoff, which is in the past. Observed on a real finding: a policy dated
        # April 2026 was reported as "dated in the future (April 2026), which
        # invalidates its current status", months AFTER April 2026 had passed. The
        # deterministic layer (validator.resolve_policy_validity) compares against
        # datetime.now() and got it right, but the model's own free-text
        # business_impact/justification is what the auditor actually reads, and it
        # was contradicting both the structured verdict and reality. Supplying the
        # real date is the only thing that lets the model reason about "expired",
        # "future-dated", "overdue" or "within the review cycle" correctly.
        from datetime import datetime as _dt
        _now = _dt.now()
        input_dict = {
            **input_dict,
            "framework_name": framework_name,
            "other_frameworks_examples": other_frameworks_examples,
            "current_date": _now.strftime("%d %B %Y"),
        }

        prompt = active_template.format(**input_dict)

        # ── Final real backstop ──────────────────────────────────────────────
        # _calculate_dynamic_context_budget() (retrieval.py) already sizes evidence
        # to fit, but that's a calculation done BEFORE this exact prompt is
        # assembled -- verify the REAL, fully-built prompt against the actual
        # tokenizer here, and trim evidence further if it's still somehow over,
        # instead of trusting the earlier estimate and risking the server's
        # "exceed_context_size_error" 400 response.
        try:
            from src.backend.ai.client import count_tokens, get_real_num_ctx
            real_ctx = get_real_num_ctx()
            completion_reserve = min(1536, max(768, int(real_ctx * 0.2)))
            MAX_PROMPT_TOKENS = max(3000, real_ctx - completion_reserve - 200)
            _trim_attempts = 0
            while count_tokens(prompt) > MAX_PROMPT_TOKENS and _trim_attempts < 15:
                ctx = input_dict.get("condensed_context") or ""
                if not ctx:
                    break  # nothing left to trim
                current_tokens = count_tokens(prompt)
                excess = current_tokens - MAX_PROMPT_TOKENS
                chars_to_remove = max(100, int(excess * 4.2))
                new_len = max(0, len(ctx) - chars_to_remove)
                input_dict["condensed_context"] = ctx[:new_len]
                prompt = active_template.format(**input_dict)
                _trim_attempts += 1
            if _trim_attempts > 0:
                print(
                    f"[TOKEN BUDGET] Trimmed evidence {_trim_attempts}x for control "
                    f"{input_dict.get('control_id', 'unknown')} to fit the real context size "
                    f"(final: {count_tokens(prompt)} tokens).",
                    flush=True
                )
        except Exception as e:
            print(f"[TOKEN BUDGET] Final backstop check failed, proceeding without it: {e}", flush=True)

        print(f"[LLM CHAIN] Querying '{self.model_name}' for {input_dict.get('control_id', 'unknown')}...", flush=True)
        try:
            from src.backend.ai.client import query_llm
            _stats = {}
            # session_id (== bg_key) threaded through so port_pool.py's live queue
            # notice has something to key into -- previously this was never passed
            # here, so every CPU-queue log/notice was always session_id=None for the
            # main generator/reflection/excel-scoping path (the overwhelming majority
            # of real usage), silently defeating any per-session queue visibility.
            content = query_llm(
                prompt=prompt,
                model=self.model_name,
                num_ctx=get_num_ctx(self.model_name),
                temperature=0.0,
                token_stats=_stats,
                session_id=input_dict.get("session_id"),
                # Match the actual HTTP request's timeout to the caller's own
                # wait budget (audit_graph.py's _calculate_adaptive_timeout()).
                # Previously this was never passed, so query_llm/port_pool computed
                # their own independent adaptive timeout -- when the two diverged,
                # the graph gave up and moved on while this thread kept running
                # and kept holding its port_pool concurrency slot until its own,
                # separately-computed timeout expired.
                timeout=input_dict.get("timeout"),
                # The audit graph passes timeout None: no ceiling, the request
                # fails only if the model falls silent.
                no_time_limit=input_dict.get("timeout") is None,
            )
            self.last_token_stats = _stats
            if not content or not content.strip():
                raise ValueError("Backend returned an empty response.")
                
            content_clean = content.strip()
            
            # Check if response is JSON (fallback support)
            if content_clean.startswith("{") or (content_clean.startswith("```json") and "{" in content_clean):
                print(f"[LLM CHAIN] Model returned JSON instead of XML. Parsing as JSON...", flush=True)
                json_str = content_clean
                if "```" in json_str:
                    blocks = re.findall(r'```(?:json)?\s*(.*?)\s*```', json_str, re.DOTALL)
                    if blocks:
                        json_str = blocks[0]
                if not (json_str.startswith("{") and json_str.endswith("}")):
                    start_idx = json_str.find("{")
                    end_idx = json_str.rfind("}")
                    if start_idx != -1 and end_idx != -1 and end_idx > start_idx:
                        json_str = json_str[start_idx:end_idx+1]
                data = json.loads(json_str)
            else:
                # Parse as XML (primary strategy)
                data = parse_xml_to_dict(content_clean)
                
            normalized_data = clean_and_normalize_data(data)
            return AuditFindingSchema(**normalized_data)
            
        except Exception as e:
            from src.backend.ai.client import LLMUnavailableError
            # The model never answered. Raised, not turned into a finding: this
            # used to return a NON_COMPLIANT assessment ("No assessment was
            # produced ...") -- a compliance verdict against the customer for a
            # control nothing assessed. The audit graph retries, then reports
            # the control Not Assessed.
            if isinstance(e, LLMUnavailableError):
                raise
            print(f"[LLM CHAIN ERROR] Parse failed for {input_dict.get('control_id', 'unknown')}: {e}", flush=True)
            control_id_str = str(input_dict.get('control_id', 'unknown'))

            # A parse/validation failure always falls through to an honest NON_COMPLIANT
            # finding below — never inferred as compliant from raw, un-vetted context text.

            # Detect if it's a validation gate failure (compliant status with no evidence)
            err_msg = str(e)
            if _stats.get("truncated"):
                # LLM response was cut off before completing, even after the 4096-token
                # retry in llm_client.py -- distinct from a genuine compliance gap, so
                # don't let it masquerade as one. requires_human_review is set below so
                # this is actually visible to the auditor rather than silently dropped.
                business_impact = (
                    f"Unable to determine compliance for {control_id_str}: the AI's response was cut off "
                    "before completing, even after retrying with a larger token budget."
                )
                justification = (
                    f"Response generation for {control_id_str} was truncated (token budget exceeded). "
                    "This is a generation issue, not evidence of a compliance gap."
                )
                missing_requirements = [
                    f"Re-run this control for {control_id_str} -- the previous attempt did not finish generating."
                ]
                recommendation = (
                    "Re-run this control. If it repeatedly truncates, the evidence context for this control "
                    "may be unusually large -- consider narrowing the uploaded evidence for this control."
                )
            elif "status cannot be set to 'COMPLIANT' if no evidence is found" in err_msg or "NO_EVIDENCE" in err_msg:
                business_impact = (
                    f"No evidence or configuration statement was found in the document to support control {control_id_str}. "
                    "This creates a compliance gap that may fail standard audits."
                )
                justification = (
                    f"The control was assessed as Non-Compliant because no relevant quotes, configuration proofs, "
                    "or policy statements were located in the uploaded document."
                )
                missing_requirements = [
                    f"Official policy documentation or implementation logs for {control_id_str} are missing."
                ]
                recommendation = (
                    f"Please upload supporting evidence such as system configuration screenshots, "
                    f"employee training records, or sign-off sheets for control {control_id_str} to satisfy compliance."
                )
            elif any(k in err_msg.lower() for k in (
                "timed out", "timeout", "read timed out", "connection", "connectionerror",
                "max retries", "refused", "unreachable", "remote end closed",
            )):
                # Same as above, for an infrastructure failure that reached here
                # without the LLMUnavailableError type.
                raise LLMUnavailableError(f"LLM request timed out or unreachable: {err_msg}") from e
            else:
                # General JSON / Formatting failure. Note this is about the MODEL'S
                # RESPONSE not parsing, not about the document being unstructured --
                # the wording used to blame the uploaded evidence for what is an
                # internal formatting failure.
                business_impact = (
                    f"Unable to automatically verify control {control_id_str}: the AI's response could not be "
                    "parsed into a valid finding. Manual verification is recommended."
                )
                justification = (
                    f"The model's response for {control_id_str} was not in the expected format and could not be "
                    "parsed, so no assessment was produced. This is a generation/formatting issue rather than a "
                    "conclusion about the uploaded document."
                )
                missing_requirements = [
                    f"Manual validation required for control {control_id_str} -- it was not successfully evaluated."
                ]
                recommendation = (
                    f"Re-run control {control_id_str}. If it keeps failing to parse, review the model's raw "
                    "output for this control before concluding anything about the evidence."
                )

            # Map severity_score based on default severity for fallback
            fallback_score = 5.5
            if control_default_severity == "Critical":
                fallback_score = 9.5
            elif control_default_severity == "High":
                fallback_score = 8.0
            elif control_default_severity == "Medium":
                fallback_score = 5.5
            elif control_default_severity == "Low":
                fallback_score = 2.0

            return AuditFindingSchema(
                status="NON_COMPLIANT",
                severity=control_default_severity,
                evidence_strength="None",
                control_coverage=0,
                evidence_count=0,
                business_impact=business_impact,
                remediation_priority="High" if control_default_severity in ("High", "Critical") else "Medium",
                justification=justification,
                missing_requirements=missing_requirements,
                recommendation=recommendation,
                evidence=[],
                policy_present="No",
                evidence_present="No",
                severity_score=fallback_score
            )

def get_generator_chain(model_name: str, url: str = None):
    """
    Returns a native Ollama chain for generating the initial draft finding.
    """
    return NativeOllamaChain(model_name, GENERATOR_PROMPT_TEMPLATE, url)

def get_reflection_chain(model_name: str, url: str = None):
    """
    Returns a native Ollama chain for critique and self-correction reflection.
    """
    return NativeOllamaChain(model_name, REFLECTION_PROMPT_TEMPLATE, url)

def get_rag_qa_chain(model_name: str, url: str = None):
    """Customize scope only: plain document Q&A, no control/policy framing.

    Uses RAG_QA_PROMPT_TEMPLATE. Nothing else selects this chain -- Excel Scoping
    still gets get_excel_scoping_chain() and Manual scope still gets
    get_generator_chain(), both unchanged.
    """
    return NativeOllamaChain(model_name, RAG_QA_PROMPT_TEMPLATE, url)

def get_excel_scoping_chain(model_name: str, url: str = None):
    """
    Returns a native Ollama chain for the Two-Phase Excel Scoping mode.
    Uses EXCEL_SCOPING_JUDGE_PROMPT_TEMPLATE — the LLM acts as a judge-only,
    receiving pre-extracted paragraphs from locked files. It never searches.
    This eliminates N/A evidence and wrong-file citations structurally.
    """
    return NativeOllamaChain(model_name, EXCEL_SCOPING_JUDGE_PROMPT_TEMPLATE, url)
