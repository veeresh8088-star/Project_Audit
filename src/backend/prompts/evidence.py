# -*- coding: utf-8 -*-
"""The prompts an ISO run sends before it judges any control: the summary of
the evidence's scope, and the security topics the evidence covers (used to
pick the controls of an automatic scope). Both are in jobs/runner.py's run,
filled in with str.format(); moved here unchanged from there (they were
f-strings in the code: see __init__.py).
"""

# Used by: jobs/runner.py _generate_context_summary, at the start of an ISO run.
# Fills in: {sample_text} -- the first 8000 characters of the evidence.
CONTEXT_SUMMARY_PROMPT = """You are a forensic compliance auditor assistant.
Analyze the following document beginning text and extract its overall scope:
1. What is the main purpose of this document?
2. What are the key topics it covers?
3. What does it explicitly state it does NOT cover (exclusions)?

Keep your response brief, under 150 words.

--- START DOCUMENT TEXT ---
{sample_text}
--- END DOCUMENT TEXT ---

Output:"""


# Used by: jobs/runner.py generate_ollama_findings (_extract_topics_llm), for an
# automatic scope. Fills in: {files_block} -- each file's name and opening text.
EVIDENCE_TOPICS_PROMPT = """You are a security auditor assistant. Below are evidence files for an ISO 27001 audit.
Extract the specific security topics these files cover.
Rules:
- Return ONLY a JSON array of short topic strings (1-4 words each)
- Cover ALL files listed
- Focus on: authentication, access control, logging, NTP/clock, cloud, backup, encryption, fraud, monitoring
- Maximum 20 topics, no duplicates
- No explanation, just the JSON array

Evidence Files:
{files_block}

Return format: ["topic1", "topic2", ...]"""
