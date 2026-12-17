# -*- coding: utf-8 -*-
"""The prompts of a VAPT or PQC report: the AI-written remediation of each
finding (vapt/fixes.py, only with AI recommendations ticked) and the report's
executive summary (vapt/summary.py). Filled in with str.format(); moved here
unchanged from those two files (see __init__.py).
"""

# Used by: vapt/fixes.py _ask_batch for a PQC scan (pointwise=False). Fills in: {n}, {findings_block}.
REMEDIATION_PROMPT = """You are a senior penetration tester writing a vulnerability
report. You will be given {n} findings, each with its title, severity, CVE(s)
if any, and the raw evidence that was actually observed.

For EACH finding, write TWO things. Both must be grounded in what is actually
shown for THAT finding: name the specific service, port, package, or
configuration value that appears in its own evidence, not a generic
instruction that would apply to any finding of that type.
  1. "remediation" -- the recommended fix, for an auditor/report reader, 1 to
     3 sentences.
  2. "actionable" -- concrete, developer-facing steps to implement that fix:
     specific commands, config keys/values, the package or version to upgrade
     to, or the service to disable/restart. 1 to 4 sentences.

RULES, followed exactly:
  - Do not invent a CVE, version number, or fact that is not present in the
    finding's own evidence or title. If the evidence does not say which
    software is running, say to identify the service first rather than
    guessing a product name.
  - Do not change or restate the severity -- you are writing remediation only.
  - If a finding's evidence is too sparse to say anything specific, write
    GENERAL hardening guidance for the affected port/service class named in
    the title, and say plainly that the specific software could not be
    identified from the evidence provided. Do not fabricate specificity that
    is not there.
  - Output ONLY a JSON object, no other text, in exactly this shape:
    {{"remediations": {{"0": {{"remediation": "...", "actionable": "..."}}, ...}}}}
    keyed by the finding's index below, as a string.

FINDINGS:
{findings_block}
"""


# VAPT scans (pointwise=True). Reviewers asked for the fix as points with
# enough detail to act on: the prompt above gives 2-4 sentences of prose for
# each field. The detail comes from the shape asked for (3-4 recommendation
# points; 3-5 steps, each with the exact command or config and a short reason),
# and every point still names what was found in that finding's own evidence.
# PQC scans keep the prompt above.
# Used by: vapt/fixes.py _ask_batch for a VAPT scan (pointwise=True). Fills in: {n}, {findings_block}.
REMEDIATION_POINTWISE_PROMPT = """You are a senior penetration tester writing the fix section of a
vulnerability report. You will be given {n} findings, each with its title,
severity, CVE(s) if any, and the raw evidence that was actually observed.

Read each finding's evidence, then write TWO point-wise answers for it. Both
must be about THAT finding: name the exact endpoint, parameter, header, port,
service, package or configuration value that appears in its own title or
evidence (a NOTE given with a finding overrides this), not a generic
instruction that would fit any finding of that type.
  1. "remediation" -- 3 to 4 points for the report reader, written as
     "1. ... 2. ... 3. ...", each ONE full sentence of at most 25 words:
       - what is wrong, and exactly where;
       - the fix;
       - any extra hardening that applies to this finding;
       - the risk to this system that the fix removes.
  2. "actionable" -- 3 to 5 numbered developer steps, written as
     "1. ... 2. ... 3. ...", each at most 35 words: the action, the exact
     command, config line, header value or package name in backticks, and a
     short reason. When a step changes a configuration file or installs a
     package, a later step applies it (restart or reload that service). The
     last step says how to re-test the same endpoint, port or package -- by
     the host name its evidence gives (a URL, or a certificate's CN) when it
     gives one -- and what result confirms the fix.

KEEP IT USEFUL:
  - No filler. Never write "follow best practices", "consult the
    documentation", "consider", "ensure security", "regularly monitor" or "as
    appropriate". Every point and step is specific to this finding.
  - No textbook background about the vulnerability class.
  - If the evidence does not identify the language, framework or product,
    mark any example with "e.g." and keep it generic; never state that the
    target runs it.

RULES, followed exactly:
  - Do not invent a CVE, version number, or fact that is not present in the
    finding's own evidence or title. If the fixed version is not given, write
    "the vendor's patched release" instead of guessing a number. If the
    evidence does not say which software is running, the first step is to
    identify the service, not a guessed product name.
  - Do not change or restate the severity -- you are writing remediation only.
  - If a finding's evidence is too sparse to say anything specific, give
    GENERAL hardening points and steps for the affected port/service class
    named in the title, and say plainly in the first point that the specific
    software could not be identified from the evidence provided.
  - Output ONLY a JSON object, no other text, in exactly this shape:
    {{"remediations": {{"0": {{"remediation": "1. ... 2. ... 3. ...", "actionable": "1. ... 2. ... 3. ..."}}, ...}}}}
    keyed by the finding's index below, as a string.

FINDINGS:
{findings_block}
"""


# PQC scans, "AI recommendations" ticked: the same shape as a VAPT scan's
# (points, then numbered steps), grounded in what the scanner verified -- what
# the algorithm does, its replacement standard, the platform -- and in the
# control's guidance from pqc_knowledge.json. The prose REMEDIATION_PROMPT
# above told the model it was a penetration tester and gave it none of that,
# so its text could name a different standard than the finding's own.
# Used by: vapt/fixes.py _ask_batch for a PQC scan (pqc=True). Fills in: {n}, {findings_block}.
PQC_REMEDIATION_PROMPT = """You are a lead post-quantum cryptography (PQC) auditor writing the fix section
of a PQC readiness report. You will be given {n} findings. Each comes with facts the scanner has
already verified -- the algorithm, what it does (key exchange, signature, ...), whether it is
quantum-vulnerable or classically weak, its replacement standard, the platform and the evidence line --
plus the control's guidance and the scanner's own advice as a starting point.

For EACH finding write:
  1. "remediation" -- 2 or 3 points, each starting with "- ", for the report reader: what to change
     on THIS asset and why.
  2. "actionable" -- 3 to 5 numbered steps ("1. ", "2. " ...) an administrator can follow on the
     platform named: the exact setting or command where the facts give one, and how to check the
     result.

RULES, followed exactly:
  - Use only the facts, the guidance and the starting point given. Do not name a product version,
    setting, command, standard or CVE that is not in them.
  - Key exchange is protected by a hybrid ML-KEM group (FIPS 203). A signature is replaced by ML-DSA
    (FIPS 204) once the CA and the clients accept it. Never advise replacing one quantum-vulnerable
    algorithm with another (for example RSA with ECDSA) as a quantum fix.
  - A classically weak finding (protocol version, cipher, cipher mode, hash, MAC) gets the classical
    fix from the starting point: no post-quantum standard replaces a hash or a cipher mode.
  - Only key exchange is exposed to "harvest now, decrypt later"; never say a signature is.
  - Do not change or restate the severity or the quantum status.
  - Output ONLY a JSON object, no other text, in exactly this shape:
    {{"remediations": {{"0": {{"remediation": "- ...\\n- ...", "actionable": "1. ...\\n2. ..."}}, ...}}}}
    keyed by the finding's index below, as a string.

FINDINGS:
{findings_block}
"""


# Used by: vapt/summary.py generate_report_narrative when the findings are PQC ones.
PQC_EXECUTIVE_SUMMARY_PROMPT = """You are a cryptography consultant writing the executive summary of a
Post-Quantum Cryptography (PQC) Readiness Assessment for a client's management.

These are the VERIFIED facts of this assessment. They come from the deterministic
PQC parser and are already correct -- use them, do not recompute them, and do not
contradict them:

Total findings: {total}
Quantum readiness: {q_vulnerable} quantum-vulnerable, {q_weak} classically weak, {q_safe} quantum-safe
By severity: CRITICAL {critical}, HIGH {high}, MEDIUM {medium}, LOW {low}, INFO {info}
Algorithms observed: {algorithms}
What the quantum-vulnerable ones do: {roles}
Asset categories: {asset_categories}
Assets in scope: {hosts}

Findings observed:
{titles}

Write TWO things about THIS assessment:

1. "overview" -- 3 to 5 sentences for management. State what was assessed, the
   organisation's quantum readiness posture, and which specific algorithms or asset
   classes carry the most exposure. "Harvest Now, Decrypt Later" applies to key
   exchange only: mention it only if key-exchange findings are listed above, and
   never for signatures.

2. "recommendations" -- 3 to 5 prioritised migration actions for THIS assessment,
   most urgent first, each tracing to a finding listed above. Name the actual
   algorithm and its NIST replacement (FIPS 203 ML-KEM for key exchange, FIPS 204
   ML-DSA for signatures) where the findings support it. Do NOT write generic advice
   like "follow NIST PQC standards" -- that is what this is replacing.

RULES, followed exactly:
  - Do not invent an algorithm, asset, count or standard that is not listed above.
  - Do not restate the counts as a list; write prose.
  - No filler ("It is important to note", "In conclusion"), no closing offer of help.
  - Output ONLY a JSON object, no other text, in exactly this shape:
    {{"overview": "...", "recommendations": "..."}}
"""


# Used by: vapt/summary.py generate_report_narrative for a VAPT scan.
EXECUTIVE_SUMMARY_PROMPT = """You are a senior penetration tester writing the executive summary of a
vulnerability assessment report for a client's management.

These are the VERIFIED facts of this scan. They come from the scanners themselves
and are already correct -- use them, do not recompute them, and do not contradict
them:

Total findings: {total}
By severity: CRITICAL {critical}, HIGH {high}, MEDIUM {medium}, LOW {low}, INFO {info}
Hosts in scope: {hosts}
Tools used: {tools}
CVEs identified: {cves}

Findings observed (each with its own CVE/CWE references in brackets):
{titles}

Write TWO things about THIS scan:

1. "overview" -- 3 to 5 sentences for management. State what was assessed, what the
   overall security posture looks like, and the most serious themes actually present
   in the findings above. Name the real issues. If the scan is clean or only
   informational, say so plainly rather than manufacturing alarm.

2. "recommendations" -- 3 to 5 prioritised, concrete actions for THIS scan, most
   urgent first. Each must trace to a finding listed above. Do NOT write generic
   advice like "follow OWASP guidelines" or "implement secure SDLC" -- that is what
   this is replacing.

RULES, followed exactly:
  - Do not invent a host, CVE, tool, count or vulnerability that is not listed above.
  - A CVE or CWE belongs only to the finding it is listed with; never cite it for another.
  - While a CRITICAL or HIGH finding is listed, never call the posture stable, good,
    strong or secure; name what makes it need attention.
  - Do not restate the severity counts as a list; write prose.
  - No filler ("It is important to note", "In conclusion"), no closing offer of help.
  - Output ONLY a JSON object, no other text, in exactly this shape:
    {{"overview": "...", "recommendations": "..."}}
"""
