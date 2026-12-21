# -*- coding: utf-8 -*-
"""India's Digital Personal Data Protection Act, 2023 and DPDP Rules, 2025: the controls a
DPDP audit judges, in the same shape as every other entry of USE_CASES (as ISO 42001's).

These replace the 15 generic "DPDP / GDPR" privacy controls that USE_CASES carried
(2026-12-14, the owner): those named no section of the Act, held GDPR ideas the Act
does not have, and missed duties it does (consent managers, nomination, the children's
tracking ban, Significant Data Fiduciary duties). The ids stay DPDP-1, DPDP-2 ... so
Excel scope sheets that name them still resolve (iso/excel.py), and DPDP-1..15 keep
the sl numbers 135-149 of the controls they replace.

The wording is ours; section and rule numbers are the Act's and the Rules', because
auditors and scope sheets use them. Checked 2026-12-14 against PIB's backgrounder on
the Rules (17 Nov 2025: notice, breach message to individuals, contact person,
90-day response to rights requests, nomination, children and disability consent,
SDF audit and DPIA, localisation, 18-month phase-in). The 72-hour detailed report to
the Board and the one-year minimum retention of logs come from legal analyses of the
notified Rules (Bar & Bench, Storyboard18), not from that backgrounder. Most duties
apply from 13 May 2027 (18 months after notification on 13/14 Nov 2025).

The auditor's sub-questions and fix advice live in knowledge/dpdp_knowledge.json and
are merged into these entries only (controls.py).
"""

STANDARD = "DPDP"
_REUSED_SL = list(range(135, 150))   # the sl numbers of the 15 controls replaced
NEXT_SL = 283                        # ISO 42001 holds 218-282; custom controls start at 10000

# id, title, reference, severity, what the evidence should show, what to verify
_GROUPS = [
    ("Processing personal data", [
        ("DPDP-1", "Lawful grounds for processing", "Section 4", "HIGH",
         "A record of each processing activity naming its lawful purpose and its ground: the Data Principal's "
         "consent, or one of the legitimate uses of Section 7.",
         "Verify personal data is processed only for a lawful purpose, and that each processing activity is "
         "based on consent or on a legitimate use the Act allows."),
        ("DPDP-2", "Notice to Data Principals", "Section 5, Rule 3", "HIGH",
         "A consent notice given on its own, separate from other information, in clear and plain language: the "
         "personal data and the specific purpose, how to withdraw consent, how to exercise rights and how to "
         "complain to the Data Protection Board.",
         "Verify a clear, standalone notice is given before or when consent is asked, itemising the personal "
         "data and the specific purpose, and explaining withdrawal, rights and the route to the Board."),
        ("DPDP-3", "Valid consent", "Section 6", "HIGH",
         "A consent mechanism and records showing consent is free, specific, informed, unconditional and "
         "unambiguous, given by a clear affirmative action, and limited to the data needed for the purpose.",
         "Verify consent is obtained by a clear affirmative action for a specific purpose, limited to the "
         "personal data necessary for it, and that consent records can be produced per Data Principal."),
        ("DPDP-4", "Withdrawal of consent", "Section 6(4)-(6)", "HIGH",
         "A withdrawal process as easy as giving consent, and evidence that processing (by the fiduciary and its "
         "processors) stops within a reasonable time after withdrawal.",
         "Verify a Data Principal can withdraw consent as easily as it was given, and that processing by the "
         "fiduciary and its processors stops after withdrawal."),
        ("DPDP-5", "Consent Managers", "Section 6(7)-(9), Rule 4", "LOW",
         "Where consent is managed through a Consent Manager: that it is registered with the Board, and the "
         "integration and records it keeps. Not applicable when no Consent Manager is used.",
         "Verify any Consent Manager used is registered with the Data Protection Board and that consents given "
         "through it are honoured and recorded."),
        ("DPDP-6", "Legitimate uses without consent", "Section 7", "MEDIUM",
         "A documented basis for each processing done without consent (for example data given voluntarily for a "
         "specified purpose, employment, legal obligation, medical emergency), with its scope.",
         "Verify that processing without consent is limited to the legitimate uses in Section 7 and that each "
         "is documented with its purpose."),
    ]),
    ("Obligations of the Data Fiduciary", [
        ("DPDP-7", "Accountability for processing", "Section 8(1)", "MEDIUM",
         "A privacy or data protection policy approved by management, named owners for DPDP compliance, and "
         "records of processing (what data, purpose, ground, systems, processors, retention).",
         "Verify the fiduciary takes responsibility for compliance, including for processing done on its behalf, "
         "with a policy, owners and a record of its processing activities."),
        ("DPDP-8", "Data Processor contracts", "Section 8(2)", "HIGH",
         "Valid contracts with every Data Processor that processes personal data on the fiduciary's behalf, "
         "covering purpose, security safeguards, breach reporting and deletion on end of service.",
         "Verify personal data is given to Data Processors only under a valid contract that binds them to the "
         "fiduciary's instructions, security safeguards and deletion."),
        ("DPDP-9", "Accuracy and completeness", "Section 8(3)", "MEDIUM",
         "A process ensuring personal data is complete, accurate and consistent where it is used to make a "
         "decision about the Data Principal or is disclosed to another fiduciary.",
         "Verify personal data used for decisions affecting the Data Principal, or disclosed to another "
         "fiduciary, is kept complete, accurate and consistent."),
        ("DPDP-10", "Reasonable security safeguards", "Section 8(4)-(5), Rule 6", "CRITICAL",
         "Technical and organisational measures protecting personal data: encryption, masking or tokenisation, "
         "access control, logging and monitoring of access with logs kept for at least one year, backups for "
         "continuity, and security terms in processor contracts.",
         "Verify reasonable security safeguards protect personal data against breach, including encryption or "
         "masking, access control, monitored access logs retained for at least a year, and backups."),
        ("DPDP-11", "Personal data breach intimation", "Section 8(6), Rule 7", "CRITICAL",
         "A breach response procedure that informs each affected Data Principal without delay, in plain language "
         "(what happened, likely impact, steps taken, what they can do, a contact), and informs the Data "
         "Protection Board without delay with a detailed report within 72 hours.",
         "Verify the fiduciary has a procedure to intimate every personal data breach to affected Data Principals "
         "and to the Data Protection Board, with the required content and timelines."),
        ("DPDP-12", "Erasure and retention", "Section 8(7)-(8), Rule 8", "HIGH",
         "A retention schedule and erasure process: personal data is erased (also by processors) when consent is "
         "withdrawn or the purpose is no longer served, unless the law requires retention; the time limits that "
         "apply to the fiduciary's class (Third Schedule) are known.",
         "Verify personal data is erased, including by processors, once consent is withdrawn or the specified "
         "purpose is served, unless retention is required by law, following a documented retention schedule."),
        ("DPDP-13", "Published contact for personal data questions", "Section 8(9), Rule 9", "MEDIUM",
         "The business contact of a Data Protection Officer or a designated person who answers Data Principals' "
         "questions about their personal data, published on the website or app and given in responses.",
         "Verify the contact details of the person who answers Data Principals' questions (or the DPO) are "
         "published prominently and included in communications."),
        ("DPDP-14", "Grievance redressal", "Sections 8(10) and 13, Rule 14", "HIGH",
         "An effective grievance redressal mechanism with published means of complaint, records of grievances, "
         "and responses within the period set, not exceeding ninety days.",
         "Verify Data Principals can raise grievances through a published mechanism and receive a response "
         "within the prescribed period (at most 90 days)."),
    ]),
    ("Special categories and transfers", [
        ("DPDP-15", "Children's personal data", "Section 9, Rule 10", "HIGH",
         "Verifiable consent of a parent or lawful guardian before processing a child's data (age and identity "
         "checks), and no tracking, behavioural monitoring or targeted advertising directed at children, except "
         "where exempt.",
         "Verify verifiable parental consent is obtained before processing children's personal data, and that "
         "children are not tracked, behaviourally monitored or targeted with advertising."),
        ("DPDP-16", "Persons with disability", "Section 9, Rule 11", "MEDIUM",
         "For a person with a disability who cannot decide even with support: verifiable consent of the lawful "
         "guardian, with the guardianship verified.",
         "Verify that consent for such a person is obtained from a lawful guardian whose guardianship has been "
         "verified."),
        ("DPDP-17", "Transfer of personal data outside India", "Section 16, Rule 15", "HIGH",
         "A register of cross-border transfers (data, destination country, recipient) and a check that no "
         "transfer goes to a country restricted by the Central Government, nor breaks a sector law.",
         "Verify transfers of personal data outside India are known, recorded and meet any restriction or "
         "requirement the Central Government or sector laws set."),
    ]),
    ("Rights of Data Principals", [
        ("DPDP-18", "Right to access information", "Section 11", "HIGH",
         "A process to give a Data Principal, on request, a summary of their personal data and the processing, "
         "and the identities of fiduciaries and processors it was shared with.",
         "Verify Data Principals can obtain a summary of their personal data, the processing done, and with whom "
         "it was shared, within the prescribed period."),
        ("DPDP-19", "Right to correction, completion, updating and erasure", "Section 12", "HIGH",
         "A process to correct, complete, update or erase personal data on request, with records of requests "
         "and responses within the prescribed period.",
         "Verify requests to correct, complete, update or erase personal data are acted on within the prescribed "
         "period (at most 90 days)."),
        ("DPDP-20", "Right to nominate", "Section 14", "LOW",
         "A way for a Data Principal to nominate another person to exercise their rights in case of death or "
         "incapacity.",
         "Verify Data Principals can nominate a person to exercise their rights on their behalf."),
    ]),
    ("Significant Data Fiduciary (only where notified as one)", [
        ("DPDP-21", "Data Protection Officer in India", "Section 10(2)(a)", "MEDIUM",
         "Appointment of a Data Protection Officer based in India who represents the Significant Data "
         "Fiduciary and reports to its Board of Directors or governing body.",
         "Verify a Significant Data Fiduciary has appointed a Data Protection Officer based in India, "
         "responsible to its board, and publishes the DPO's contact."),
        ("DPDP-22", "Independent data audit", "Section 10(2)(b), Rule 13", "MEDIUM",
         "Appointment of an independent data auditor and an audit every twelve months, with significant "
         "observations reported to the Data Protection Board.",
         "Verify a Significant Data Fiduciary has an independent data audit every twelve months and reports its "
         "significant observations to the Board."),
        ("DPDP-23", "Data Protection Impact Assessment", "Section 10(2)(c), Rule 13", "MEDIUM",
         "A Data Protection Impact Assessment every twelve months, due diligence that algorithmic software "
         "does not risk Data Principals' rights, and compliance with any localisation direction for specified "
         "data.",
         "Verify a Significant Data Fiduciary carries out a DPIA every twelve months, checks its algorithmic "
         "software for risks to Data Principals' rights, and follows any data localisation direction."),
    ]),
]


# The words evidence for each control would contain, for the keyword half of the hybrid
# search (iso/keyword_weights.py). Used in place of the generated keywords for DPDP
# only: generate_keywords() expands DPDP's text into noise ("llm", "machine learning",
# "they") through synonyms written for ISO 27001.
_COMMON = ["personal data", "data principal", "data fiduciary", "dpdp", "data protection"]
DPDP_KEYWORDS = {
    "DPDP-1": ["lawful purpose", "lawful basis", "ground for processing", "consent", "legitimate use",
               "processing activity", "purpose of processing"],
    "DPDP-2": ["privacy notice", "consent notice", "notice", "itemised", "specific purpose", "withdraw consent",
               "data protection board", "plain language", "how to complain"],
    "DPDP-3": ["consent", "affirmative action", "opt-in", "consent record", "consent log", "free specific informed",
               "unambiguous", "checkbox", "pre-ticked"],
    "DPDP-4": ["withdraw consent", "withdrawal", "opt-out", "revoke consent", "unsubscribe", "cease processing"],
    "DPDP-5": ["consent manager", "registered with the board", "consent platform", "account aggregator"],
    "DPDP-6": ["legitimate use", "voluntarily provided", "employment purpose", "legal obligation",
               "medical emergency", "without consent", "section 7"],
    "DPDP-7": ["privacy policy", "data protection policy", "record of processing", "ropa", "data inventory",
               "privacy owner", "privacy training", "accountability"],
    "DPDP-8": ["data processor", "processor agreement", "data processing agreement", "dpa", "vendor contract",
               "sub-processor", "on behalf", "third party processor"],
    "DPDP-9": ["accuracy", "accurate", "complete", "consistent", "data quality", "update records", "verification"],
    "DPDP-10": ["encryption", "encrypted", "masking", "tokenisation", "tokenization", "pseudonymisation",
                "access control", "access log", "logs retained", "one year", "monitoring", "backup",
                "security safeguards", "aes", "tls"],
    "DPDP-11": ["data breach", "personal data breach", "breach notification", "breach intimation",
                "notify affected", "72 hours", "data protection board", "incident response", "without delay"],
    "DPDP-12": ["retention", "retention schedule", "retention period", "erasure", "erase", "deletion", "delete",
                "purpose served", "purge", "third schedule"],
    "DPDP-13": ["data protection officer", "dpo", "contact", "grievance officer", "email", "designated person",
                "published on website"],
    "DPDP-14": ["grievance", "complaint", "grievance redressal", "90 days", "ninety days", "grievance officer",
                "response time", "escalation"],
    "DPDP-15": ["child", "children", "minor", "under 18", "parental consent", "guardian", "age verification",
                "tracking", "behavioural monitoring", "targeted advertising"],
    "DPDP-16": ["disability", "lawful guardian", "guardian consent", "verified guardian"],
    "DPDP-17": ["cross-border", "transfer outside india", "data localisation", "data localization",
                "overseas", "foreign server", "data residency", "outside india"],
    "DPDP-18": ["right to access", "access request", "summary of personal data", "data subject request",
                "data principal request", "shared with"],
    "DPDP-19": ["correction", "rectification", "update", "erasure request", "right to erasure", "completion",
                "request within", "90 days"],
    "DPDP-20": ["nominate", "nomination", "nominee", "death", "incapacity"],
    "DPDP-21": ["data protection officer", "dpo", "based in india", "significant data fiduciary",
                "reports to board", "board of directors"],
    "DPDP-22": ["independent data auditor", "data audit", "annual audit", "twelve months",
                "significant data fiduciary", "audit report"],
    "DPDP-23": ["data protection impact assessment", "dpia", "impact assessment", "algorithmic",
                "algorithm", "localisation", "significant data fiduciary", "twelve months"],
}
DPDP_KEYWORDS = {k: list(dict.fromkeys(v + _COMMON)) for k, v in DPDP_KEYWORDS.items()}


def _entry(sl, cid, title, ref, severity, expected, hint, category):
    return {
        "sl": sl,
        "standard": STANDARD,
        "category": category,
        "label": f"{title} ({cid})",
        "icon": "🔐",
        "use_case": f"{cid} {title}",
        "expected": f"{expected} (DPDP Act 2023 / DPDP Rules 2025: {ref})",
        "format": "PDF",
        "prompt_hint": f"Verify compliance against India's Digital Personal Data Protection Act 2023 ({ref}): "
                       f"{title}. {hint}",
        "scope_tags": ["Privacy"],
        "severity": severity,
        "finding": f"No documented evidence found for {cid} ({title}, {ref}).",
        "recommendation": f"Establish, document, and implement procedures to satisfy {cid} ({title}, {ref}).",
    }


def _build():
    out, nxt, i = [], NEXT_SL, 0
    for name, rows in _GROUPS:
        category = f"DPDP Act 2023 — {name}"
        for cid, title, ref, sev, expected, hint in rows:
            if i < len(_REUSED_SL):
                sl = _REUSED_SL[i]
            else:
                sl, nxt = nxt, nxt + 1
            out.append(_entry(sl, cid, title, ref, sev, expected, hint, category))
            i += 1
    return out


DPDP_USE_CASES = _build()
