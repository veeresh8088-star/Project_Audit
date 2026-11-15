# -*- coding: utf-8 -*-
"""Writes the ISO 42001 sample evidence pack into this folder: python make_samples.py

The .docx files are not in git (.gitignore keeps every .docx out, so client documents cannot slip in);
this script recreates them, and expected.json, exactly.

Two controls, as the owner asks for live samples: one the evidence supports
(A.2.2 AI policy) and one it shows a gap for (A.6.2.4 verification and
validation). The company is invented. expected.json is written here, before any run.
"""
import json
import os

from docx import Document

OUT = os.path.dirname(os.path.abspath(__file__))


def write(name, title, paras):
    d = Document()
    d.add_heading(title, level=1)
    for p in paras:
        if p.startswith("## "):
            d.add_heading(p[3:], level=2)
        else:
            d.add_paragraph(p)
    d.save(os.path.join(OUT, name))


write("Sahyadri_AI_Policy_v1.2.docx", "Sahyadri Finance Ltd - Artificial Intelligence Policy", [
    "Document ID: SFL-POL-AI-001. Version: 1.2. Classification: Internal.",
    "Approved by: Board of Directors. Approval date: 12 March 2026. Policy owner: Chief Risk Officer. "
    "Next review due: March 2027.",
    "## 1. Purpose",
    "This policy sets the rules for developing, buying and using artificial intelligence (AI) systems at "
    "Sahyadri Finance Ltd, so that they are used responsibly, lawfully and in line with our business strategy.",
    "## 2. Scope",
    "The policy applies to every AI system the company develops, provides or uses, including the CreditScore "
    "retail credit scoring model, the customer service chatbot and AI features in third-party software.",
    "## 3. Commitments",
    "The company commits to meet applicable legal and regulatory requirements, including the Digital Personal "
    "Data Protection Act 2023 and Reserve Bank of India guidance, and to continually improve its AI management "
    "system. AI objectives are set each year by the AI Governance Committee within the frame of this policy.",
    "## 4. Alignment with other policies",
    "This policy is read with the Information Security Policy, the Privacy Policy, the Model Risk Management "
    "Policy and the Outsourcing Policy.",
    "## 5. Roles",
    "The AI Governance Committee, chaired by the Chief Risk Officer, oversees AI systems. Each AI system has a "
    "named business owner.",
    "## 6. Verification and validation",
    "Every AI model shall be verified and validated against documented acceptance criteria for accuracy, "
    "fairness and robustness before it is deployed, and the validation report shall be approved by the Model "
    "Risk team. No model may be released without that approval.",
    "## 7. Review and communication",
    "This policy is reviewed every year, or earlier after a significant change. It is published on the "
    "company intranet and communicated to all staff.",
])

write("Board_Minutes_2026-03-12_AI_Policy.docx", "Sahyadri Finance Ltd - Minutes of the Board Meeting, 12 March 2026", [
    "Present: Chairperson, Managing Director, four independent directors, Chief Risk Officer (by invitation).",
    "## Item 4: Artificial Intelligence Policy",
    "The Chief Risk Officer presented the Artificial Intelligence Policy, version 1.2 (SFL-POL-AI-001).",
    "Resolution 4/2026: The Board approved the Artificial Intelligence Policy version 1.2 with effect from "
    "12 March 2026 and directed that it be reviewed annually.",
    "Action: the Chief Risk Officer to publish the policy on the intranet and send it to all staff by "
    "15 March 2026.",
    "Status recorded on 16 March 2026: the policy was published on the intranet on 14 March 2026 and e-mailed to "
    "all 1,240 employees on 15 March 2026.",
])

write("CreditScore_v2.1_Model_Card.docx", "CreditScore v2.1 - Model Card", [
    "Model: CreditScore, version 2.1. Owner: Retail Credit Analytics. Deployed to production: 2 February 2026.",
    "Purpose: estimates the probability of default of retail loan applicants to support credit decisions; "
    "final decisions are taken by credit officers.",
    "Training data: loan applications from April 2021 to September 2025 (412,000 records) from the loan "
    "origination system.",
    "## Verification and validation",
    "No validation report exists for version 2.1. Acceptance criteria for accuracy and fairness have not been "
    "defined. Version 2.1 was released without a Model Risk sign-off because of the business deadline. An "
    "independent validation is planned for the third quarter of 2026.",
    "## Monitoring",
    "Approval rates are reported monthly to the Retail Credit head.",
])

expected = {
    "framework": "ISO 42001",
    "controls": {
        "A.2.2": {"expected": "COMPLIANT",
                  "why": "Approved, dated AI policy (policy) and board minutes approving and communicating it (evidence)."},
        "A.6.2.4": {"expected": "NON_COMPLIANT",
                    "why": "The policy requires validation against acceptance criteria, but the model card says no "
                           "validation report and no acceptance criteria exist for the deployed v2.1."},
    },
}
with open(os.path.join(OUT, "expected.json"), "w", encoding="utf-8") as f:
    json.dump(expected, f, indent=2)
print("written to", OUT, sorted(os.listdir(OUT)))
