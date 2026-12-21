# -*- coding: utf-8 -*-
"""The questionnaires that ship with the product.

    dpdp-readiness        DPDP Act 2023 + Rules 2025: one question per control of the DPDP audit
                          (iso/controls_dpdp.py), with its section / rule; questions that apply only to
                          some organisations (Consent Managers, children, disability, transfers outside
                          India, Significant Data Fiduciaries) are shown only when they apply
    gdpr-readiness        EU GDPR: the duties a bank serving EU residents is asked about, by article
    dpia-dpdp             a guided DPIA: the processing, necessity, likelihood and severity of harm,
                          safeguards, rights, special cases; its answers raise the DPIA's risks
    vendor-privacy-check  a Data Processor (vendor) check; the others start it when an answer says a
                          vendor handles the data

The wording is ours; section, rule and article numbers are the laws', because auditors use them.
A template that ships is read-only: copy it to change it. When the text here changes, the next
start publishes it as a new version (ensure_builtins); assessments keep the version they began on.
"""
import json
from typing import Dict, List

from . import questionnaire as qn

SEVERITY_WEIGHT = {"CRITICAL": 10, "HIGH": 8, "MEDIUM": 5, "LOW": 3}
SEVERITY_RISK = {"CRITICAL": (4, 5), "HIGH": (4, 4), "MEDIUM": (3, 3), "LOW": (2, 2)}


def ypn(weight: float, risk_title: str = "", category: str = "", li: int = 3, im: int = 3,
        na: bool = True, trigger_no: str = "") -> List[dict]:
    """Yes / Partly / No (/ Not applicable). No carries the weight and the risk; Partly half of each."""
    no = {"value": "no", "label": "No", "weight": weight}
    partly = {"value": "partly", "label": "Partly", "weight": round(weight / 2, 1)}
    if risk_title:
        no["risk"] = {"title": risk_title, "category": category, "likelihood": li, "impact": im}
        partly["risk"] = {"title": risk_title + " (partly)", "category": category,
                          "likelihood": max(1, li - 1), "impact": im}
    if trigger_no:
        no["trigger"] = trigger_no
    opts = [{"value": "yes", "label": "Yes", "weight": 0}, partly, no]
    if na:
        opts.append({"value": "na", "label": "Not applicable", "weight": 0})
    return opts


def yn(weight_yes: float = 0, weight_no: float = 0) -> List[dict]:
    return [{"value": "yes", "label": "Yes", "weight": weight_yes},
            {"value": "no", "label": "No", "weight": weight_no}]


# ── DPDP Act 2023 + Rules 2025 ───────────────────────────────────────────────
# Controls shown only when a gate question says they apply.
_GATES = {
    "DPDP-5": ("uses_cm", "Do you collect or manage consent through a Consent Manager registered with the Board?"),
    "DPDP-15": ("children", "Do you process personal data of children (anyone under 18)?"),
    "DPDP-16": ("disability", "Do you process personal data of persons with disability who have a lawful guardian?"),
    "DPDP-17": ("abroad", "Is personal data transferred to, or stored in, a country outside India?"),
}
_SDF_GATE = ("sdf", "Has the Government notified your organisation as a Significant Data Fiduciary?")


def _dpdp_content() -> dict:
    from src.backend.iso.controls_dpdp import _GROUPS
    sections = []
    for gi, (group, controls) in enumerate(_GROUPS, 1):
        qs = []
        if group.startswith("Significant Data Fiduciary"):
            qs.append({"key": _SDF_GATE[0], "text": _SDF_GATE[1], "type": "yes_no", "required": True,
                       "reference": "Section 10(1)", "category": group,
                       "help": "Sections 10(2)(a)-(c) and Rule 13 apply only to a notified Significant Data Fiduciary."})
        for cid, title, ref, sev, evidence, verify in controls:
            gate = _GATES.get(cid)
            if gate:
                qs.append({"key": gate[0], "text": gate[1], "type": "yes_no", "required": True,
                           "reference": ref, "category": group})
            li, im = SEVERITY_RISK[sev]
            q = {"key": cid.lower().replace("-", "_"), "text": f"{title}: is this in place?",
                 "type": "single", "required": True, "reference": f"{cid} | {ref}", "category": group,
                 "help": f"{verify} Evidence: {evidence}",
                 "options": ypn(SEVERITY_WEIGHT[sev], f"{title} not in place ({ref})", group, li, im, na=True)}
            if gate:
                q["show_if"] = {"question": gate[0], "in": ["yes"]}
            if group.startswith("Significant Data Fiduciary"):
                q["show_if"] = {"question": _SDF_GATE[0], "in": ["yes"]}
            if cid == "DPDP-23":
                q["options"][2]["trigger"] = "dpia-dpdp"     # no DPIA yet: start one
            qs.append(q)
            if cid == "DPDP-8":
                qs.append({"key": "uses_processors", "text": "Do Data Processors (vendors) process personal data for you?",
                           "type": "yes_no", "required": True, "reference": "Section 8(2)", "category": group,
                           "help": "Yes starts a vendor (Data Processor) check when this assessment is submitted.",
                           "options": [{"value": "yes", "label": "Yes", "weight": 0, "trigger": "vendor-privacy-check"},
                                       {"value": "no", "label": "No", "weight": 0}]})
        sections.append({"key": f"g{gi}", "title": group, "questions": qs})
    return {"sections": sections}


# ── EU GDPR ──────────────────────────────────────────────────────────────────
def _gdpr_content() -> dict:
    def q(key, text, ref, cat, weight, risk, li=3, im=3, help_=""):
        return {"key": key, "text": text, "type": "single", "required": True, "reference": ref, "category": cat,
                "help": help_, "options": ypn(weight, risk, cat, li, im)}
    return {"sections": [
        {"key": "lawful", "title": "Lawfulness, fairness and transparency", "questions": [
            q("g_basis", "Does every processing activity have a lawful basis recorded?", "Art. 5, 6",
              "Lawful processing", 8, "Processing without a recorded lawful basis", 4, 4),
            q("g_consent", "Where consent is the basis, can you show it was given, and can it be withdrawn as easily?",
              "Art. 7", "Consent", 8, "Consent cannot be demonstrated or withdrawn easily", 4, 3),
            q("g_notice", "Are people told, at collection, who you are, why and how long you process their data, and their rights?",
              "Art. 12-14", "Transparency", 6, "Privacy information incomplete", 3, 3),
        ]},
        {"key": "special", "title": "Special categories and children", "questions": [
            {"key": "g_special_used", "text": "Do you process special category data (health, biometric, religion, and so on)?",
             "type": "yes_no", "required": True, "reference": "Art. 9", "category": "Special categories"},
            {**q("g_special_cond", "Does each such processing meet a condition of Article 9(2)?", "Art. 9(2)",
                 "Special categories", 10, "Special category data without an Article 9 condition", 3, 5),
             "show_if": {"question": "g_special_used", "in": ["yes"]}},
            {"key": "g_children_used", "text": "Do you offer online services directly to children?", "type": "yes_no",
             "required": True, "reference": "Art. 8", "category": "Children"},
            {**q("g_children_consent", "Is parental consent obtained below the age your Member State sets (16, or as low as 13)?",
                 "Art. 8", "Children", 10, "Children's data without parental consent", 3, 5),
             "show_if": {"question": "g_children_used", "in": ["yes"]}},
        ]},
        {"key": "rights", "title": "Rights of data subjects", "questions": [
            q("g_access", "Can you answer access requests, with a copy of the data, within one month?", "Art. 12(3), 15",
              "Rights", 6, "Access requests not answered in time", 3, 3),
            q("g_rectify_erase", "Can you rectify, erase and restrict processing on request?", "Art. 16-18",
              "Rights", 6, "Rectification or erasure not possible", 3, 3),
            q("g_portability", "Can you give people their data in a portable, machine-readable format?", "Art. 20",
              "Rights", 4, "Data portability not supported", 2, 3),
            q("g_object_auto", "Can people object, and not be subject to decisions based solely on automated processing?",
              "Art. 21, 22", "Rights", 6, "Objection or automated-decision rights not supported", 3, 4),
        ]},
        {"key": "account", "title": "Accountability", "questions": [
            q("g_ropa", "Is a record of processing activities kept?", "Art. 30", "Accountability", 6,
              "No record of processing activities", 3, 3),
            q("g_by_design", "Is data protection built in by design and by default?", "Art. 25", "Accountability", 5,
              "Data protection not designed in", 3, 3),
            q("g_dpia", "Is a DPIA done before processing likely to result in a high risk?", "Art. 35", "Accountability",
              8, "High-risk processing without a DPIA", 3, 4),
            q("g_dpo", "Is a Data Protection Officer appointed where Article 37 requires one?", "Art. 37-39",
              "Accountability", 5, "No Data Protection Officer where required", 2, 3),
        ]},
        {"key": "security", "title": "Security and breaches", "questions": [
            q("g_security", "Are appropriate technical and organisational measures in place (encryption, access control, testing)?",
              "Art. 32", "Security", 10, "Security measures inadequate", 3, 5),
            q("g_breach_sa", "Are breaches notified to the supervisory authority within 72 hours where required?",
              "Art. 33", "Breach", 8, "Breach notification to the authority not assured", 3, 4),
            q("g_breach_ds", "Are data subjects told of a breach likely to result in a high risk to them?", "Art. 34",
              "Breach", 6, "Data subjects not told of high-risk breaches", 3, 4),
        ]},
        {"key": "third", "title": "Processors and transfers", "questions": [
            {"key": "g_processors", "text": "Do processors (vendors) process personal data for you?", "type": "yes_no",
             "required": True, "reference": "Art. 28", "category": "Third parties",
             "options": [{"value": "yes", "label": "Yes", "weight": 0, "trigger": "vendor-privacy-check"},
                         {"value": "no", "label": "No", "weight": 0}]},
            {**q("g_art28", "Does a contract with each processor contain the Article 28(3) terms?", "Art. 28(3)",
                 "Third parties", 8, "Processor contracts lack Article 28 terms", 3, 4),
             "show_if": {"question": "g_processors", "in": ["yes"]}},
            {"key": "g_transfers", "text": "Is personal data transferred outside the EEA?", "type": "yes_no",
             "required": True, "reference": "Art. 44", "category": "Transfers"},
            {**q("g_transfer_basis", "Does each transfer rely on an adequacy decision or appropriate safeguards (e.g. SCCs)?",
                 "Art. 45-46", "Transfers", 8, "Transfers without adequacy or safeguards", 3, 4),
             "show_if": {"question": "g_transfers", "in": ["yes"]}},
        ]},
    ]}


# ── DPIA (DPDP) ──────────────────────────────────────────────────────────────
def _scale(labels: List[str]) -> List[dict]:
    return [{"value": str(i), "label": f"{i} - {lab}", "weight": round((i - 1) * 2.5, 1)}
            for i, lab in enumerate(labels, 1)]


def _dpia_content() -> dict:
    def safe(key, text, ref, cat, weight, risk, li, im, show_if=None, help_=""):
        out = {"key": key, "text": text, "type": "single", "required": True, "reference": ref, "category": cat,
               "help": help_, "options": ypn(weight, risk, cat, li, im, na=False)}
        if show_if:
            out["show_if"] = show_if
        return out
    return {
        "sections": [
            {"key": "proc", "title": "The processing", "description": "What is processed, about whom, how much and how.",
             "questions": [
                 {"key": "purpose_desc", "type": "text", "required": True, "reference": "Section 5, Rule 3",
                  "text": "Describe the processing and its specific purpose."},
                 {"key": "ground", "type": "single", "required": True, "reference": "Sections 4, 6, 7",
                  "category": "Lawful processing", "text": "On what ground is the data processed?",
                  "options": [{"value": "consent", "label": "Consent of the Data Principal", "weight": 0},
                              {"value": "legitimate_use", "label": "A legitimate use under Section 7", "weight": 2},
                              {"value": "undecided", "label": "Not yet decided", "weight": 8,
                               "risk": {"title": "No lawful ground decided for the processing",
                                        "category": "Lawful processing", "likelihood": 4, "impact": 4}}]},
                 {"key": "principals", "type": "multi", "required": True, "category": "Data Principals",
                  "text": "Whose personal data is processed?",
                  "options": [{"value": "customers", "label": "Customers", "weight": 0},
                              {"value": "employees", "label": "Employees", "weight": 0},
                              {"value": "prospects", "label": "Prospective customers", "weight": 1},
                              {"value": "children", "label": "Children (under 18)", "weight": 8},
                              {"value": "disability", "label": "Persons with disability (through a lawful guardian)", "weight": 4},
                              {"value": "others", "label": "Others", "weight": 0}]},
                 {"key": "data_types", "type": "multi", "required": True, "category": "Personal data",
                  "text": "Which personal data is processed?",
                  "options": [{"value": "identity", "label": "Name and identity details", "weight": 1},
                              {"value": "contact", "label": "Contact details", "weight": 1},
                              {"value": "gov_id", "label": "Government identifiers (Aadhaar, PAN, passport)", "weight": 6},
                              {"value": "financial", "label": "Account, card and transaction data", "weight": 6},
                              {"value": "credit", "label": "Credit information", "weight": 5},
                              {"value": "biometric", "label": "Biometric data", "weight": 8},
                              {"value": "health", "label": "Health data", "weight": 8},
                              {"value": "location", "label": "Location data", "weight": 4},
                              {"value": "online", "label": "Online identifiers, device and usage data", "weight": 2}]},
                 {"key": "volume", "type": "single", "required": True, "category": "Scale",
                  "text": "How many Data Principals does it cover?",
                  "options": [{"value": "lt_1k", "label": "Fewer than 1,000", "weight": 1},
                              {"value": "1k_1l", "label": "1,000 to 1 lakh", "weight": 3},
                              {"value": "1l_10l", "label": "1 lakh to 10 lakh", "weight": 6},
                              {"value": "gt_10l", "label": "More than 10 lakh", "weight": 9}]},
                 {"key": "methods", "type": "multi", "required": True, "category": "Processing",
                  "text": "Does the processing involve any of these?",
                  "options": [{"value": "profiling", "label": "Profiling or automated decisions about people", "weight": 7,
                               "risk": {"title": "Profiling or automated decisions affect Data Principals",
                                        "category": "Fairness and profiling", "likelihood": 3, "impact": 4}},
                              {"value": "tracking", "label": "Tracking or behavioural monitoring", "weight": 6},
                              {"value": "ai", "label": "AI / machine learning models", "weight": 5},
                              {"value": "new_tech", "label": "Technology not used before", "weight": 4},
                              {"value": "combining", "label": "Combining data sets from different sources", "weight": 4},
                              {"value": "cross_border", "label": "Transfer or storage outside India", "weight": 6},
                              {"value": "processors", "label": "Data Processors (vendors) handle the data", "weight": 2,
                               "trigger": "vendor-privacy-check"},
                              {"value": "none", "label": "None of these", "weight": 0}]},
             ]},
            {"key": "nec", "title": "Necessity and proportionality", "questions": [
                safe("minimal", "Is only the personal data needed for the purpose collected?", "Section 6(1)",
                     "Data minimisation", 6, "More personal data collected than the purpose needs", 3, 3),
                safe("retention", "Is a retention period set, with erasure once the purpose is served?",
                     "Section 8(7), Rule 8", "Retention and erasure", 6, "No retention period or erasure", 3, 3),
                safe("accuracy", "Is the data kept complete, accurate and consistent where it is used for decisions or shared?",
                     "Section 8(3)", "Accuracy", 4, "Inaccurate data used for decisions", 2, 3),
                safe("notice", "Is a notice given before or when consent is asked, itemising the data and the purpose?",
                     "Section 5, Rule 3", "Notice and consent", 6, "No itemised notice before consent", 4, 3,
                     show_if={"question": "ground", "in": ["consent"]}),
            ]},
            {"key": "harm", "title": "Likelihood and severity of harm",
             "description": "Together these set the inherent risk of harm to Data Principals.", "questions": [
                 {"key": "harm_likelihood", "type": "single", "required": True, "category": "Harm to Data Principals",
                  "text": "If this data were breached or misused, how likely is harm to Data Principals?",
                  "options": _scale(["Rare", "Unlikely", "Possible", "Likely", "Almost certain"])},
                 {"key": "harm_severity", "type": "single", "required": True, "category": "Harm to Data Principals",
                  "text": "How severe would the harm be?",
                  "help": "Severe: financial loss, identity theft, discrimination or physical harm to many people.",
                  "options": _scale(["Minimal", "Minor", "Moderate", "Significant", "Severe"])},
                 {"key": "harm_types", "type": "multi", "required": False, "category": "Harm to Data Principals",
                  "text": "What harm could follow?",
                  "options": [{"value": "financial", "label": "Financial loss", "weight": 6},
                              {"value": "identity_theft", "label": "Identity theft or fraud", "weight": 8},
                              {"value": "discrimination", "label": "Discrimination or unfair decisions", "weight": 6},
                              {"value": "reputation", "label": "Damage to reputation or relationships", "weight": 3},
                              {"value": "loss_of_control", "label": "Loss of control over their data", "weight": 3}]},
             ]},
            {"key": "safe", "title": "Safeguards", "questions": [
                safe("encryption", "Is the personal data encrypted, obfuscated or masked, at rest and in transit?",
                     "Section 8(5), Rule 6", "Security safeguards", 10, "Personal data not encrypted or masked", 3, 5),
                safe("access_control", "Is access limited to those who need it, with logs of who accessed it?",
                     "Section 8(5), Rule 6", "Security safeguards", 8, "Access to personal data not controlled or logged", 3, 4),
                safe("breach_plan", "Is there a breach response plan that informs affected Data Principals and the Data Protection Board?",
                     "Section 8(6), Rule 7", "Breach response", 8, "No breach response plan", 3, 5),
                safe("processor_contract", "Does a valid contract bind each Data Processor to your instructions, safeguards and deletion?",
                     "Section 8(2)", "Third parties", 8, "Data Processors without a valid contract", 4, 4,
                     show_if={"question": "methods", "in": ["processors"]}),
            ]},
            {"key": "rights", "title": "Rights of Data Principals", "questions": [
                safe("rights_supported", "Can Data Principals access, correct, complete, update and erase their data, and nominate someone?",
                     "Sections 11, 12, 14", "Rights of Data Principals", 6, "Rights of Data Principals not supported", 3, 3),
                safe("grievance", "Is there a grievance route that answers within 90 days?", "Section 13",
                     "Rights of Data Principals", 5, "No working grievance route", 3, 3),
                safe("withdrawal", "Can consent be withdrawn as easily as it was given, and does processing then stop?",
                     "Section 6(4)", "Notice and consent", 6, "Consent cannot be withdrawn easily", 3, 3,
                     show_if={"question": "ground", "in": ["consent"]}),
            ]},
            {"key": "special", "title": "Special cases", "questions": [
                safe("children_consent", "Is verifiable consent of a parent or lawful guardian obtained, with no tracking, "
                     "behavioural monitoring or targeted advertising directed at children?", "Section 9, Rule 10",
                     "Children", 10, "Children's data without verifiable parental consent", 4, 5,
                     show_if={"question": "principals", "in": ["children"]}),
                safe("disability_guardian", "Is consent obtained from the lawful guardian, verified as the Rules require?",
                     "Section 9, Rule 11", "Persons with disability", 6, "Guardian consent not verified", 3, 4,
                     show_if={"question": "principals", "in": ["disability"]}),
                safe("cross_border_ok", "Is the destination country one the Government has not restricted, and is each transfer recorded?",
                     "Section 16, Rule 15", "Cross-border transfer", 8, "Transfers outside India not checked", 3, 4,
                     show_if={"question": "methods", "in": ["cross_border"]}),
            ]},
            {"key": "concl", "title": "Conclusion", "questions": [
                {"key": "measures", "type": "text", "required": False,
                 "text": "What further measures will reduce the risks?"},
                {"key": "dpo_opinion", "type": "text", "required": False,
                 "text": "Opinion of the Data Protection Officer (or the person responsible for personal data)."},
                {"key": "consulted", "type": "single", "required": False,
                 "text": "Were the people affected, or their representatives, consulted?",
                 "options": [{"value": "yes", "label": "Yes", "weight": 0}, {"value": "no", "label": "No", "weight": 0},
                             {"value": "na", "label": "Not applicable", "weight": 0}]},
            ]},
        ],
        "derived_risks": [{"key": "harm", "title": "Harm to Data Principals from a breach or misuse of this data",
                           "category": "Harm to Data Principals",
                           "likelihood_from": "harm_likelihood", "impact_from": "harm_severity"}],
    }


# ── Vendor (Data Processor) check ────────────────────────────────────────────
def _vendor_content() -> dict:
    def safe(key, text, ref, weight, risk, li, im, show_if=None):
        out = {"key": key, "text": text, "type": "single", "required": True, "reference": ref,
               "category": "Third parties", "options": ypn(weight, risk, "Third parties", li, im, na=False)}
        if show_if:
            out["show_if"] = show_if
        return out
    return {"sections": [
        {"key": "vendor", "title": "The vendor", "questions": [
            {"key": "vendor_name", "type": "text", "required": True, "text": "Vendor (Data Processor) name"},
            {"key": "services", "type": "text", "required": True, "text": "What does the vendor do with the personal data?"},
            {"key": "data_shared", "type": "multi", "required": True, "text": "Which personal data does the vendor receive?",
             "options": [{"value": "identity", "label": "Identity and contact details", "weight": 1},
                         {"value": "gov_id", "label": "Government identifiers", "weight": 6},
                         {"value": "financial", "label": "Account, card and transaction data", "weight": 6},
                         {"value": "sensitive", "label": "Biometric or health data", "weight": 8},
                         {"value": "other", "label": "Other", "weight": 1}]},
            {"key": "location", "type": "single", "required": True, "reference": "Section 16",
             "text": "Where is the data processed and stored?",
             "options": [{"value": "india", "label": "In India only", "weight": 0},
                         {"value": "abroad", "label": "Partly or wholly outside India", "weight": 6,
                          "risk": {"title": "Vendor processes data outside India", "category": "Cross-border transfer",
                                   "likelihood": 3, "impact": 4}}]},
        ]},
        {"key": "terms", "title": "Contract and controls", "questions": [
            safe("contract", "Does a valid contract bind the vendor to your instructions, safeguards and deletion?",
                 "Section 8(2)", 8, "No valid contract with the vendor", 4, 4),
            safe("security_cert", "Does the vendor hold a current ISO 27001 certificate or SOC 2 report covering this service?",
                 "Section 8(5)", 6, "Vendor security not independently assured", 3, 4),
            safe("breach_notice", "Must the vendor tell you of a personal data breach without delay?",
                 "Section 8(6), Rule 7", 8, "Vendor not bound to report breaches", 3, 5),
            {"key": "subprocessors", "type": "yes_no", "required": True, "category": "Third parties",
             "text": "Does the vendor use sub-processors?"},
            safe("subprocessor_terms", "Are sub-processors bound by the same terms, with your approval?", "Section 8(2)",
                 6, "Sub-processors not bound by the same terms", 3, 4,
                 show_if={"question": "subprocessors", "in": ["yes"]}),
            safe("deletion", "Will the vendor erase or return the data at the end of the service, with proof?",
                 "Section 8(7)", 6, "No erasure at the end of the service", 3, 3),
            safe("audit_right", "Can you audit the vendor, or get its audit reports?", "Section 8(1)", 4,
                 "No right to audit the vendor", 2, 3),
        ]},
    ]}


BUILTINS = [
    {"code": "dpdp-readiness", "name": "DPDP Act 2023 + Rules 2025 - readiness assessment", "kind": "assessment",
     "regulation": "DPDP", "build": _dpdp_content,
     "description": "One question per duty of the Act and the Rules (the 23 controls of the DPDP audit), with its "
                    "section or rule. Questions for Consent Managers, children, disability, transfers and "
                    "Significant Data Fiduciaries appear only when they apply."},
    {"code": "gdpr-readiness", "name": "EU GDPR - readiness assessment", "kind": "assessment", "regulation": "GDPR",
     "build": _gdpr_content,
     "description": "The GDPR duties by article: lawful basis, consent, special categories, children, rights, "
                    "accountability, security, breaches, processors and transfers."},
    {"code": "dpia-dpdp", "name": "Data Protection Impact Assessment (DPDP)", "kind": "dpia", "regulation": "DPDP",
     "build": _dpia_content,
     "description": "A guided DPIA: the processing, necessity, likelihood and severity of harm, safeguards, rights "
                    "and special cases. Its answers raise the DPIA's risks; mitigations give the residual risk."},
    {"code": "vendor-privacy-check", "name": "Vendor (Data Processor) privacy check", "kind": "vendor",
     "regulation": "DPDP", "build": _vendor_content,
     "description": "The contract, safeguards, breach reporting, sub-processors, location and deletion of one "
                    "Data Processor."},
]


def builtin_contents() -> Dict[str, dict]:
    return {b["code"]: qn.normalize(b["build"]()) for b in BUILTINS}


def ensure_builtins(db, PvTemplate, PvTemplateVersion, now) -> int:
    """Adds the shipped templates; publishes a new version of one whose text changed. Returns how many
    versions it published."""
    published = 0
    contents = builtin_contents()
    for b in BUILTINS:
        content = contents[b["code"]]
        t = db.query(PvTemplate).filter(PvTemplate.code == b["code"]).first()
        if t is None:
            t = PvTemplate(code=b["code"], name=b["name"], kind=b["kind"], regulation=b["regulation"],
                           description=b["description"], built_in=True, current_version=0,
                           created_by="system", created_at=now)
            db.add(t)
            db.flush()
        t.draft_json = json.dumps(content)
        last = (db.query(PvTemplateVersion).filter(PvTemplateVersion.template_id == t.id)
                .order_by(PvTemplateVersion.version.desc()).first())
        if last is None or json.loads(last.content_json) != content:
            v = (last.version if last else 0) + 1
            db.add(PvTemplateVersion(template_id=t.id, version=v, content_json=json.dumps(content),
                                     note="Shipped with the product" if v == 1 else "Updated with the product",
                                     created_by="system", created_at=now))
            t.current_version = v
            t.updated_at = now
            published += 1
    return published
