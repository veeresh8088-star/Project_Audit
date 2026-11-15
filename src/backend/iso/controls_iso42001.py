# -*- coding: utf-8 -*-
"""ISO/IEC 42001:2023 (AI management system): the 27 clause requirements (4-10) and
the 38 Annex A controls, in the same shape as every other entry of USE_CASES.

The wording is ours: ISO's text is copyrighted and the customer owns the standard,
so each entry states what an auditor looks for, not the clause itself. Numbers and
titles are ISO's, because auditors and scope sheets use them.

Numbers like 5.1 or 6.1.2 also exist in ISO 27001 with another meaning. Every
entry carries standard "ISO 42001", and the places that match a number to a
control narrow to the session's framework first (iso/excel.py
filter_use_cases_by_framework), so an ISO 27001 "5.1" never reaches these.

The auditor's sub-questions and fix advice live in knowledge/iso42001_knowledge.json
and are merged into these entries only (controls.py), never into ISO 27001's.
"""

STANDARD = "ISO 42001"
FIRST_SL = 218          # USE_CASES ends at 217; custom controls start at 10000

# id, title, severity, what the evidence should show, what to verify
_CLAUSES = [
    ("4", "Context of the organization", [
        ("4.1", "Understanding the organization and its context", "MEDIUM",
         "A context analysis naming the internal and external issues that affect the AI management system, the "
         "organisation's role for each AI system (provider, producer, customer, partner, subject), the intended "
         "purpose of its AI systems, and whether climate change is relevant.",
         "Verify the organisation has analysed the issues that affect its AI management system, recorded its role "
         "for each AI system it develops, provides or uses, and stated the intended purpose of those systems."),
        ("4.2", "Understanding the needs and expectations of interested parties", "MEDIUM",
         "A register of interested parties (regulators, customers, affected people, suppliers) with their "
         "requirements and which of them the AI management system addresses.",
         "Verify the relevant interested parties and their requirements are identified, and that the organisation "
         "decided which requirements the AI management system will address."),
        ("4.3", "Determining the scope of the AI management system", "HIGH",
         "A documented scope statement for the AI management system: boundaries, AI systems and activities "
         "covered, and how the context and interested-party requirements were considered.",
         "Verify the scope of the AI management system is documented, with clear boundaries and the AI systems "
         "and activities it covers."),
        ("4.4", "AI management system", "MEDIUM",
         "A description of the AI management system: its processes, how they interact, and records showing it "
         "is implemented, maintained and improved.",
         "Verify an AI management system has been established and documented, with its processes and their "
         "interactions, and that it is maintained and improved."),
    ]),
    ("5", "Leadership", [
        ("5.1", "Leadership and commitment", "HIGH",
         "Evidence that top management sponsors the AI management system: approved AI policy and objectives, "
         "resources allocated, AI governance on the management agenda, minutes or communications from leadership.",
         "Verify top management shows leadership of the AI management system: it ensures the AI policy and "
         "objectives fit the strategy, provides resources, communicates the importance of responsible AI and "
         "promotes improvement."),
        ("5.2", "AI policy", "HIGH",
         "An approved AI policy that suits the organisation's purpose, gives a frame for AI objectives, commits to "
         "meeting applicable requirements and to continual improvement, and is communicated and available.",
         "Verify top management has approved an AI policy with commitments to meet applicable requirements and "
         "to continual improvement, and that it is documented, communicated and available to interested parties."),
        ("5.3", "Roles, responsibilities and authorities", "HIGH",
         "Documented AI roles and authorities (for example an AI governance lead or committee) with the "
         "responsibility to keep the AI management system conformant and to report on its performance.",
         "Verify responsibilities and authorities for AI roles are assigned and communicated, including who keeps "
         "the AI management system conformant and who reports its performance to top management."),
    ]),
    ("6", "Planning", [
        ("6.1.1", "Actions to address risks and opportunities", "HIGH",
         "Documented AI risk criteria (acceptable versus unacceptable risk) and a plan of actions for the AI "
         "risks and opportunities, with how their effectiveness is evaluated.",
         "Verify the organisation has set AI risk criteria, identified the risks and opportunities for its AI "
         "systems in their context and intended use, and planned actions with a way to evaluate them."),
        ("6.1.2", "AI risk assessment", "CRITICAL",
         "A documented AI risk assessment process giving consistent, comparable results, and assessment records "
         "that identify AI risks, analyse consequences and likelihood, set risk levels and prioritise them.",
         "Verify a repeatable AI risk assessment process exists and is aligned with the AI policy and objectives, "
         "and that it identifies, analyses and evaluates AI risks against the risk criteria."),
        ("6.1.3", "AI risk treatment", "CRITICAL",
         "A risk treatment process and plan, a Statement of Applicability listing the Annex A controls included "
         "and excluded with reasons, and management approval of the plan and of the residual risks.",
         "Verify AI risk treatment options and the necessary controls are chosen and compared with Annex A, that "
         "a Statement of Applicability justifies each inclusion and exclusion, and that management approved the "
         "treatment plan and the residual risks."),
        ("6.1.4", "AI system impact assessment", "HIGH",
         "A defined process for assessing the consequences of an AI system's deployment, intended use and "
         "foreseeable misuse on individuals, groups and society, with documented results fed into the risk "
         "assessment.",
         "Verify a process exists to assess the impact of AI systems on individuals, groups and society, taking "
         "the technical and social context and jurisdictions into account, and that its results are documented "
         "and used in the risk assessment."),
        ("6.2", "AI objectives and planning to achieve them", "MEDIUM",
         "Documented AI objectives that are consistent with the AI policy, measurable where practical, monitored "
         "and communicated, with plans naming actions, resources, owners, dates and how results are evaluated.",
         "Verify AI objectives are set at relevant functions and levels, consistent with the AI policy, monitored, "
         "and backed by plans saying what will be done, by whom, by when and how results are evaluated."),
        ("6.3", "Planning of changes", "LOW",
         "Records showing changes to the AI management system are planned (change requests, impact review, "
         "approvals).",
         "Verify that changes to the AI management system are carried out in a planned way."),
    ]),
    ("7", "Support", [
        ("7.1", "Resources", "MEDIUM",
         "Evidence that people, budget, tools and infrastructure needed for the AI management system are "
         "identified and provided.",
         "Verify the resources needed to establish, run and improve the AI management system are determined "
         "and provided."),
        ("7.2", "Competence", "MEDIUM",
         "Defined competence requirements for people whose work affects AI performance, and records of their "
         "education, training or experience, with actions taken to close gaps.",
         "Verify the competence needed for AI work is defined, that the people doing it are competent, and that "
         "records of competence are kept."),
        ("7.3", "Awareness", "LOW",
         "Awareness material or training records showing staff know the AI policy, their part in the AI "
         "management system and what happens if they do not conform.",
         "Verify people working under the organisation's control are aware of the AI policy, their contribution "
         "and the consequences of not conforming."),
        ("7.4", "Communication", "LOW",
         "A communication plan for the AI management system stating what is communicated, when, to whom and "
         "how, internally and externally.",
         "Verify the internal and external communications about the AI management system are determined: what, "
         "when, with whom and how."),
        ("7.5", "Documented information", "MEDIUM",
         "Document control for the AI management system: required documents exist, are identified, reviewed, "
         "approved, versioned, protected and retained.",
         "Verify the documented information the AI management system needs exists and is created, updated and "
         "controlled (identification, review, approval, versions, access, retention)."),
    ]),
    ("8", "Operation", [
        ("8.1", "Operational planning and control", "MEDIUM",
         "Operating procedures and criteria for AI processes, controls in operation, and control over "
         "externally provided processes and changes.",
         "Verify the processes needed to meet AI requirements and run the planned actions and controls are "
         "planned, implemented and controlled, including externally provided processes."),
        ("8.2", "AI risk assessment (performed)", "HIGH",
         "Dated AI risk assessment records, performed at planned intervals and when significant changes occur.",
         "Verify AI risk assessments are actually performed at planned intervals and after significant changes, "
         "and that the results are retained."),
        ("8.3", "AI risk treatment (implemented)", "HIGH",
         "Evidence that the AI risk treatment plan is being implemented and its effectiveness verified, with "
         "records of the results.",
         "Verify the AI risk treatment plan is implemented, that its effectiveness is checked, and that new risks "
         "found lead to a renewed treatment."),
        ("8.4", "AI system impact assessment (performed)", "HIGH",
         "Dated AI system impact assessment records, performed at planned intervals and when significant changes "
         "occur.",
         "Verify AI system impact assessments are actually performed at planned intervals and after significant "
         "changes, and that the results are retained."),
    ]),
    ("9", "Performance evaluation", [
        ("9.1", "Monitoring, measurement, analysis and evaluation", "MEDIUM",
         "A defined set of AI management system measures (what, how, when, who) and records of the results and "
         "their evaluation.",
         "Verify the organisation decided what to monitor and measure for the AI management system, how and "
         "when, and that results are recorded and evaluated."),
        ("9.2", "Internal audit", "HIGH",
         "An internal audit programme for the AI management system with criteria, scope, frequency and "
         "independent auditors, plus audit reports given to management.",
         "Verify internal audits of the AI management system are planned and carried out at intervals by "
         "objective auditors, and that their results are reported to management."),
        ("9.3", "Management review", "HIGH",
         "Management review minutes covering the required inputs (audit results, objectives, risks, "
         "nonconformities, interested-party feedback) and the decisions taken.",
         "Verify top management reviews the AI management system at planned intervals, covers the required "
         "inputs, and records decisions on improvements and changes."),
    ]),
    ("10", "Improvement", [
        ("10.1", "Continual improvement", "LOW",
         "Evidence of improvements made to the suitability, adequacy and effectiveness of the AI management "
         "system.",
         "Verify the organisation continually improves the AI management system."),
        ("10.2", "Nonconformity and corrective action", "MEDIUM",
         "A nonconformity and corrective action log: the nonconformity, its cause, the action taken and a check "
         "that the action worked.",
         "Verify nonconformities are reacted to, their causes found, corrective actions taken and reviewed for "
         "effectiveness, and that records are kept."),
    ]),
]

_ANNEX_A = [
    ("A.2", "Policies related to AI", [
        ("A.2.2", "AI policy", "HIGH",
         "A documented, approved policy for developing or using AI systems.",
         "Verify the organisation has a documented policy for the development or use of AI systems."),
        ("A.2.3", "Alignment with other organizational policies", "MEDIUM",
         "An analysis or cross-reference showing which other policies (security, privacy, quality, HR) affect or "
         "are affected by the organisation's AI objectives.",
         "Verify the organisation has worked out where its other policies apply to, or are affected by, its "
         "objectives for AI systems."),
        ("A.2.4", "Review of the AI policy", "MEDIUM",
         "Records of planned reviews of the AI policy (dates, reviewer, changes made).",
         "Verify the AI policy is reviewed at planned intervals, or when needed, to keep it suitable, adequate "
         "and effective."),
    ]),
    ("A.3", "Internal organization", [
        ("A.3.2", "AI roles and responsibilities", "HIGH",
         "Defined and assigned AI roles and responsibilities (for example a RACI for the AI life cycle).",
         "Verify roles and responsibilities for AI are defined and allocated to suit the organisation's needs."),
        ("A.3.3", "Reporting of concerns", "MEDIUM",
         "A process (channel, handling, protection of the reporter) for raising concerns about the "
         "organisation's role with an AI system across its life cycle.",
         "Verify a process exists and is in use for reporting concerns about the organisation's role with respect "
         "to an AI system throughout its life cycle."),
    ]),
    ("A.4", "Resources for AI systems", [
        ("A.4.2", "Resource documentation", "MEDIUM",
         "An inventory of the resources each AI system needs at each life-cycle stage.",
         "Verify the resources needed for the AI system's life-cycle stages and other AI activities are "
         "identified and documented."),
        ("A.4.3", "Data resources", "MEDIUM",
         "Records of the data used by each AI system: source, type, categories, intended use and quality.",
         "Verify information about the data resources used by the AI system is documented."),
        ("A.4.4", "Tooling resources", "LOW",
         "Records of the tools used for the AI system: frameworks, libraries, development and evaluation tools.",
         "Verify information about the tooling used for the AI system is documented."),
        ("A.4.5", "System and computing resources", "LOW",
         "Records of the computing and system resources the AI system uses (hardware, cloud, hosting).",
         "Verify information about the system and computing resources used by the AI system is documented."),
        ("A.4.6", "Human resources", "MEDIUM",
         "Records of the people and their competences used across the AI system's life cycle (development, "
         "deployment, operation, change, maintenance, decommissioning, verification).",
         "Verify information about the people and competences used across the AI system's life cycle is "
         "documented."),
    ]),
    ("A.5", "Assessing impacts of AI systems", [
        ("A.5.2", "AI system impact assessment process", "HIGH",
         "A documented process for assessing the possible consequences of an AI system for individuals, groups "
         "and society over its life cycle.",
         "Verify a process is established to assess the possible consequences of the AI system for individuals, "
         "groups and society throughout its life cycle."),
        ("A.5.3", "Documentation of AI system impact assessments", "MEDIUM",
         "Completed impact assessment records with a defined retention period.",
         "Verify the results of AI system impact assessments are documented and kept for a defined period."),
        ("A.5.4", "Assessing AI system impact on individuals or groups of individuals", "HIGH",
         "Impact assessment content covering effects on individuals or groups (for example fairness, privacy, "
         "safety, access to services).",
         "Verify the possible impacts of the AI system on individuals or groups are assessed and documented "
         "across its life cycle."),
        ("A.5.5", "Assessing societal impacts of AI systems", "MEDIUM",
         "Impact assessment content covering wider societal effects (environment, economy, democratic and "
         "public interests).",
         "Verify the possible societal impacts of the AI system are assessed and documented across its life "
         "cycle."),
    ]),
    ("A.6", "AI system life cycle", [
        ("A.6.1.2", "Objectives for responsible development of AI system", "MEDIUM",
         "Documented objectives for responsible AI development (for example fairness, transparency, robustness) "
         "and how they are built into the development life cycle.",
         "Verify objectives guiding responsible AI development are documented and that measures to meet them are "
         "built into the development life cycle."),
        ("A.6.1.3", "Processes for responsible AI system design and development", "MEDIUM",
         "Documented design and development processes for AI systems (stages, approvals, testing, human "
         "oversight, data and model requirements).",
         "Verify the specific processes for responsible design and development of the AI system are defined and "
         "documented."),
        ("A.6.2.2", "AI system requirements and specification", "MEDIUM",
         "Documented requirements and specifications for new AI systems or major enhancements.",
         "Verify requirements for new AI systems or material enhancements are specified and documented."),
        ("A.6.2.3", "Documentation of AI system design and development", "MEDIUM",
         "Design and development records (architecture, model choice, training approach) tied to the "
         "requirements.",
         "Verify the AI system's design and development is documented against the organisation's objectives, "
         "requirements and specification criteria."),
        ("A.6.2.4", "AI system verification and validation", "HIGH",
         "Defined verification and validation measures with acceptance criteria, and test or evaluation results "
         "for the AI system.",
         "Verify verification and validation measures for the AI system are defined and documented, with the "
         "criteria for their use."),
        ("A.6.2.5", "AI system deployment", "MEDIUM",
         "A deployment plan and evidence that the required criteria were met before release (sign-off, "
         "checklist).",
         "Verify a deployment plan is documented and that the required conditions are met before the AI system "
         "is deployed."),
        ("A.6.2.6", "AI system operation and monitoring", "HIGH",
         "Operating procedures covering system and performance monitoring, repairs, updates and support, with "
         "monitoring records.",
         "Verify the elements needed to operate the AI system are defined and documented, at least system and "
         "performance monitoring, repairs, updates and support."),
        ("A.6.2.7", "AI system technical documentation", "MEDIUM",
         "Technical documentation for each audience (users, partners, regulators), for example model cards or "
         "system descriptions.",
         "Verify the organisation decided what technical documentation each category of interested party needs "
         "and provides it in a suitable form."),
        ("A.6.2.8", "AI system recording of event logs", "HIGH",
         "Configuration or records showing event logging is enabled for the AI system, at least while it is in "
         "use, and at which life-cycle phases.",
         "Verify the organisation decided at which life-cycle phases event logs are recorded, and that logging is "
         "enabled at least while the AI system is in use."),
    ]),
    ("A.7", "Data for AI systems", [
        ("A.7.2", "Data for development and enhancement of AI system", "MEDIUM",
         "Documented data management processes for AI development (collection, labelling, storage, access, "
         "retention).",
         "Verify data management processes for AI system development are defined, documented and implemented."),
        ("A.7.3", "Acquisition of data", "MEDIUM",
         "Records of how data was acquired and selected (sources, licences or consent, selection criteria).",
         "Verify details about the acquisition and selection of the data used in AI systems are determined and "
         "documented."),
        ("A.7.4", "Quality of data for AI systems", "HIGH",
         "Defined data quality requirements and evidence (checks, reports) that training and operational data "
         "meet them.",
         "Verify data quality requirements are defined and documented, and that the data used to develop and "
         "operate the AI system meets them."),
        ("A.7.5", "Data provenance", "MEDIUM",
         "A process and records tracing where data came from and how it changed over its life cycle.",
         "Verify a process for recording the provenance of data used in AI systems is defined and documented."),
        ("A.7.6", "Data preparation", "LOW",
         "Documented criteria and methods for preparing data (cleaning, labelling, transformation, "
         "augmentation).",
         "Verify the criteria for selecting data preparations and the preparation methods used are defined and "
         "documented."),
    ]),
    ("A.8", "Information for interested parties of AI systems", [
        ("A.8.2", "System documentation and information for users", "MEDIUM",
         "User-facing information about the AI system (purpose, limits, how to use it, that it is AI).",
         "Verify the information users of the AI system need is determined and provided."),
        ("A.8.3", "External reporting", "MEDIUM",
         "A channel for interested parties to report adverse impacts of the AI system, and how reports are "
         "handled.",
         "Verify interested parties have a way to report adverse impacts of the AI system."),
        ("A.8.4", "Communication of incidents", "HIGH",
         "A documented plan for communicating AI incidents to users.",
         "Verify a plan for communicating incidents to users of the AI system is determined and documented."),
        ("A.8.5", "Information for interested parties", "MEDIUM",
         "A record of the organisation's obligations to report information about the AI system to interested "
         "parties (regulators, customers) and how it meets them.",
         "Verify the organisation has determined and documented its obligations to report information about the "
         "AI system to interested parties."),
    ]),
    ("A.9", "Use of AI systems", [
        ("A.9.2", "Processes for responsible use of AI systems", "MEDIUM",
         "Documented processes for responsible use of AI systems (approval of use cases, human oversight, "
         "acceptable use).",
         "Verify the processes for the responsible use of AI systems are defined and documented."),
        ("A.9.3", "Objectives for responsible use of AI system", "LOW",
         "Documented objectives guiding the responsible use of AI systems.",
         "Verify objectives that guide the responsible use of AI systems are identified and documented."),
        ("A.9.4", "Intended use of the AI system", "HIGH",
         "Evidence that the AI system is used only for its documented intended uses (usage monitoring, "
         "restrictions, reviews).",
         "Verify the AI system is used according to its intended uses and accompanying documentation."),
    ]),
    ("A.10", "Third-party and customer relationships", [
        ("A.10.2", "Allocating responsibilities", "MEDIUM",
         "Contracts or agreements allocating AI life-cycle responsibilities between the organisation, partners, "
         "suppliers, customers and third parties.",
         "Verify responsibilities within the AI system life cycle are allocated between the organisation and its "
         "partners, suppliers, customers and third parties."),
        ("A.10.3", "Suppliers", "HIGH",
         "A supplier process for AI services, products or data: due diligence, requirements in contracts and "
         "reviews that suppliers meet the organisation's responsible-AI approach.",
         "Verify a process ensures that services, products or materials from suppliers fit the organisation's "
         "approach to responsible development and use of AI."),
        ("A.10.4", "Customers", "MEDIUM",
         "Evidence that customer expectations and needs are considered in the responsible development and use of "
         "AI (requirements, feedback, agreements).",
         "Verify the organisation's responsible approach to AI takes its customers' expectations and needs into "
         "account."),
    ]),
]


def _entry(sl, cid, title, severity, expected, hint, category, icon):
    return {
        "sl": sl,
        "standard": STANDARD,
        "category": category,
        "label": f"{title} ({cid})",
        "icon": icon,
        "use_case": f"{cid} {title}",
        "expected": expected,
        "format": "PDF",
        "prompt_hint": f"Verify compliance against ISO/IEC 42001 {cid} {title}. {hint}",
        "scope_tags": ["AI Governance"],
        "severity": severity,
        "finding": f"No documented evidence found for {cid} ({title}).",
        "recommendation": f"Establish, document, and implement procedures to satisfy {cid} ({title}).",
    }


def _build():
    out, sl = [], FIRST_SL
    for num, name, rows in _CLAUSES:
        category = f"ISO 42001 — Clause {num} {name}"
        for cid, title, sev, expected, hint in rows:
            out.append(_entry(sl, cid, title, sev, expected, hint, category, "🏛️"))
            sl += 1
    for num, name, rows in _ANNEX_A:
        category = f"ISO 42001 — Annex {num} {name}"
        for cid, title, sev, expected, hint in rows:
            out.append(_entry(sl, cid, title, sev, expected, hint, category, "🤖"))
            sl += 1
    return out


ISO42001_USE_CASES = _build()

# Annex A control ids, in order: the Statement of Applicability lists exactly these.
ANNEX_A_IDS = [uc["use_case"].split(" ")[0] for uc in ISO42001_USE_CASES if uc["use_case"].startswith("A.")]
