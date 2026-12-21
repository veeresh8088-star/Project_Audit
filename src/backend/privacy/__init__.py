# -*- coding: utf-8 -*-
"""Privacy modules for DPDP (APGB RFP, Annexure N): Assessments, DPIA, Privacy notices and policies.

    questionnaire.py   a template's content: question types, show/skip rules, answer checks,
                       risk weights, risks and follow-up assessments raised by answers,
                       pre-fill, Excel / JSON import and export
    builtin.py         the templates that ship: DPDP Act 2023 + Rules 2025, GDPR, DPIA, vendor
    risk.py            likelihood x impact scoring, its labels and levels (configurable), heat map
    policies.py        notice and policy templates, imports from Word / PDF, differences between versions
    exports.py         assessment and DPIA reports (PDF, Word, CSV), policies (HTML, PDF, Word)
    engine.py          reminders, escalations, scheduled runs, DPIA recommendations and metrics

Routes: src/backend/api/privacy.py. Tables: the pv_* models in src/database/db.py. Page:
src/frontend/privacy.js. Nothing here touches the audit sessions or their scope modes.
"""
