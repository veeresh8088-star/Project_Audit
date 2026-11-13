"""Real-time inventory: assets the appliance reads crypto details from.

An auditor (for one session) or a client admin (for every session) adds an
asset -- a GitHub repository or a database server -- with read-only
credentials. Discovery connects to it, reads what the selected framework needs
(PQC: algorithms, protocols, certificates and keys) and writes that as evidence
files of the session. Run Audit Scan then judges those files exactly as it
judges uploaded ones, so a setting pulled from a database and the same setting
in an uploaded config give the same finding.

    catalog.py     categories and the sources linked to them (database rows)
    secrets.py     tokens and passwords, encrypted at rest
    records.py     the CBOM records shown on screen, classified by the PQC scanner
    profiles.py    what each framework pulls (only PQC so far)
    collectors/    one reader per source: github, postgres, mssql
    jobs.py        discovery runs, progress, the lock against a running audit, schedules
"""
