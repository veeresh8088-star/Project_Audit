"""DPDP data discovery: where personal data sits, how much, and whether it is protected.

    detectors.py  the personal data types (built in + the organisation's own), the checks on a value
                  (Aadhaar checksum, PAN shape, card Luhn ...), a column judged by its values, text
                  searched with nearby words, masking
    sources.py    the places read: PostgreSQL, MySQL / MariaDB, SQL Server, MongoDB, a folder or share;
                  each lists what it holds (for the filter), reads a sample, and reads the settings that
                  protect the data (TLS, encryption at rest, who may read it)
    files.py      the text and the fields of a file: CSV, Excel, JSON, text, PDF, Word
    controls.py   the DPDP controls the findings and settings answer (DPDP-10, -12, -15)

Read-only everywhere. Nothing read is kept except counts, the place, and a masked sample: the
appliance never holds a copy of the personal data it finds.
"""
