"""What a discovery pulls depends on the session's framework.

PQC reads algorithms, protocols, certificates and keys, nothing else. DPDP reads
where personal data is kept and how it is protected (inventory/dpdp.py). A session
on another framework cannot
start a discovery (the API refuses it and the page does not offer the toggle),
so ISO and VAPT run exactly as before.
"""
from typing import Optional

PROFILES = {
    "PQC": "Post-quantum readiness: algorithms, protocols, certificates and keys",
    "DPDP": "Personal data: where it is kept and how it is protected",
}


def profile_for(framework: str) -> Optional[str]:
    fw = (framework or "").upper()
    if "PQC" in fw:
        return "PQC"
    if "DPDP" in fw:
        return "DPDP"
    return None
