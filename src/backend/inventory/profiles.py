"""What a discovery pulls depends on the session's framework.

Only PQC has a profile so far: algorithms, protocols, certificates and keys --
nothing else is read from the asset. A session on another framework cannot
start a discovery (the API refuses it and the page does not offer the toggle),
so ISO, VAPT and the rest run exactly as before.
"""
from typing import Optional

PROFILES = {
    "PQC": "Post-quantum readiness: algorithms, protocols, certificates and keys",
}


def profile_for(framework: str) -> Optional[str]:
    fw = (framework or "").upper()
    if "PQC" in fw:
        return "PQC"
    return None
