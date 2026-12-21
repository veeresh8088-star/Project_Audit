"""One asset's PQC readiness, from the PQC scanner's verdicts. Rule-based, no AI.

  Not enough evidence  nothing the scanner judges was found (or nothing at all)
  Ready                every algorithm found is quantum-safe or compliant
  Partly ready         something is still vulnerable or weak, but a post-quantum
                       key exchange, signature or key is already in use (a
                       hybrid TLS group beside its classical fallbacks)
  Not ready            vulnerable or weak algorithms, and nothing post-quantum

Used for discovery records (inventory) and for findings (reports): both carry
a status (VULNERABLE / WEAK / SAFE / INFO), a severity and the algorithm's name.
"""
import re
from typing import Dict, Iterable, List

READY, PARTLY, NOT_READY, UNKNOWN = "Ready", "Partly ready", "Not ready", "Not enough evidence"
ORDER = (NOT_READY, PARTLY, READY, UNKNOWN)

# Names of post-quantum algorithms, as the scanner writes them.
_PQ = re.compile(r"ml-?kem|mlkem|kyber|ml-?dsa|mldsa|dilithium|slh-?dsa|sphincs|sntrup|falcon|fn-?dsa|"
                 r"frodo|hqc|classic[- ]?mceliece|\bxmss|\blms\b|hss", re.I)
_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def is_post_quantum(name: str) -> bool:
    return bool(_PQ.search(name or ""))


def _status(x: dict) -> str:
    s = str(x.get("status") or x.get("quantum_status") or "INFO").upper()
    return {"COMPLIANT": "SAFE", "RECORDED": "INFO"}.get(s, s)


def _name(x: dict) -> str:
    names = x.get("algorithms") or []
    return " ".join(names) if names else str(x.get("what") or x.get("name") or x.get("title") or "")


def readiness(items: Iterable[dict]) -> Dict[str, object]:
    """{"level", "line", "vulnerable", "weak", "safe", "post_quantum": [...], "worst"} for one asset."""
    items = list(items)
    vul = [x for x in items if _status(x) == "VULNERABLE"]
    weak = [x for x in items if _status(x) == "WEAK"]
    safe = [x for x in items if _status(x) == "SAFE"]
    pq: List[str] = []
    for x in safe:
        n = _name(x)
        if is_post_quantum(n):
            short = n.split(":")[0].strip()
            if short not in pq:
                pq.append(short)
    worst = ""
    for x in vul + weak:
        sev = str(x.get("severity") or "").upper()
        if _RANK.get(sev, 0) > _RANK.get(worst, 0):
            worst = sev
    if not vul and not weak:
        level = READY if safe else UNKNOWN
    else:
        level = PARTLY if pq else NOT_READY
    left = ", ".join(p for p in (f"{len(vul)} vulnerable" if vul else "", f"{len(weak)} weak" if weak else "") if p)
    if level == UNKNOWN:
        line = "No algorithm was found to judge: read it with a login, or upload its configuration or a scan."
    elif level == READY:
        line = "Every algorithm found is quantum-safe or compliant" + (f" (post-quantum: {', '.join(pq[:3])})." if pq else ".")
    elif level == PARTLY:
        line = f"Post-quantum in use ({', '.join(pq[:3])}); still to fix: {left}" + (f", worst {worst}." if worst else ".")
    else:
        line = f"No post-quantum algorithm found; to fix: {left}" + (f", worst {worst}." if worst else ".")
    return {"level": level, "line": line, "vulnerable": len(vul), "weak": len(weak), "safe": len(safe),
            "post_quantum": pq, "worst": worst}
