import threading
import time
from collections import defaultdict

def _get_bg_store():
    if not hasattr(_get_bg_store, "_instance"):
        _get_bg_store._instance = {
            "results": {},
            "running": set(),
            "progress": {},
            "lock": threading.Lock(),
            "summaries": {}
        }
    return _get_bg_store._instance

_bg_store = _get_bg_store()
_bg_results = _bg_store["results"]
_bg_running = _bg_store["running"]
_bg_lock = _bg_store["lock"]

# Stop flags: bg_key -> True means "please stop this scan"
_bg_stop_flags: dict = {}

# Per-auditor session tracking: auditor_id -> set of active session_ids
# Limits how many concurrent audits one auditor can run simultaneously.
# The resource guard (src/backend/jobs/ram_check.py) is the real RAM safety net --
# this exists to stop accidental pile-up (double-clicks, multiple tabs) rather
# than to be a hard resource budget, so it's kept low.
_auditor_sessions: dict = defaultdict(set)  # {auditor_id: {session_id, ...}}
MAX_AUDITS_PER_AUDITOR = int(__import__('os').environ.get("MAX_AUDITS_PER_AUDITOR", "2"))

# Global cap across ALL auditors combined -- was previously set as an env var
# in run_all.bat (MAX_CONCURRENT_AUDITS) but never actually read anywhere, so
# it did nothing. llama-server's own request queue (via --cont-batching) has
# no size limit of its own: past LLM_SLOTS truly-parallel slots, every
# further request just queues silently with growing wait times, and a
# client's own request timeout can fire before its turn ever comes. This is
# the real backstop -- reject the (LLM_SLOTS*2 + 1)th+ request at the API
# level with a clear "system busy" message instead of letting it queue
# indefinitely toward a confusing timeout. Default of 16 assumes 8 LLM_SLOTS
# (8 truly concurrent + 8 queued as buffer); adjust if LLM_SLOTS changes.
def _default_concurrent_audits() -> int:
    """Global audit cap, sized from the machine's PHYSICAL cores.

    A fixed 16 was a guess about the hardware, and on a small box it admits far
    more work than the machine can finish. Measured on a 4-physical-core host:
    three concurrent single-control Quick audits were all still running after 900
    seconds, having completed nothing, while one audit alone takes about five
    minutes. They were not stuck -- they were sharing four cores between three
    llama.cpp workers, so each ran several times slower.

    That is the failure this default exists to prevent, and it is worse than a
    refusal: every audit is admitted, the interface shows them all "running", and
    no result arrives. An honest "system at capacity" is better than a progress
    bar that never moves.

    Slots decide how many audits can START; cores decide whether they FINISH.
    Roughly one audit per two physical cores keeps each one responsive, floored
    at 2 so a small box still allows a second audit.

    The arithmetic itself lives in deployment_sizing, which is its one owner.
    This used to hold a second, independent copy of the same formula. The two
    agreed, but nothing held them together, and nothing outside that module
    called its version -- so the figure the product enforced and the figure a
    build log reported were free to drift apart while looking authoritative.

    This value is the STARTING point only, from cores alone: it is computed at
    import, when the model server is still loading its weights and cannot say
    how many slots it has. current_audit_limit() refines it once the server can
    answer. Anything admitting work should call that, not read this.

    MAX_CONCURRENT_AUDITS in the environment always wins -- an operator who has
    measured their own hardware should override this.
    """
    import os
    env = os.environ.get("MAX_CONCURRENT_AUDITS")
    if env and str(env).strip().isdigit():
        return int(env)
    try:
        import psutil
        physical = psutil.cpu_count(logical=False) or psutil.cpu_count() or 4
    except Exception:
        physical = os.cpu_count() or 4
    from src.backend.ai.sizing import max_concurrent_audits
    return max_concurrent_audits(physical, cores_per_audit=_cores_per_audit())


def _cores_per_audit() -> int:
    """Physical cores one audit needs, overridable by an operator who measured.

    The default is a measurement from a small host and deliberately a parameter
    rather than a constant: a deployment that has load-tested its own hardware
    should be able to lower it on evidence without a code change.
    """
    import os
    from src.backend.ai.sizing import DEFAULT_CORES_PER_AUDIT
    env = os.environ.get("CORES_PER_AUDIT")
    if env and str(env).strip().isdigit() and int(env) > 0:
        return int(env)
    return DEFAULT_CORES_PER_AUDIT


def _physical_cores() -> int:
    import os
    try:
        import psutil
        return psutil.cpu_count(logical=False) or psutil.cpu_count() or 4
    except Exception:
        return os.cpu_count() or 4


def _total_ram_gb():
    """Total memory, for describing the machine. None if it cannot be read."""
    try:
        import psutil
        return psutil.virtual_memory().total / (1024.0 ** 3)
    except Exception:
        return None


def current_audit_limit() -> tuple:
    """(limit, advice) for right now, sized from the live machine.

    Returns the cap to admit against and the sentence explaining what is holding
    it there, so a refusal can tell the customer what to add instead of only
    saying no.

    Why this is a function and not the constant above: the real slot count can
    only be read once the model server is up, which it is not at import. The
    first call after that learns it, and the port pool caches it, so the cost is
    one probe for the life of the process.

    An explicit MAX_CONCURRENT_AUDITS is an operator's decision and is returned
    unchanged -- the hardware is still described in the advice, so an operator
    who has pinned a number below what the machine can do can see that they did.
    """
    import os
    env = os.environ.get("MAX_CONCURRENT_AUDITS")
    cores = _physical_cores()
    per_audit = _cores_per_audit()

    slots = None
    try:
        from src.backend.ai.slots import port_pool_manager
        slots = port_pool_manager.known_slot_count()
    except Exception:
        # Never let sizing take audits down; cores alone is the old behaviour.
        slots = None

    from src.backend.ai.sizing import audit_capacity
    cap = audit_capacity(cores, available_slots=slots, cores_per_audit=per_audit,
                         total_ram_gb=_total_ram_gb())
    if env and str(env).strip().isdigit():
        pinned = int(env)
        return pinned, (f"This installation is pinned to {pinned} simultaneous audit(s) "
                        f"by MAX_CONCURRENT_AUDITS. {cap['advice']}")
    return cap["limit"], cap["advice"]


MAX_CONCURRENT_AUDITS = _default_concurrent_audits()


# ── Progress: a step's band, moved on while the step runs ──────────────────────
# A run reported progress only at its milestones -- a control's phase, a VAPT
# scan's "parsed", "saving" -- so the bar sat still for minutes while the model
# worked and then jumped (10% to 30%). Each step now records where it starts
# (percent), how far it may go before the next real milestone (ceiling) and
# how long it is expected to take; progress_view() moves the bar through that
# band as the step runs.
#
# How long a step takes depends on the machine and the model -- the model's
# step took 2 minutes here where a fixed guess said 4 to 10, so the bar crept
# and then jumped -- so each kind of step's time is measured as it ends and
# kept (smoothed over the last runs, in data/progress_step_times.json). A
# run's bar is shared out in proportion to those times (plan_band): a step
# that takes seconds no longer takes a quarter of the bar from one that takes
# minutes.

import json as _json
import os as _os

_step_lock = threading.Lock()
_step_times = {}            # step -> seconds (smoothed); "rate:<step>" -> how often it runs (0..1)
_step_times_loaded = False
_step_times_saved_at = 0.0


def _step_times_path():
    return _os.environ.get("AUDITBOX_PROGRESS_TIMES_FILE") or _os.path.join(_os.getcwd(), "data", "progress_step_times.json")


def _load_step_times():
    global _step_times_loaded
    if _step_times_loaded:
        return
    _step_times_loaded = True
    try:
        with open(_step_times_path(), encoding="utf-8") as fh:
            data = _json.load(fh)
        if isinstance(data, dict):
            _step_times.update({str(k): float(v) for k, v in data.items() if isinstance(v, (int, float))})
    except (OSError, ValueError, TypeError):
        pass


def _save_step_times(force=False):
    global _step_times_saved_at
    now = time.time()
    if not force and now - _step_times_saved_at < 30:
        return
    _step_times_saved_at = now
    try:
        path = _step_times_path()
        _os.makedirs(_os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            _json.dump(dict(_step_times), fh)
        _os.replace(tmp, path)
    except OSError:
        pass                 # a read-only disk: the times are kept for this run


def step_estimate(step, default):
    """Seconds a step of this kind is expected to take: what it took lately on
    this machine, else `default`."""
    with _step_lock:
        _load_step_times()
        v = _step_times.get(step)
    return float(v) if v else float(default)


def note_step_time(step, seconds):
    """A step's measured time, folded into its estimate (half the last one,
    half this one, so a change of model is followed within a step or two)."""
    if not step or not (0.2 <= seconds <= 6 * 3600):
        return
    with _step_lock:
        _load_step_times()
        prev = _step_times.get(step)
        _step_times[step] = float(seconds) if not prev else prev * 0.5 + float(seconds) * 0.5
        _save_step_times()


def rate_estimate(step, default):
    with _step_lock:
        _load_step_times()
        v = _step_times.get("rate:" + step)
    return float(default) if v is None else float(v)


def note_step_rate(step, happened):
    """Whether a step that runs only sometimes (an ISO control's correction
    pass) ran this time."""
    with _step_lock:
        _load_step_times()
        key = "rate:" + step
        prev = _step_times.get(key)
        _step_times[key] = (1.0 if happened else 0.0) if prev is None else prev * 0.7 + (0.3 if happened else 0.0)
        _save_step_times()


def current_percent(bg_key):
    """The percent the page shows for a run now (progress_view)."""
    with _bg_lock:
        p = _bg_store["progress"].get(bg_key)
    view = progress_view(p) if isinstance(p, dict) else None
    try:
        return int((view or {}).get("percent") or 0)
    except (TypeError, ValueError):
        return 0


def plan_band(bg_key, steps, floor=0, top=99):
    """(percent, ceiling, expected seconds) for the first of `steps`: the run's
    steps still to come, in order, each (step, how many, default seconds). The
    first starts where the bar is now (never below `floor`) and is given the
    share of the rest of the bar, up to `top`, that one of it is of all the
    time expected to be left."""
    now = max(int(floor), current_percent(bg_key))
    times = [step_estimate(s, d) * max(0.0, float(n)) for s, n, d in steps]
    first = step_estimate(steps[0][0], steps[0][2]) if steps else 0.0
    left = sum(times)
    if not steps or left <= 0 or top <= now:
        return now, now, first or 60.0
    return now, now + (top - now) * min(1.0, first / left), first


_PROGRESS_INTERNAL = ("ceiling", "since", "tau", "expect", "step")


def set_progress(bg_key, percent, text, ceiling=None, tau=60, step=None, **extra):
    """Publish a run's progress. `ceiling` is the next real milestone; `tau` is
    how long the step is expected to take (seconds) -- its measured time when
    `step` names its kind (step_estimate). The same step reported again -- a
    heartbeat -- keeps its start, so the bar does not start over; a new one
    records how long the one before it took."""
    if not bg_key:
        return
    pct = max(0, min(100, int(percent)))
    now = time.time()
    finished = None
    with _bg_lock:
        prev = _bg_store["progress"].get(bg_key) or {}
        entry = {**prev, "text": text, "percent": pct, **extra}
        ceil = None if ceiling is None else max(0, min(100, int(ceiling)))
        same = (ceil is not None and prev.get("percent") == pct and prev.get("ceiling") == ceil
                and prev.get("since") and prev.get("step") == step)
        if not same and prev.get("step") and prev.get("since"):
            finished = (prev["step"], now - float(prev["since"]))
        if ceil is not None and ceil > pct:
            if same:
                entry.update(ceiling=ceil, since=prev["since"], expect=prev.get("expect") or float(tau or 60), step=step)
            else:
                expect = step_estimate(step, tau or 60) if step else float(tau or 60)
                entry.update(ceiling=ceil, since=now, expect=max(1.0, expect), step=step)
        else:
            for k in _PROGRESS_INTERNAL:
                entry.pop(k, None)
            if step and not same:
                # A milestone with no room to move in (its band is under a
                # whole percent): still timed, from now to the next one.
                entry.update(since=now, step=step)
        _bg_store["progress"][bg_key] = entry
    if finished:
        note_step_time(*finished)


def progress_view(p, now=None):
    """The progress the page shows: within a step, from its start toward its
    ceiling at an even pace -- 90% of the way at the step's expected time --
    then ever more slowly, never reaching the ceiling, which belongs to the
    next milestone. `elapsed` is how long the step has been running."""
    if not isinstance(p, dict):
        return p
    out = {k: v for k, v in p.items() if k not in _PROGRESS_INTERNAL}
    since = p.get("since")
    t = now if now is not None else time.time()
    if since:
        out["elapsed"] = int(max(0.0, t - float(since)))
    ceil = p.get("ceiling")
    if ceil is not None and since:
        base = int(p.get("percent") or 0)
        el = max(0.0, t - float(since))
        expect = max(1.0, float(p.get("expect") or p.get("tau") or 60))
        frac = 0.9 * el / expect if el <= expect else 0.9 + 0.1 * (el - expect) / el
        out["percent"] = max(base, min(int(ceil) - 1, int(base + (int(ceil) - base) * frac)))
    return out
