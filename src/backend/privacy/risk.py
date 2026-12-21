# -*- coding: utf-8 -*-
"""Risk scoring: likelihood x impact on 1-5 scales, the bank's own labels and levels.

A risk's score is likelihood x impact (1-25), before treatment (inherent) and after
(residual, from the residual likelihood and impact). Its level is the first level whose
"max" the score does not exceed. A questionnaire's score (0-100, questionnaire.score) has
its own bands. Both are settings an auditor or admin changes on the Settings page.
"""
import re
from typing import Dict, List, Optional

DEFAULT_CONFIG = {
    "likelihood_labels": ["Rare", "Unlikely", "Possible", "Likely", "Almost certain"],
    "impact_labels": ["Negligible", "Minor", "Moderate", "Major", "Severe"],
    "levels": [{"name": "Low", "max": 4, "color": "#22c55e"},
               {"name": "Medium", "max": 9, "color": "#eab308"},
               {"name": "High", "max": 16, "color": "#f97316"},
               {"name": "Critical", "max": 25, "color": "#ef4444"}],
    "score_levels": [{"name": "Low", "max": 25, "color": "#22c55e"},
                     {"name": "Medium", "max": 50, "color": "#eab308"},
                     {"name": "High", "max": 75, "color": "#f97316"},
                     {"name": "Critical", "max": 100, "color": "#ef4444"}],
    "reminder_days": 3,      # remind respondents this many days before the due date
    "escalate_after_days": 1,  # tell the owner and approvers once an assessment is this many days overdue
}
_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
RISK_STATUSES = ("open", "in_treatment", "accepted", "closed")


class ConfigError(ValueError):
    pass


def _levels(levels, top: int, field: str) -> List[dict]:
    if not isinstance(levels, list) or not 2 <= len(levels) <= 6:
        raise ConfigError(f"{field}: give 2 to 6 levels.")
    out, last = [], 0
    for i, lv in enumerate(levels, 1):
        if not isinstance(lv, dict):
            raise ConfigError(f"{field}: level {i} is not an object.")
        name = str(lv.get("name") or "").strip()
        if not 1 <= len(name) <= 20:
            raise ConfigError(f"{field}: level {i} needs a name of up to 20 characters.")
        try:
            mx = int(lv.get("max"))
        except (TypeError, ValueError):
            raise ConfigError(f"{field}: level '{name}' needs a top score.")
        if mx <= last:
            raise ConfigError(f"{field}: each level's top score must be higher than the one before.")
        color = str(lv.get("color") or "#94a3b8").strip()
        if not _COLOR_RE.match(color):
            raise ConfigError(f"{field}: level '{name}' colour must look like #22c55e.")
        out.append({"name": name, "max": mx, "color": color})
        last = mx
    if last != top:
        raise ConfigError(f"{field}: the last level must end at {top}.")
    return out


def normalize_config(cfg: dict) -> dict:
    if not isinstance(cfg, dict):
        raise ConfigError("The risk settings must be an object.")
    out = {}
    for field in ("likelihood_labels", "impact_labels"):
        labels = cfg.get(field, DEFAULT_CONFIG[field])
        if not isinstance(labels, list) or len(labels) != 5:
            raise ConfigError(f"{field.replace('_', ' ')}: give five labels, 1 to 5.")
        clean = [str(x or "").strip() for x in labels]
        if any(not 1 <= len(x) <= 40 for x in clean):
            raise ConfigError(f"{field.replace('_', ' ')}: each label needs 1 to 40 characters.")
        out[field] = clean
    out["levels"] = _levels(cfg.get("levels", DEFAULT_CONFIG["levels"]), 25, "Risk levels")
    out["score_levels"] = _levels(cfg.get("score_levels", DEFAULT_CONFIG["score_levels"]), 100,
                                  "Questionnaire score bands")
    for field, hi in (("reminder_days", 60), ("escalate_after_days", 60)):
        try:
            n = int(cfg.get(field, DEFAULT_CONFIG[field]))
        except (TypeError, ValueError):
            raise ConfigError(f"{field.replace('_', ' ')} must be a whole number.")
        if not 0 <= n <= hi:
            raise ConfigError(f"{field.replace('_', ' ')} must be from 0 to {hi}.")
        out[field] = n
    return out


def clamp(n) -> int:
    try:
        return max(1, min(5, int(n)))
    except (TypeError, ValueError):
        return 3


def level(score_1_25: Optional[int], cfg: dict) -> Optional[dict]:
    if score_1_25 is None:
        return None
    for lv in cfg["levels"]:
        if score_1_25 <= lv["max"]:
            return lv
    return cfg["levels"][-1]


def score_band(score_0_100: Optional[float], cfg: dict) -> Optional[dict]:
    if score_0_100 is None:
        return None
    for lv in cfg["score_levels"]:
        if score_0_100 <= lv["max"]:
            return lv
    return cfg["score_levels"][-1]


def residual(risk) -> Optional[int]:
    """The residual score; the inherent one until a residual likelihood and impact are set."""
    if risk.residual_likelihood and risk.residual_impact:
        return int(risk.residual_likelihood) * int(risk.residual_impact)
    return None


def heatmap(risks: List, use_residual: bool = False) -> List[List[int]]:
    """counts[impact-1][likelihood-1]."""
    grid = [[0] * 5 for _ in range(5)]
    for r in risks:
        if use_residual:
            li, im = (r.residual_likelihood or r.likelihood), (r.residual_impact or r.impact)
        else:
            li, im = r.likelihood, r.impact
        grid[clamp(im) - 1][clamp(li) - 1] += 1
    return grid


def summary(risks: List, cfg: dict) -> Dict[str, object]:
    """Counts by level before and after treatment, and the largest of each."""
    before: Dict[str, int] = {lv["name"]: 0 for lv in cfg["levels"]}
    after: Dict[str, int] = dict(before)
    top_in = top_res = 0
    for r in risks:
        ins = int(r.inherent_score or clamp(r.likelihood) * clamp(r.impact))
        res = residual(r) or ins
        before[level(ins, cfg)["name"]] += 1
        after[level(res, cfg)["name"]] += 1
        top_in, top_res = max(top_in, ins), max(top_res, res)
    return {"inherent": before, "residual": after,
            "max_inherent": top_in or None, "max_residual": top_res or None,
            "max_inherent_level": (level(top_in, cfg) or {}).get("name") if top_in else None,
            "max_residual_level": (level(top_res, cfg) or {}).get("name") if top_res else None}
