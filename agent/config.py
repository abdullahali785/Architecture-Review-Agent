"""Review settings (M8): one place, read once from the environment.

The workflow on main sets these (later: action inputs); a PR can't change them. Each value
is checked. Unset or empty -> the default, silently. Invalid -> the default (or the nearest
allowed number) plus a short note for the summary comment. Never raises.

    REVIEW_MODEL        Claude model id                       default claude-sonnet-5-5
    REVIEW_LOW          folded | summary | off                default folded
    REVIEW_MAX_BATCHES  Claude calls per review, 1-8          default 1
    REVIEW_HUGE_PR      changed symbols before the large-PR note, 1-1000   default 50
    SETUP_MAX_CALLS     Claude calls for the setup run's hotspot review, 1-50  default 20
    SETUP_FULL_REVIEW   setup run also reviews every file: true | false   default false
    SETUP_MAX_COST      stop the full review if its estimate is above this many USD, 0.5-500  default 10
"""
import os
import re

NOTES = []  # shown once under the design review; never echo the raw value (keeps the comment clean)

_MODEL_ID = re.compile(r"^claude-[a-z0-9][a-z0-9.-]{0,60}$")


def _raw(name):
    v = os.environ.get(name)
    return v.strip() if v and v.strip() else None


def _choice(name, default, allowed):
    v = _raw(name)
    if v is None:
        return default
    if v.lower() in allowed:
        return v.lower()
    NOTES.append(f"{name} must be one of {', '.join(allowed)}; used {default}")
    return default


def _int(name, default, lo, hi):
    v = _raw(name)
    if v is None:
        return default
    try:
        n = int(v)
    except ValueError:
        NOTES.append(f"{name} must be a whole number {lo}-{hi}; used {default}")
        return default
    if not lo <= n <= hi:
        used = min(hi, max(lo, n))
        NOTES.append(f"{name} must be {lo}-{hi}; used {used}")
        return used
    return n


def _float(name, default, lo, hi):
    v = _raw(name)
    if v is None:
        return default
    try:
        x = float(v)
    except ValueError:
        NOTES.append(f"{name} must be a number {lo}-{hi}; used {default}")
        return default
    if not lo <= x <= hi:
        used = min(hi, max(lo, x))
        NOTES.append(f"{name} must be {lo}-{hi}; used {used}")
        return used
    return x


def _bool(name, default):
    v = _choice(name, "true" if default else "false", ("true", "false"))
    return v == "true"


def _model(name, default):
    v = _raw(name)
    if v is None:
        return default
    if _MODEL_ID.match(v):
        return v
    NOTES.append(f"{name} is not a Claude model id; used {default}")
    return default


MODEL = _model("REVIEW_MODEL", "claude-sonnet-5-5")
LOW_MODE = _choice("REVIEW_LOW", "folded", ("folded", "summary", "off"))
MAX_BATCHES = _int("REVIEW_MAX_BATCHES", 1, 1, 8)
HUGE_PR = _int("REVIEW_HUGE_PR", 50, 1, 1000)
SETUP_MAX_CALLS = _int("SETUP_MAX_CALLS", 20, 1, 50)
FULL_REVIEW = _bool("SETUP_FULL_REVIEW", False)
MAX_COST = _float("SETUP_MAX_COST", 10.0, 0.5, 500.0)


def summary():
    """One log line: what this run uses."""
    return f"[config] model={MODEL} low={LOW_MODE} max_batches={MAX_BATCHES} huge_pr={HUGE_PR}"
