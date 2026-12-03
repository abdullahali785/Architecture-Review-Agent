"""Comment policy: fewer, higher-value comments. Deterministic, model-independent.

1. Low-severity findings never get inline threads. REVIEW_LOW decides where they show:
   folded (default): only when there are no medium/high findings, in a collapsed
   "Minor notes" section; summary: in the main table; off: never. They are always logged.
2. Same-root-cause merge as a backstop to the prompt: low findings with the same
   category in the same file collapse into one, the others become related symbols.
3. At most MAX_LOW low findings are shown.
"""
import re

SEV_RANK = {"high": 0, "medium": 1, "low": 2}
MAX_LOW = 2
from config import LOW_MODE  # M8: settings live in config.py (one place)

# The prompt's wording of these rules lives in llm_review.SYSTEM_PROMPT (one place).

# Add to each finding's "properties" in the JSON schema, and to its "required" list.
def related_ids_schema(sent_ids):
    return {"type": "array", "items": {"type": "string", "enum": sorted(sent_ids)}}


def _safe_ident(s):
    return re.sub(r"[^A-Za-z0-9_.]", "", str(s))[:60]


def apply(findings, id_to_symbol):
    """findings: validated list of dicts with symbol_id, severity, category, message,
    suggestion, optional related_ids. id_to_symbol: {"S1": {"file":..., "symbol":...}}.
    Returns (inline, summary, minor, hidden): inline threads; the main table; low findings
    shown folded; low findings only logged. Each finding gains "related" (names)."""
    out = []
    for f in findings:
        f = dict(f)
        rel = [r for r in (f.get("related_ids") or [])
               if r in id_to_symbol and r != f["symbol_id"]]
        f["related_ids"] = list(dict.fromkeys(rel))
        out.append(f)

    # backstop merge for low findings: same (category, file) -> one finding
    merged, seen = [], {}
    for f in sorted(out, key=lambda x: SEV_RANK.get(x["severity"], 3)):
        if f["severity"] == "low" and f["category"] != "suspicious-instruction":
            key = (f["category"], id_to_symbol.get(f["symbol_id"], {}).get("file"))
            if key in seen:
                host = seen[key]
                for r in [f["symbol_id"]] + f["related_ids"]:
                    if r != host["symbol_id"] and r not in host["related_ids"]:
                        host["related_ids"].append(r)
                continue
            seen[key] = f
        merged.append(f)

    # a symbol already covered as "related" of a kept low finding shouldn't host another low one
    lows = [f for f in merged if f["severity"] == "low" and f["category"] != "suspicious-instruction"]
    rest = [f for f in merged if f not in lows]

    for f in rest + lows:
        f["related"] = [_safe_ident(id_to_symbol[r]["symbol"]) for r in f["related_ids"]]

    # CHANGED (M7): lows are never thrown away silently; where they show depends on LOW_MODE.
    # The eval (Nov 17) found every low to be noise, all of them in PRs with nothing else to say.
    shown, minor = [], []
    if LOW_MODE == "summary":
        shown = lows[:MAX_LOW]                      # old behaviour: in the main table
    elif LOW_MODE == "folded" and not rest:
        minor = lows[:MAX_LOW]                      # nothing serious: folded "minor notes"
    hidden = [f for f in lows if f not in shown and f not in minor]

    inline = [f for f in rest if f["category"] != "suspicious-instruction"]
    summary = rest + shown
    summary.sort(key=lambda x: SEV_RANK.get(x["severity"], 3))
    return inline, summary, minor, hidden


def related_suffix(f):
    """Markdown tail for a finding's message: '(also: `diameter`, `area`)'."""
    names = f.get("related") or []
    return f" (also: {', '.join(f'`{n}`' for n in names)})" if names else ""
