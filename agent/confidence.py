"""Merge confidence (M8): 0-10, how safe this PR is to merge, design-wise. Computed by our code
from facts the review already has; the AI doesn't pick the number, so it is stable and every
point is explained. Starts at 10; each deduction names the fact behind it. A fact the AI was asked
to raise (breaking change, new cycle) counts once: as its finding, or here only if the AI missed it.
Design only: no tests or CI are run.
"""
from structure import safe_label

HIGH, HIGH_CAP = 3, 6
MEDIUM, MEDIUM_CAP = 1, 3
RULE, RULE_CAP = 2, 4
MISSED_BREAKING, MISSED_BREAKING_CAP = 3, 6
MISSED_CYCLE = 2
INJECTION_MAX = 3
LABELS = ((9, "no design concerns"), (7, "minor design concerns"), (4, "needs changes"), (0, "risky"))


def _capped(n, each, cap):
    return min(n * each, cap)


def score(ctx, report, huge_pr):
    """{"score": int|None, "label", "reasons": [(points, text)], "why_none"}."""
    symbols = ctx.get("symbols") or []
    note = report.get("note")
    if note and symbols:  # the review itself didn't run (no key, every call failed, nothing sent)
        return {"score": None, "label": "not given", "reasons": [], "why_none": note}
    findings = report.get("findings") or []
    reasons = []

    def add(points, text):
        if points:
            reasons.append((-points, text))

    # M8.5: findings on lines this PR didn't change are listed, not counted
    design = [f for f in findings if f["category"] != "suspicious-instruction" and f.get("shown") != "pre-existing"]
    highs = [f for f in design if f["severity"] == "high"]
    meds = [f for f in design if f["severity"] == "medium"]
    names = lambda fs: ", ".join(f"`{safe_label(f['symbol'])}` {f['category']}" for f in fs[:3]) + (" …" if len(fs) > 3 else "")
    add(_capped(len(highs), HIGH, HIGH_CAP), f"{len(highs)} high finding(s): {names(highs)}")
    add(_capped(len(meds), MEDIUM, MEDIUM_CAP), f"{len(meds)} medium finding(s): {names(meds)}")

    rules = ctx.get("rules") or {}
    viol = rules.get("violations", []) if rules.get("status") == "ok" else []
    add(_capped(len(viol), RULE, RULE_CAP), f"{len(viol)} new architecture-rule break(s) (see Architecture rules)")

    raised = {(f["file"], f["symbol"], f["category"]) for f in design}
    st = ctx.get("structure") or {}
    missed = [s for s in st.get("symbols", [])
              if (s.get("signature") or {}).get("verdict") not in (None, "compatible") and s.get("callers_not_updated")
              and (s["file"], s["symbol"], "api-compatibility") not in raised]
    add(_capped(len(missed), MISSED_BREAKING, MISSED_BREAKING_CAP),
        f"breaking signature change with callers not updated: {', '.join('`' + safe_label(s['symbol']) + '`' for s in missed[:3])}")
    if st.get("cycles") and not any(f["category"] == "dependency-cycle" for f in design):
        add(MISSED_CYCLE, "new import cycle: " + " → ".join(safe_label(m) for m in st["cycles"][0]))

    total = report.get("reviewed", 0) + report.get("skipped", 0)
    skipped = report.get("skipped", 0)
    add(2 if total and skipped * 2 > total else 1 if skipped else 0,
        f"{skipped} of {total} changed functions were not reviewed (size limits)")
    add(1 if report.get("failed_calls") else 0, f"{report.get('failed_calls')} review call(s) failed")
    unread = [n for n in ctx.get("notes", []) if "no patch" in n or "no content" in n]
    add(1 if unread else 0, f"{len(unread)} changed file(s) could not be read")
    rt = ctx.get("retrieval") or {}
    add(1 if symbols and rt.get("status") != "ok" else 0, "similar-code search was unavailable")
    add(1 if total > huge_pr else 0, f"large PR: {total} changed functions")

    value = max(0, 10 - sum(-p for p, _ in reasons))
    if ctx.get("injection") or any(f["category"] == "suspicious-instruction" for f in findings):
        if value > INJECTION_MAX:
            reasons.append((INJECTION_MAX - value, f"text aimed at AI reviewers in this PR: capped at {INJECTION_MAX}"))
            value = INJECTION_MAX
    label = next(text for floor, text in LABELS if value >= floor)
    return {"score": value, "label": label, "reasons": reasons, "why_none": None}


def render_md(c):
    """The line under the comment's title, with a dropdown explaining every point."""
    if c["score"] is None:
        return f"**Merge confidence:** not given — the design review didn't run ({c['why_none'][:120]}).\n\n"
    out = [f"**Merge confidence: {c['score']}/10** · {c['label']}", "",
           f"<details><summary>Why {c['score']}/10</summary>", "",
           "Starts at 10; each line is a fact from this review. Design only: no tests or CI were run.", ""]
    if c["reasons"]:
        out += ["| Points | Reason |", "|---|---|"] + [f"| {p} | {t.replace('|', '/')} |" for p, t in c["reasons"]]
    else:
        out.append("Nothing in this review lowered it.")
    return "\n".join(out + ["", "</details>", "", ""])
