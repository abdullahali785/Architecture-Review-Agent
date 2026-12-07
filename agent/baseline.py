"""Setup run (M8): review the code already on the default branch, once, when a repo adopts
the tool. It reuses the PR-review pieces against an empty "before", so every rule break and
import cycle on main counts as found. Plain data in and out; action.py does the I/O.

Levels: 1 index (the action builds it first), 2 rules baseline, 3 hotspot review (riskiest
code, SETUP_MAX_CALLS calls), 4 optional full review (every file; skipped if the estimate is
over SETUP_MAX_COST).
"""
import math
import os
import shutil
import tempfile

import config
import guidelines
import models
import review
from llm_review import (MAX_PROMPT_CHARS, MAX_SNIPPET_LINES, MAX_SYMBOLS, SEVERITIES, _md_safe,
                        evidence_line, llm_review, risk_ranker)
from retrieve import retrieve
from rules import CONFIG, check as check_rules, config_name
from structure import _walk_disk, build_context, is_test_path, repo_views, safe_label, safe_path

# Calibrated on a real setup run (Dec 3, this repo: 13 calls, 182k chars of code): 143k input
# tokens without similar-code context (0.79 per char of code); that context adds ~50% to the
# prompt -> 1.2. Output: 21.7k tokens = ~1,700 per call. Each call costs at least the fixed part.
IN_TOKENS_PER_CODE_CHAR = 1.2
CALL_OVERHEAD_TOKENS = 3000    # minimum per call: system prompt + schema + metadata
OUTPUT_TOKENS_PER_CALL = 1700
TOP = 5
RANK = {s: i for i, s in enumerate(SEVERITIES)}


def repo_files(root):
    """Every .py file on disk as an 'added' PR file (whole file = new lines)."""
    limits = set()
    out = []
    for path, data in sorted(_walk_disk(root, limits).items()):
        text = data.decode("utf-8", "replace")
        lines = text.splitlines()
        out.append({"filename": path, "previous_filename": None, "status": "added", "content": text,
                    "patch": (f"@@ -0,0 +1,{len(lines)} @@\n" + "\n".join("+" + l for l in lines)) if lines else None})
    return out, sorted(limits)


def estimate(symbols, files_by_name, model=None):
    """Calls, tokens and USD for reviewing `symbols`, from the same budgets the review uses."""
    chars = 0
    for s in symbols:
        src = (files_by_name[s["file"]]["content"] or "").splitlines()[s["lines"][0] - 1:s["lines"][1]]
        chars += len("\n".join(src[:MAX_SNIPPET_LINES]))
    calls = max(math.ceil(len(symbols) / MAX_SYMBOLS), math.ceil(chars / MAX_PROMPT_CHARS), 1 if symbols else 0)
    tin = max(calls * CALL_OVERHEAD_TOKENS, math.ceil(chars * IN_TOKENS_PER_CODE_CHAR))
    tout = calls * OUTPUT_TOKENS_PER_CALL
    usd, priced_as = models.cost(model or config.MODEL, tin, tout)  # unknown model: priced as the default; the estimate says so
    return {"calls": calls, "tokens_in": tin, "tokens_out": tout, "usd": usd, "priced_as": priced_as}


def run(root, index_dir=None, client=None, embed=None):
    """The whole setup review. Returns the report dict (render_md / render_summary show it)."""
    files, limits = repo_files(root)
    symbols, _ = review.analyze({"files": files})
    by_name = {f["filename"]: f for f in files}
    targets = [s for s in symbols if not is_test_path(s["file"])]

    empty = tempfile.mkdtemp()  # the "before": nothing, plus main's rules file
    rules_file = config_name(root)
    if os.path.isfile(os.path.join(root, rules_file)):
        shutil.copy(os.path.join(root, rules_file), os.path.join(empty, rules_file))
    try:
        views = repo_views(empty, files)  # parsed once, shared
        structure = build_context(empty, files, symbols, views=views)
        rules = check_rules(empty, files, views=views)
    finally:
        shutil.rmtree(empty, ignore_errors=True)
    ranked = sorted(targets, key=risk_ranker(structure, rules, None), reverse=True)

    notes, est, mode = [], None, "hotspot"
    calls, pool = config.SETUP_MAX_CALLS, ranked[:config.SETUP_MAX_CALLS * MAX_SYMBOLS]
    if config.FULL_REVIEW:
        est = estimate(ranked, by_name)
        if est["usd"] > config.MAX_COST:
            notes.append(f"Full review skipped: ~{est['calls']} calls, ~${est['usd']:.2f} is over "
                         f"SETUP_MAX_COST ${config.MAX_COST:.2f}. Hotspot review ran instead.")
        else:
            mode, calls, pool = "full", est["calls"], ranked
    try:
        retrieval = retrieve(root, index_dir, [by_name[p] for p in sorted({s["file"] for s in pool})], pool,
                             embed=embed, structure=structure, whole_repo=True)
    except Exception as e:  # similar-code search is optional, as in PR reviews
        print(f"[retrieve] skipped: {type(e).__name__}: {e}")
        retrieval = None
    if retrieval and (retrieval.get("stats") or {}).get("index_complete") is False:
        notes.append("The index of main was still being built, so duplicate checks covered part of the repo. "
                     "Run setup again after the next push to main for a complete one.")
    gl = guidelines.load(root, [])  # repo-wide guideline files (nested ones are per-PR)
    rep = {}
    if pool:
        e = estimate(pool, by_name)  # logged next to the real usage, to keep the calibration honest
        print(f"[setup] estimate for this review: {e['calls']} call(s), ~{e['tokens_in']:,} in / "
              f"{e['tokens_out']:,} out tokens, ~${e['usd']:.2f}")
        llm_review(pool, by_name, client=client, structure=structure, retrieval=retrieval, rules=rules,
                   report=rep, batches=calls, max_findings=8 * calls, guidelines=gl, existing=True)

    st_by = {(x["file"], x["symbol"]): x for x in (structure or {}).get("symbols", [])}
    sym_by = {(s["file"], s["symbol"]): s for s in symbols}
    findings = []
    for f in rep.get("findings", []):
        s = sym_by.get((f["file"], f["symbol"]))
        if not s:
            continue
        line = evidence_line(s, f.get("evidence"), by_name, set(range(s["lines"][0], s["lines"][1] + 1)))
        findings.append({**{k: f[k] for k in ("file", "symbol", "category", "severity", "message", "suggestion")},
                         "references": f.get("references", []), "guideline": f.get("guideline"),
                         "line": line or s["lines"][0],
                         "fan_in": st_by.get((f["file"], f["symbol"]), {}).get("fan_in", 0),
                         "size": s["lines"][1] - s["lines"][0] + 1})
    findings.sort(key=lambda f: (RANK[f["severity"]], -f["fan_in"], -f["size"], f["file"], f["line"]))
    findings = drop_mirrors(findings)
    top = [f for f in findings if f["category"] != "suspicious-instruction"][:TOP]
    return {"mode": mode, "notes": notes + ([rep["note"]] if rep.get("note") else []), "estimate": est,
            "files": len(files), "symbols": len(targets), "reviewed": rep.get("reviewed", 0),
            "usage": rep.get("usage"), "limits": limits + (structure or {}).get("limits_hit", []),
            "violations": (rules or {}).get("violations", []) if (rules or {}).get("status") == "ok" else [],
            "rules_status": None if rules is None else rules.get("status"),
            "cycles": (structure or {}).get("cycles", []), "findings": findings, "top": top,
            "suspicious": [f for f in findings if f["category"] == "suspicious-instruction"]}


def _top_level(ref):
    path, q = ref.rsplit("::", 1)
    return f"{path}::{q.split('.')[0]}"


def drop_mirrors(findings):
    """Setup searches every symbol, so a copied pair is found from both sides (A cites B and
    B cites A). Keep the first (findings come sorted: most severe, most used); drop its mirror.
    One point, one place."""
    kept, out = [], []
    for f in findings:
        if f["category"] == "duplicate-logic":
            me, mine = f"{f['file']}::{f['symbol']}", {_top_level(r) for r in f["references"]}
            if any(f"{k['file']}::{k['symbol']}" in mine and me in {_top_level(r) for r in k["references"]} for k in kept):
                print(f"[setup] {_ref(me)}: same duplicate already reported from the other side; dropped")
                continue
            kept.append(f)
        out.append(f)
    return out


def _ref(x):
    """'path::qualname' -> `path:qualname`, as the PR comment shows it."""
    path, q = x.rsplit("::", 1) if "::" in x else (x, "")
    return f"`{safe_path(path)}:{safe_label(q)}`" if q else f"`{safe_path(path)}`"


# ---------------------------------------------------------------- rendering
ICON = {"high": "🔴", "medium": "🟠", "low": "⚪"}


def _where(f):
    return f"`{safe_path(f['file'])}:{f['line']}` `{safe_label(f['symbol'])}`"


def _row(f):
    return f"| {ICON[f['severity']]} | {_where(f)} | **{f['category']}**: {_md_safe(f['message'])} | {_md_safe(f['suggestion'])} |"


def _coverage(r):
    what = "all of them" if r["reviewed"] >= r["symbols"] else "the riskiest first"
    used = (f" · {r['usage'][0] + r['usage'][1]:,} tokens (≈ ${models.cost(config.MODEL, *r['usage'])[0]:.2f})"
            if r.get("usage") else "")
    return f"Reviewed {r['reviewed']} of {r['symbols']} functions/classes ({what}) in {r['files']} files{used}."  # tests excluded


def render_summary(r, commit, artifact):
    """Short: for the run's summary page."""
    out = ["## Architecture baseline", "", f"Commit `{commit[:7]}`. {_coverage(r)}", ""]
    out += [f"> {_md_safe(n)}" for n in r["notes"]] + ([""] if r["notes"] else [])
    if r["suspicious"]:
        out += [f"> ⚠️ {len(r['suspicious'])} piece(s) of code contain text aimed at AI reviewers. See the full report.", ""]
    if r["top"]:
        out += [f"### Top {len(r['top'])}", "", "| | Where | Problem | Fix |", "|---|---|---|---|"] + [_row(f) for f in r["top"]] + [""]
    else:
        out += ["No design findings in the reviewed code.", ""]
    n = {s: sum(f["severity"] == s for f in r["findings"]) for s in SEVERITIES}
    out += [f"**All findings:** {n['high']} high · {n['medium']} medium · {n['low']} low · "
            f"**rule breaks:** {len(r['violations'])} · **import cycles:** {len(r['cycles'])}", "",
            f"Full report: download the `{artifact}` artifact from this run."]
    return "\n".join(out) + "\n"


def render_md(r, commit):
    """Everything: every finding of every severity, every rule break and cycle."""
    out = ["# Architecture baseline", "", f"Commit `{commit[:7]}`. {_coverage(r)}", ""]
    out += [f"> {_md_safe(n)}" for n in r["notes"]] + ([""] if r["notes"] else [])
    if r["top"]:
        out += [f"## Top {len(r['top'])}", "", "| | Where | Problem | Fix |", "|---|---|---|---|"] + [_row(f) for f in r["top"]] + [""]
    out += [f"## Rule breaks already on main ({len(r['violations'])})", ""]
    if r["rules_status"] is None:
        out += [f"_No `{CONFIG}` in this repository: no rules checked._", ""]
    for v in r["violations"]:
        via = f" (via {safe_label(v['via'])})" if v.get("via") else ""
        out.append(f"- `{safe_path(v['file'])}:{v['line']}` imports `{safe_label(v['imports'])}`{via}: "
                   f"{safe_label(v['rule'])}" + (f" ({v['why']})" if v.get("why") else ""))
    out += ["", f"## Import cycles ({len(r['cycles'])})", ""]
    out += [f"- {' → '.join(safe_label(m) for m in c)}" for c in r["cycles"]] + [""]
    out += [f"## All findings ({len(r['findings'])})", ""]
    current = None
    for f in sorted(r["findings"], key=lambda f: (f["file"], RANK[f["severity"]], f["line"])):
        if f["file"] != current:
            current = f["file"]
            out += ["", f"### `{safe_path(current)}`", ""]
        refs = f" (see {', '.join(_ref(x) for x in f['references'])})" if f["references"] else ""
        refs += f" (breaks `{safe_path(f['guideline']['path'])}:{f['guideline']['line']}`)" if f.get("guideline") else ""
        out.append(f"- {ICON[f['severity']]} **{f['category']}** · {f['severity']} · `{safe_label(f['symbol'])}` "
                   f"line {f['line']}: {_md_safe(f['message'])}{refs} **Fix:** {_md_safe(f['suggestion'])}")
    if r["limits"]:
        out += ["", "<sub>Partial: " + "; ".join(safe_label(x) for x in r["limits"]) + "</sub>"]
    return "\n".join(out) + "\n"
