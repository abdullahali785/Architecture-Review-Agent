"""The review itself, independent of where it runs (M8).

prepare(): everything before Claude (changed symbols, structure, rules, similar code).
run():     the Claude review and the summary comment.
Plain data in and out: no environment variables, no files, no GitHub. Adapters do I/O:
action.py (GitHub Actions) and eval/run_eval.py.
"""
import re

import config
import confidence
import guidelines
import review
from llm_review import llm_review, scan_for_injection
from retrieve import retrieve, render_md as render_retrieval
from rules import check as check_rules, render_md as render_rules
from structure import build_context, render_md as render_structure, repo_views


def _step(name, fn, fallback, strict):
    """Optional steps never sink the review: log and fall back. strict (eval/tests) re-raises."""
    try:
        return fn()
    except Exception as e:
        if strict:
            raise
        print(f"[{name}] skipped: {type(e).__name__}: {e}")
        return fallback(e)


def prepare(root, pr_files, index_dir=None, embed=None, strict=False):
    """root: checkout of the base branch. pr_files: [{filename, previous_filename, status,
    patch, content}] with head content. Returns the context run() needs."""
    symbols, notes = review.analyze({"files": pr_files})
    print(f"Changed symbols ({len(symbols)}):")
    for s in symbols:
        print(f"  {s['change_kind']:<9} {s['type']:<9} {s['file']}::{s['symbol']} (lines {s['lines'][0]}-{s['lines'][1]})")
    for n in notes:
        print(f"  note: {n}")
    files = list(pr_files)
    views = _step("parse", lambda: repo_views(root, files), lambda e: None, strict)  # parsed once, shared
    st = _step("structure", lambda: build_context(root, files, symbols, views=views), lambda e: None, strict)
    ru = _step("rules", lambda: check_rules(root, files, views=views),
               lambda e: {"status": "error", "notes": [f"rules check failed ({type(e).__name__})"],
                          "config_in_pr": False, "violations": []}, strict)
    rt = _step("retrieve", lambda: retrieve(root, index_dir, files, symbols, embed=embed, structure=st),
               lambda e: {"status": "unavailable", "reason": f"retrieval error ({type(e).__name__})", "hits": []}, strict)
    gl = _step("guidelines", lambda: guidelines.load(root, [f["filename"] for f in files]), lambda e: [], strict)
    if gl:
        print(f"[guidelines] {', '.join(g['path'] for g in gl)} ({sum(len(g['text']) for g in gl)} chars)")
    by_name = {f["filename"]: f for f in files}
    return {"symbols": symbols, "notes": notes, "files_by_name": by_name, "structure": st, "rules": ru,
            "retrieval": rt, "injection": scan_for_injection(by_name), "guidelines": gl}


FOOTER = re.compile(r"^[0-9a-f]{40}$")


def footer(head_sha, fingerprint=None):
    """Last lines of the comment. The hidden marker (only after a complete review) lets the next
    run skip Claude when nothing reviewable changed; post-review.js rewrites this block then."""
    out = ["<!-- pr-review-agent:footer -->", f"<sub>Reviewed at <code>{head_sha[:7]}</code>.</sub>"]
    if fingerprint and FOOTER.match(head_sha):
        out.append(f"<!-- pr-review-agent:reviewed fp={fingerprint} sha={head_sha} -->")
    return "\n".join(out + ["<!-- /pr-review-agent:footer -->", ""])


def run(ctx, head_sha, pr_number, previous=None, client=None, report=None, previous_review=None):
    """Claude review + the full summary comment. Returns (markdown, inline comments);
    report (optional dict) gets the raw results, including the stale-thread state.
    previous_review: {fingerprint, sha} of the last complete review; when nothing reviewable
    changed since, returns (None, []) and report["unchanged_since"] is set (M8)."""
    report = {} if report is None else report
    md, inline = llm_review(ctx["symbols"], ctx["files_by_name"], client=client, structure=ctx["structure"],
                            retrieval=ctx["retrieval"], rules=ctx["rules"], report=report, previous=previous,
                            previous_review=previous_review, guidelines=ctx.get("guidelines"))
    if md is None:
        return None, []
    # NEW (M8): merge confidence under the title, computed by code from this review's facts
    conf = confidence.score(ctx, report, config.HUGE_PR)
    report["confidence"] = conf
    title, _, rest = md.partition("\n\n")
    md = f"{title}\n\n{confidence.render_md(conf)}{rest}"
    if config.NOTES:  # a setting was invalid; say which default was used instead
        md += "\n<sub>Settings: " + "; ".join(config.NOTES) + "</sub>\n"
    md += render_rules(ctx["rules"]) + "\n" + review.render(ctx["symbols"], ctx["notes"], head_sha, pr_number)
    md += render_structure(ctx["structure"]) + render_retrieval(ctx["retrieval"])
    complete = (report.get("state") or {}).get("complete")
    return md + "\n" + footer(head_sha, report.get("fingerprint") if complete else None), inline
