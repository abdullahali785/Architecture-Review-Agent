"""GitHub Actions adapter (M8).
review (default): environment + pr-files.json in; review.md, review-inline.json, review-state.json out.
setup: the one-time review of main (baseline.py); report files + the run's summary page.
The GitHub token never reaches Python: the .js steps read and write GitHub.
"""
import json
import os
import re
import sys

import baseline
import config
import pipeline
from llm_review import sym_hash
from review import skip_reason


def review_state(pr_files: dict, symbols: list[dict], llm_state: dict) -> dict:
    """review-state.json for post-inline.js. It replies "looks addressed" on an old bot thread
    only when this run was complete, the symbol was reviewed (or left the PR), its code changed
    and the finding is gone. Paths are GitHub's own; nothing here is rendered."""
    files, renamed = {}, {}
    for f in pr_files["files"]:
        if not f["filename"].endswith(".py"):
            continue
        files[f["filename"]] = ("removed" if f["status"] == "removed"
                                else "unparsed" if skip_reason(f) else "parsed")
        if f.get("previous_filename"):
            renamed[f["previous_filename"]] = f["filename"]
    in_pr = {}
    for s in symbols:
        in_pr.setdefault(s["file"], []).append(sym_hash(s["symbol"]))
    return {**llm_state, "files": files, "renamed": renamed, "in_pr": in_pr}


def _previous_review(p):
    """{fingerprint, sha} of the last complete review, read from the bot's own comment by
    fetch-pr-files.js. Anything not exactly 16 + 40 hex characters is ignored."""
    ok = (isinstance(p, dict) and isinstance(p.get("fingerprint"), str) and isinstance(p.get("sha"), str)
          and re.fullmatch(r"[0-9a-f]{16}", p["fingerprint"]) and re.fullmatch(r"[0-9a-f]{40}", p["sha"]))
    return {"fingerprint": p["fingerprint"], "sha": p["sha"]} if ok else None


def main() -> int:
    with open(os.environ["PR_FILES_JSON"], encoding="utf-8") as fh:
        pr_files = json.load(fh)
    print(config.summary())
    ctx = pipeline.prepare(os.environ.get("GITHUB_WORKSPACE", "."), pr_files["files"],
                           index_dir=os.environ.get("INDEX_DIR"))
    report = {}
    md, inline = pipeline.run(ctx, os.environ["HEAD_SHA"], os.environ["PR_NUMBER"],
                              previous=pr_files.get("previous_findings"), report=report,
                              previous_review=_previous_review(pr_files.get("previous_review")))
    if md is None:  # nothing reviewable changed: post-review.js only rewrites the footer (M8)
        md_or_skip = {"review-skip.json": json.dumps({"since": report["unchanged_since"], "now": os.environ["HEAD_SHA"]})}
    else:
        md_or_skip = {"review.md": md}
    outputs = {**md_or_skip, "review-inline.json": json.dumps(inline),
               "review-state.json": json.dumps(review_state(pr_files, ctx["symbols"],
                                                            report.get("state") or {"complete": False}))}
    for name, text in outputs.items():
        with open(name, "w", encoding="utf-8") as fh:
            fh.write(text)
    return 0


def setup() -> int:
    """Writes <BASELINE_DIR>/architecture-baseline.{md,json} and the summary page section."""
    print(config.summary())
    commit = os.environ.get("GITHUB_SHA", "")
    report = baseline.run(os.environ.get("GITHUB_WORKSPACE", "."), index_dir=os.environ.get("INDEX_DIR"))
    out = os.environ.get("BASELINE_DIR", "architecture-baseline")
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "architecture-baseline.md"), "w", encoding="utf-8") as fh:
        fh.write(baseline.render_md(report, commit))
    with open(os.path.join(out, "architecture-baseline.json"), "w", encoding="utf-8") as fh:
        json.dump({"commit": commit, **report}, fh, indent=1)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(baseline.render_summary(report, commit, "architecture-baseline"))
    print(f"[setup] {len(report['findings'])} finding(s), {len(report['violations'])} rule break(s), "
          f"{len(report['cycles'])} cycle(s); report in {out}/")
    return 0


if __name__ == "__main__":
    sys.exit(setup() if sys.argv[1:] == ["setup"] else main())
