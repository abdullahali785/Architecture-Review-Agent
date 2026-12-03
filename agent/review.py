"""Changed top-level Python symbols (M1): parse each changed .py file, intersect its
functions/classes with the diff's lines, and render the "Changed symbols" section.
Orchestration lives in pipeline.py; GitHub I/O in action.py.
"""
import json
import re

import tree_sitter_python as tspython
from tree_sitter import Language, Parser, Query, QueryCursor

from structure import safe_path

PY_LANGUAGE = Language(tspython.language())
PARSER = Parser(PY_LANGUAGE)

# Each pattern is anchored under (module ...), and a child pattern in a
# tree-sitter query matches only an IMMEDIATE child. So these match top-level
# definitions only; a def nested inside a function/class body is a child of a
# `block`, not of `module`, and never matches.
SYMBOL_QUERY = Query(
    PY_LANGUAGE,
    """
    ; 1. Plain top-level function: `def foo(...):`
    (module (function_definition name: (identifier) @name) @function)

    ; 2. Plain top-level class: `class Foo:`
    (module (class_definition name: (identifier) @name) @class)

    ; 3. Decorated top-level function: `@x` + `def foo`. tree-sitter wraps it
    ;    in decorated_definition, so pattern 1 misses it. Capturing the wrapper
    ;    makes the span start at the first decorator line.
    (module (decorated_definition
              definition: (function_definition name: (identifier) @name)) @function)

    ; 4. Decorated top-level class: same idea, e.g. `@dataclass class Foo:`
    (module (decorated_definition
              definition: (class_definition name: (identifier) @name)) @class)
    """,
)

HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def extract_symbols(source: str) -> list[dict]:
    """Top-level functions/classes with 1-based inclusive line spans."""
    tree = PARSER.parse(source.encode("utf-8"))
    symbols = []
    for _pattern_idx, caps in QueryCursor(SYMBOL_QUERY).matches(tree.root_node):
        kind = "function" if "function" in caps else "class"
        node = caps[kind][0]
        symbols.append({
            "symbol": caps["name"][0].text.decode("utf-8"),
            "type": kind,
            "start": node.start_point[0] + 1,  # tree-sitter rows are 0-based
            "end": node.end_point[0] + 1,
        })
    return sorted(symbols, key=lambda s: s["start"])


def parse_patch(patch: str) -> tuple[set[int], list[tuple[int, int]]]:
    """Walk a unified-diff patch (GitHub's `patch` field).

    The @@ header gives the new-side start line; walking the hunk body tells us
    exactly which new-side lines are '+' lines. We don't use the header's range
    directly because it includes ~3 lines of unchanged context on each side,
    which would wrongly tag neighbouring untouched functions as modified.

    Returns:
      added   - new-side line numbers that are '+' lines
      deletes - (line_before, line_after) new-side neighbours of each '-' run
    """
    added: set[int] = set()
    deletes: list[tuple[int, int]] = []
    new_line = None
    in_delete_run = False
    for raw in patch.splitlines():
        m = HUNK_RE.match(raw)
        if m:
            new_line = int(m.group(1))
            in_delete_run = False
            continue
        if new_line is None or raw.startswith("\\"):  # "\ No newline at end of file"
            continue
        if raw.startswith("+"):
            added.add(new_line)
            new_line += 1
            in_delete_run = False
        elif raw.startswith("-"):
            if not in_delete_run:
                deletes.append((new_line - 1, new_line))
                in_delete_run = True
        else:  # context line
            new_line += 1
            in_delete_run = False
    return added, deletes


def classify(sym: dict, added: set[int], deletes: list[tuple[int, int]]) -> str | None:
    span = range(sym["start"], sym["end"] + 1)
    touched = [ln for ln in span if ln in added]
    if touched and len(touched) == len(span):
        return "added"       # every line of the symbol is new
    # A deletion counts only when it sits strictly inside the span (both
    # neighbours inside). Avoids blaming a neighbour when a whole function
    # between two others is removed.
    inner_delete = any(b in span and a in span for b, a in deletes)
    if touched or inner_delete:
        return "modified"
    return None              # no overlap -> untouched, skip


def skip_reason(f: dict) -> str | None:
    """Why a .py file's symbols can't be listed, or None if they can. One place, used by
    analyze() and action.review_state()."""
    if f["status"] == "removed":
        return "file removed (symbols not listed)"
    if f.get("content") is None:
        return "no content fetched, skipped"
    if not f.get("patch"):
        return "no patch from GitHub (binary/too large/rename-only), skipped"
    return None


def analyze(pr_files: dict) -> tuple[list[dict], list[str]]:
    results, notes = [], []
    for f in pr_files["files"]:
        path = f["filename"]
        if not path.endswith(".py"):
            continue
        shown = safe_path(path)  # CHANGED (M7): PR-author text, cleaned before it reaches the comment
        why = skip_reason(f)
        if why:
            notes.append(f"`{shown}`: {why}")
            continue

        added, deletes = parse_patch(f["patch"])
        for sym in extract_symbols(f["content"]):
            kind = classify(sym, added, deletes)
            if kind:
                results.append({
                    "file": path,
                    "symbol": sym["symbol"],
                    "type": sym["type"],
                    "change_kind": kind,
                    "lines": [sym["start"], sym["end"]],
                })
    return results, notes


def render(results: list[dict], notes: list[str], head_sha: str, pr_number: str) -> str:
    out = [f"<details><summary>Changed symbols ({len(results)}) · PR #{pr_number} @ "
           f"<code>{head_sha[:7]}</code></summary>", ""]
    
    if results:
        out += ["| File | Symbol | Type | Change | Lines |",
                "|---|---|---|---|---|"]
        for r in results:
            out.append(f"| `{safe_path(r['file'])}` | `{r['symbol']}` | {r['type']} | "
                       f"**{r['change_kind']}** | {r['lines'][0]}–{r['lines'][1]} |")
            
    else:
        out.append("_No top-level Python functions/classes changed._")

    if notes:
        out += ["", "**Notes**", *[f"- {n}" for n in notes]]
    shown = [{**r, "file": safe_path(r["file"])} for r in results]  # CHANGED (M7): ``` in a filename can't close the block
    out += ["", "```json", json.dumps(shown, indent=2), "```", "", "</details>", ""]

    return "\n".join(out)
