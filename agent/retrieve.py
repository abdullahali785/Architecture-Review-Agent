"""M5 step 2: for each changed symbol, find existing code on main that resembles it.

The index (built from main by index-main.yml, restored read-only here) holds one
vector per function, method and class summary. Each changed symbol is embedded
exactly the way the index was (same contextual header), and its nearest
neighbours become context for the LLM: "this duplicates X", "this bypasses X".

Repo view (same idea as structure.py): main's index, reconciled against the base
checkout, with every file the PR touches replaced by its head version (from
pr-files.json, embedded in memory). Nothing is ever written back to the index.

Trust:
- The index stores no code. Main-side text is re-read from the checkout, its
  sha256 compared with the index, and line ranges re-parsed from those exact
  bytes, so a stale or tampered cache can only skew ranking.
- All retrieved text is repo text, i.e. UNTRUSTED. llm_review wraps it in
  nonce-tagged blocks; only our own ids/paths go in trusted metadata.
- Parse-only: never imports or executes repo code. Never downloads the model.
"""
import hashlib
import os
import re
import time

import numpy as np

from codeindex import (EMBED_LINES, MAX_FILE_BYTES, FastEmbedder, chunk_source, embed_text,
                       is_test_path, load_index, read_py, reconcile, search)
from structure import safe_label, safe_path, safe_name

# ---- Limits / tuning ---------------------------------------------------------
K = 3                       # neighbours kept per changed symbol
MARGIN = 0.10               # keep hits within MARGIN of that symbol's best hit ...
FLOOR = 0.70                # ... and never below this cosine. MiniLM on the shop fixture: true
                            # matches 0.76-0.85, look-alike one-liners up to ~0.74, most noise < 0.70
MAX_NEW_CHUNKS = 1000       # main-side re-embed cap per PR run. Measured: Django cold build
                            # 36,226 chunks in 1028 s (~35 chunks/s, 8-core Mac); a 2-4 core
                            # runner is slower, so 1000 chunks is roughly 30-60 s
MAX_PR_CHUNKS = 400         # chunks of PR-touched files embedded per run
MAX_REFS = 12               # context blocks sent to the model
MAX_REF_CHARS = 24_000      # total context text sent
MAX_REF_LINES = 60          # per block, before truncation
# NEW (M7): same-file code, compared WITHOUT the "# file/# symbol" header (it makes everything
# in one file look alike). Measured Nov 21: copies 0.82-0.95, unrelated 0.27-0.79. The top
# SAME_FILE_K above the floor go to the AI, which judges; callers/callees need NEIGHBOUR_KEEP.
SAME_FILE_FLOOR = 0.70
SAME_FILE_K = 2
NEIGHBOUR_KEEP = 0.85
MAX_SAME_FILE = 400        # header-less embeddings per PR run
OUTLINE_LINES = 30         # file summary sent with same-file context


# ---- Changed methods (M7) ------------------------------------------------------
_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def _diff_lines(patch):
    """(added new-side lines, (before, after) neighbours of each '-' run), like review.parse_patch."""
    added, deletes, new_line, in_del = set(), [], None, False
    for raw in (patch or "").splitlines():
        m = _HUNK.match(raw)
        if m:
            new_line, in_del = int(m.group(1)), False
        elif new_line is None or raw.startswith("\\"):
            continue
        elif raw.startswith("+"):
            added.add(new_line); new_line += 1; in_del = False
        elif raw.startswith("-"):
            if not in_del:
                deletes.append((new_line - 1, new_line)); in_del = True
        else:
            new_line += 1; in_del = False
    return added, deletes


def _touched(chunk, diff):
    """Did the PR change lines inside this chunk? (Same rule as review.classify.)"""
    if not diff:
        return False
    added, deletes = diff
    span = range(chunk["start"], chunk["end"] + 1)
    return any(ln in added for ln in span) or any(b in span and a in span for b, a in deletes)


def _no_header(chunk, lines):
    """The chunk's code without the "# file / # symbol" header."""
    return "\n".join(lines[chunk["start"] - 1:min(chunk["end"], chunk["start"] - 1 + EMBED_LINES)])


def _ensure_nh(nh, path, chunks, lines, embed, budget):
    """Header-less vectors for every function/method in `path`, embedded once per file and
    capped by MAX_SAME_FILE per run. False if the budget can't cover this file."""
    if path in nh:
        return True
    if budget[0] < len(chunks):
        print(f"[retrieve] same-file budget used up; {safe_path(path)} not compared within itself")
        return False
    budget[0] -= len(chunks)
    vecs = embed([_no_header(c, lines) for c in chunks])
    nh[path] = {c["qualname"]: v for c, v in zip(chunks, vecs)}
    return True


def _neighbours(structure, path, symbol):
    """{(file, qualname)} the changed symbol calls or is called by, per structure.py
    (import-aware; calls through self/instances aren't resolved)."""
    st = next((x for x in (structure or {}).get("symbols", [])
               if x["file"] == path and x["symbol"] == symbol), None)
    out = set()
    if not st:
        return out
    for lab in st.get("fan_out", []):
        lab = lab.replace(" (external)", "")
        if lab.endswith(" (same module)"):
            out.add((path, lab[:-len(" (same module)")]))
        elif "." in lab:
            mod, name = lab.rsplit(".", 1)
            out.add((mod.replace(".", "/") + ".py", name))
    for c in st.get("callers", []):
        if c.get("enclosing") and c["enclosing"] != "<module>":
            out.add((c["file"], c["enclosing"]))
            out.add((c["file"], c["enclosing"].split(".")[0]))
    return out


def _outline(path, chunks, lines):
    """Brief summary of a file, built from its own text (no LLM): the module docstring's first
    line, then each function/class signature with its docstring's first line."""
    import ast
    try:
        doc = (ast.get_docstring(ast.parse("\n".join(lines))) or "").strip().splitlines()
    except (SyntaxError, ValueError):
        doc = []
    out = [f"# {path}" + (f": {doc[0][:120]}" if doc else "")]
    for c in chunks:
        line = ("    " if c["kind"] == "method" else "") + c["sig"]
        if c.get("doc"):
            line += f"  # {c['doc'][:80]}"
        out.append(line)
    if len(out) > OUTLINE_LINES:
        out = out[:OUTLINE_LINES] + [f"# ... {len(out) - OUTLINE_LINES} more"]
    return "\n".join(out)


def _unavailable(reason, t0, **stats):
    print(f"[retrieve] index unavailable: {reason}")
    return {"status": "unavailable", "reason": reason, "hits": [],
            "stats": {"seconds": round(time.monotonic() - t0, 2), **stats}}


def retrieve(repo_root, index_dir, pr_files, results, embed=None, structure=None, whole_repo=False):
    """pr_files: [{filename, status, content?, previous_filename?}]; results: M1 symbols.
    Returns a dict; status "ok" or "unavailable" (never raises for a missing index).
    whole_repo (setup run): every symbol is a query, so other queried symbols stay candidates.
    In a PR review they are skipped (already in the prompt); in setup that would skip everything."""
    t0 = time.monotonic()
    if not index_dir:
        return _unavailable("INDEX_DIR not set", t0)
    prev = load_index(index_dir)
    if prev is None:
        why = "no index restored" if not os.path.isdir(index_dir) else "index unreadable or wrong schema"
        return _unavailable(why, t0)
    if embed is None:
        try:
            embed = FastEmbedder(offline=True)  # cached model only; a miss skips retrieval
        except Exception as e:
            return _unavailable(f"embedding model not cached ({type(e).__name__})", t0)

    # 1. main, as the base checkout has it (only files changed since the index's SHA are re-embedded)
    files, vecs, st = reconcile(repo_root, prev, embed, embed.name, max_new_chunks=MAX_NEW_CHUNKS)

    # 2. overlay: drop main's version of every file the PR touches, chunk the head versions
    touched, overlay, diff_lines = set(), {}, {}
    for f in pr_files:
        fn = f.get("filename", "")
        if not fn.endswith(".py"):
            continue
        touched.add(fn)
        if f.get("previous_filename"):
            touched.add(f["previous_filename"])
        content = f.get("content")
        if f.get("status") == "removed" or not isinstance(content, str) or is_test_path(fn):
            continue           # test files are never searched or queried, so never embedded (M8)
        src = content.encode("utf-8")
        if len(src) <= MAX_FILE_BYTES:
            overlay[fn] = (chunk_source(src), content.splitlines())
            diff_lines[fn] = _diff_lines(f.get("patch"))  # NEW (M7): which methods changed
    main_files = {p: rec for p, rec in files.items() if p not in touched}

    # Changed symbols = queries. Their own chunks (and a changed class's methods) are
    # never results: they are already in the prompt as S blocks.
    changed = {(r["file"], r["symbol"]) for r in results}
    queries = [r for r in results if r["file"] in overlay]  # test files never reach the overlay

    def is_changed(path, ch):
        return (path, ch["qualname"].split(".")[0]) in changed

    # Embed query chunks first so the cap can only cut corpus chunks, never queries.
    todo = sorted(((p, c) for p, (chunks, _) in overlay.items() for c in chunks),
                  key=lambda pc: not is_changed(*pc))[:MAX_PR_CHUNKS]
    ofiles = {}
    for row, (p, c) in enumerate(todo):
        c["row"] = row
        ofiles.setdefault(p, {"chunks": []})["chunks"].append(c)
    ovecs = embed([embed_text(p, c, overlay[p][1]) for p, c in todo])

    # 3. search per changed symbol: main (minus touched files) + unchanged code in other PR files
    hits, same_budget, nh, outlines = [], [MAX_SAME_FILE], {}, {}
    for r in queries:
        q = next((c for c in ofiles.get(r["file"], {}).get("chunks", [])
                  if c["qualname"] == r["symbol"] and c["kind"] in ("function", "class")), None)
        if q is None:
            continue
        qvec = ovecs[q["row"]]
        # Other files only here: the shared "# file:" header would inflate same-file similarity.
        # Same-file code is handled below, without the header (M7).
        skip = lambda path, ch, own=r["file"]: path == own or (not whole_repo and is_changed(path, ch))
        # NEW (M7): a changed class is also searched by each of its changed methods (a class
        # summary can't match a copied method body). Same scoring as above for other files.
        meths, changed_m = [], []
        if q["kind"] == "class":
            meths = [c for c in ofiles[r["file"]]["chunks"]
                     if c["kind"] == "method" and c["qualname"].startswith(r["symbol"] + ".")]
            changed_m = [c for c in meths if _touched(c, diff_lines.get(r["file"]))]
        best = {}
        nb = _neighbours(structure, r["file"], r["symbol"])  # NEW (M7): callers / callees
        for v in [qvec] + [ovecs[m["row"]] for m in changed_m]:
            for src, (fs, vs) in (("main", (main_files, vecs)), ("pr", (ofiles, ovecs))):
                for s, p, c in search(fs, vs, v, k=K * 3, exclude=skip):  # room for dropped neighbours
                    if s > best.get((p, c["qualname"]), (-1,))[0]:
                        best[(p, c["qualname"])] = (s, p, c, src)
        cand = sorted(best.values(), key=lambda x: -x[0])
        # NEW (M7): a function the changed one calls, or that calls it, looks similar because they
        # share names; structure already reports it. Dropped unless it is near-identical (eval
        # Nov 17: neighbours 0.72-0.77, real copies higher). Before the margin cut, so a dropped
        # caller can't push a real match below it.
        is_nb = lambda p, c: (p, c["qualname"]) in nb or (p, c["qualname"].split(".")[0]) in nb
        dropped_nb = [x for x in cand if is_nb(x[1], x[2]) and x[0] < NEIGHBOUR_KEEP]
        cand = [x for x in cand if x not in dropped_nb]
        cut = max(FLOOR, cand[0][0] - MARGIN) if cand else 1.0
        hit = lambda s, p, c, src: {"score": round(s, 3), "path": p, "qualname": c["qualname"], "kind": c["kind"],
                                    "start": c["start"], "end": c["end"], "source": src,
                                    "sha256": main_files[p]["sha256"] if src == "main" else None}
        kept = [hit(*x) for x in cand[:K] if x[0] >= cut]

        # NEW (M7): same-file code (see SAME_FILE_FLOOR). Query: the changed function, or a
        # changed class's changed methods. Candidates: the file's other functions and methods,
        # minus other changed symbols (their code is already in the prompt), unless whole_repo.
        qs = [q] if q["kind"] == "function" else changed_m
        fchunks = [c for c in overlay[r["file"]][0] if c["kind"] in ("function", "method")]
        cands = [c for c in fchunks if c not in qs and
                 not (not whole_repo and is_changed(r["file"], c) and c["qualname"].split(".")[0] != r["symbol"])]
        same, same_best = [], None
        if qs and cands and _ensure_nh(nh, r["file"], fchunks, overlay[r["file"]][1], embed, same_budget):
            for c in cands:
                sc = max(float(nh[r["file"]][q2["qualname"]] @ nh[r["file"]][c["qualname"]]) for q2 in qs)
                same_best = sc if same_best is None else max(same_best, sc)
                is_nb = (r["file"], c["qualname"]) in nb or (r["file"], c["qualname"].split(".")[0]) in nb
                if sc >= (NEIGHBOUR_KEEP if is_nb else SAME_FILE_FLOOR):
                    same.append((sc, r["file"], c, "pr"))
        same_hits = [{**hit(*x), "same_file": True} for x in sorted(same, key=lambda x: -x[0])[:SAME_FILE_K]]
        if same_hits:
            outlines.setdefault(r["file"], _outline(r["file"], overlay[r["file"]][0], overlay[r["file"]][1]))
        kept = sorted(kept + same_hits, key=lambda h: -h["score"])
        scores = ([cand[0][0]] if cand else []) + [h["score"] for h in kept]
        hits.append({"file": r["file"], "symbol": r["symbol"], "hits": kept,
                     "best": round(max(scores), 3) if scores else None,
                     "same_best": round(same_best, 3) if same_best is not None else None,
                     "neighbours_dropped": [(p, c["qualname"]) for sc, p, c, _src in dropped_nb
                                            if sc >= FLOOR]})  # NEW (M7): for the log

    stats = {"main_sha": prev[0].get("main_sha", "unknown"), "reused": st["reused"],
             "embedded_files": st["embedded_files"], "embedded_chunks": st["embedded_chunks"],
             "dropped": st["dropped"], "removed": st["removed"], "partial": st["partial"],
             "index_complete": prev[0].get("complete", True),  # M8: first build still running in parts
             "chunks": len(vecs), "pr_files": len(overlay), "pr_chunks": len(todo),
             "queries": len(hits), "seconds": round(time.monotonic() - t0, 2)}
    ctx = {"status": "ok", "stats": stats, "hits": hits, "root": repo_root,
           "pr_lines": {p: lines for p, (_, lines) in overlay.items()},
           "outlines": outlines}  # NEW (M7): file summaries for files with same-file context
    log_summary(ctx)
    return ctx


def log_summary(ctx):
    s = ctx["stats"]
    print(f"[retrieve] index main_sha={s['main_sha'][:12]} chunks={s['chunks']} reused_files={s['reused']} "
          f"re-embedded_files={s['embedded_files']} ({s['embedded_chunks']} chunks) dropped={s['dropped']} "
          f"removed={s['removed']} partial={s['partial']}; pr_files={s['pr_files']} pr_chunks={s['pr_chunks']}; "
          f"{s['seconds']}s")
    for h in ctx["hits"]:
        got = ", ".join(f"{safe_path(x['path'])}::{safe_label(x['qualname'])} {x['score']:.2f}" for x in h["hits"])
        near = (f"; same-file best {h['same_best']:.2f}" if h.get("same_best") is not None
                and not any(x.get("same_file") for x in h["hits"]) else "")  # NEW (M7): near misses
        nbd = h.get("neighbours_dropped") or []
        nbs = (f"; dropped caller/callee {', '.join(f'{safe_path(p)}::{safe_label(q)}' for p, q in nbd[:3])}"
               if nbd else "")
        print(f"[retrieve] {safe_path(h['file'])}::{safe_name(h['symbol'])} -> {got or 'none above cutoff'}"
              f" (best {h['best']}{near}{nbs})")


# ---- Selecting and reading context for the prompt ----------------------------
def _read_main(root, h):
    """(fresh chunk, its file's lines, fresh method sigs) from the checkout, or None.
    Line numbers come from re-parsing the bytes just read, never from the cache."""
    full = os.path.join(root, h["path"])
    if os.path.islink(full) or not os.path.realpath(full).startswith(os.path.realpath(root) + os.sep):
        return None
    src = read_py(full)
    if src is None:
        return None
    if hashlib.sha256(src).hexdigest() != h["sha256"]:
        # The vector that ranked this chunk describes other bytes: its score means nothing.
        print(f"[retrieve] {safe_path(h['path'])} changed since it was indexed; dropped")
        return None
    chunks = chunk_source(src)
    return chunks, src.decode("utf-8", "replace").splitlines()


def _block_text(chunks, lines, qualname):
    ch = next((c for c in chunks if c["qualname"] == qualname), None)
    if ch is None:
        return None
    if ch["kind"] == "class":
        # Summary, not the whole class: its methods are separate chunks and may be sent too.
        body = [ch["sig"] + ":"] + ([f'    """{ch["doc"]}"""'] if ch["doc"] else [])
        body += [f"    {c['sig']}: ..." for c in chunks
                 if c["kind"] == "method" and c["qualname"].startswith(qualname + ".")]
        return ch, "\n".join(body)
    seg = lines[ch["start"] - 1:ch["end"]]
    if len(seg) > MAX_REF_LINES:
        seg = seg[:MAX_REF_LINES] + [f"# ... [{len(seg) - MAX_REF_LINES} more lines truncated by reviewer]"]
    return ch, "\n".join(seg)


def select_context(ctx, chosen):
    """Context blocks for the symbols llm_review is sending (each has an "id").
    Round-robin by rank, so every symbol gets its best hit before any gets a 2nd
    (strongest first within a round); a chunk retrieved for several symbols is
    sent once, tagged with all of them. Records what was sent in ctx["sent"]."""
    if not ctx or ctx.get("status") != "ok":
        return []
    by_key = {(h["file"], h["symbol"]): h["hits"] for h in ctx["hits"]}
    lists = [(c["id"], by_key.get((c["file"], c["symbol"]), [])) for c in chosen]
    refs, seen, budget, files = [], {}, MAX_REF_CHARS, {}
    for rank in range(K):
        for sid, h in sorted(((sid, hl[rank]) for sid, hl in lists if rank < len(hl)),
                             key=lambda x: -x[1]["score"]):
            key = (h["path"], h["qualname"])
            if key in seen:
                if seen[key] and sid not in seen[key]["for"]:
                    seen[key]["for"].append(sid)
                continue
            if len(refs) >= MAX_REFS:
                continue
            if h["path"] not in files:
                files[h["path"]] = (_read_main(ctx["root"], h) if h["source"] == "main" else
                                    (chunk_source("\n".join(ctx["pr_lines"][h["path"]]).encode()),
                                     ctx["pr_lines"][h["path"]]))
            got = files[h["path"]] and _block_text(*files[h["path"]], h["qualname"])
            if not got or len(got[1]) > budget:
                seen[key] = None
                continue
            ch, text = got
            budget -= len(text)
            ref = {"id": f"R{len(refs) + 1}", "path": h["path"], "qualname": h["qualname"],
                   "start": ch["start"], "end": ch["end"], "score": h["score"],
                   "source": h["source"], "text": text, "for": [sid],
                   "same_file": bool(h.get("same_file"))}  # NEW (M7)
            refs.append(ref)
            seen[key] = ref
    ctx["sent"] = {(r["path"], r["qualname"]): r["id"] for r in refs}
    print(f"[retrieve] context sent: {len(refs)} block(s), {sum(len(r['text']) for r in refs)} chars")
    return refs


# ---- Comment section ---------------------------------------------------------
def render_md(ctx):
    """Collapsed "Retrieved context" section. Deterministic, model-independent."""
    if not ctx:
        return ""
    e = lambda s: s.replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")
    out = ["", "<details><summary>Retrieved context</summary>", ""]
    if ctx["status"] != "ok":
        out += [f"_Index unavailable ({e(ctx['reason'])}); reviewed without retrieved context._", "", "</details>"]
        return "\n".join(out)
    s, sent = ctx["stats"], ctx.get("sent", {})
    rows, empty = [], 0
    for h in ctx["hits"]:
        if not h["hits"]:
            empty += 1
            continue
        got = "<br>".join(
            f"{sent.get((x['path'], x['qualname']), '·')} `{e(safe_path(x['path']))}:{x['start']}-{x['end']}` "
            f"`{e(safe_label(x['qualname']))}` ({x['score']:.2f})"
            + (" _(same file)_" if x.get("same_file") else " _(PR)_" if x["source"] == "pr" else "")
            for x in h["hits"])
        rows.append(f"| `{e(safe_name(h['symbol']))}` `{e(safe_path(h['file']))}` | {got} |")
    if rows:
        out += ["| changed symbol | similar existing code (cosine) |", "|---|---|", *rows, ""]
    if empty or not rows:
        out += [f"_{empty} changed symbol(s): nothing similar above the cutoff ({FLOOR})._", ""]
    status = (f"index of main `{e(s['main_sha'][:7])}`: {s['reused']} files reused, "
              f"{s['embedded_files']} re-embedded, {s['dropped']} over the re-embed cap"
              + ("; partial (file limit)" if s["partial"] else "")
              + ("; **the index of main is still being built**, so similar-code search covers part of the repo"
                 if not s.get("index_complete", True) else "")
              + f"; {s['seconds']}s. R ids were sent to the model; · = shown here only.")
    out += [f"<sub>{status}</sub>", "", "</details>"]
    return "\n".join(out)
