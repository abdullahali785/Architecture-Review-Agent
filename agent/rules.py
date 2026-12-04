"""M6: repo-declared architecture rules, checked deterministically.

Rules file: .architecture-review.yml at the repo root (v1.0.0's .pr-review.yml still works), e.g.

    layers:            # top to bottom; a layer may import only layers below it
      - shop.api
      - shop.orders
      - shop.db
    forbidden:
      - from: shop.api
        import: sqlite3
        why: "API code must go through OrderRepository"

Trust:
- Rules are read from the BASE checkout (main), never from the PR, so a PR can't
  loosen the rules it is checked against. yaml.safe_load only: plain data, no objects.
- Imports come from structure.py's parser: parse-only, never executes repo code.
- Module names, paths and `why` text are repo text: restricted charset + length
  before they reach the comment or the prompt.

Only violations this PR introduces are reported (PR view minus main), so old
problems on main are never blamed on the PR.
"""
import os
import re
import time

import yaml

from structure import _dotted_chain, module_name, repo_views, safe_label, safe_path

CONFIG = ".architecture-review.yml"
OLD_CONFIG = ".pr-review.yml"  # the v1.0.0 name: still read when CONFIG is absent
MAX_CONFIG_BYTES = 20_000
MAX_LAYERS = 50
MAX_FORBIDDEN = 100
MAX_WHY = 120
MAX_AFFECTED = 300          # unchanged files re-checked because they import through a changed file
MAX_SHOWN = 20              # violations listed in the comment and the prompt
PROMPT_CHAR_CAP = 3000

_MOD = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$")
_WHY_DROP = re.compile(r"[^A-Za-z0-9 .,;:'()_/-]")


# ---------------------------------------------------------------- config
def _clean_why(s):
    s = _WHY_DROP.sub("", " ".join(str(s).split()))
    s = s if len(s) <= MAX_WHY else s[:MAX_WHY - 1] + "…"
    # zero-width space stops GitHub auto-linking URLs (same trick as llm_review._md_safe)
    return s.replace("://", ":​//").replace("www.", "www​.")


def config_name(repo_root):
    """The rules file this repo uses: CONFIG, or the v1.0.0 name when only that one exists."""
    if not os.path.lexists(os.path.join(repo_root, CONFIG)) and os.path.lexists(os.path.join(repo_root, OLD_CONFIG)):
        return OLD_CONFIG
    return CONFIG


def load_rules(repo_root):
    """(rules, notes). rules is None when there is no usable config.
    notes are short, safe strings for the comment (problems with the file)."""
    name = config_name(repo_root)
    path = os.path.join(repo_root, name)
    if not os.path.exists(path):
        return None, []
    if os.path.islink(path) or not os.path.isfile(path):
        return None, [f"{name} is not a regular file; rules not checked"]
    if os.path.getsize(path) > MAX_CONFIG_BYTES:
        return None, [f"{name} is larger than {MAX_CONFIG_BYTES // 1000} KB; rules not checked"]
    try:
        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
    except (yaml.YAMLError, UnicodeDecodeError):
        return None, [f"{name} is not valid YAML; rules not checked"]
    if not isinstance(data, dict):
        return None, [f"{name} must be a mapping with `layers` and/or `forbidden`; rules not checked"]

    notes = []
    unknown = sorted(str(k) for k in data if k not in ("layers", "forbidden"))
    if unknown:
        notes.append("unknown keys ignored: " + ", ".join(safe_label(k) for k in unknown[:5]))

    layers = []
    raw = data.get("layers") or []
    if not isinstance(raw, list):
        notes.append("`layers` must be a list; ignored")
        raw = []
    for i, x in enumerate(raw[:MAX_LAYERS]):
        if isinstance(x, str) and _MOD.match(x) and x not in layers:
            layers.append(x)
        else:
            notes.append(f"layers[{i}] is not a module name; skipped")
    if len(raw) > MAX_LAYERS:
        notes.append(f"only the first {MAX_LAYERS} layers are used")

    forbidden = []
    raw = data.get("forbidden") or []
    if not isinstance(raw, list):
        notes.append("`forbidden` must be a list; ignored")
        raw = []
    for i, r in enumerate(raw[:MAX_FORBIDDEN]):
        ok = (isinstance(r, dict) and isinstance(r.get("from"), str) and _MOD.match(r["from"])
              and isinstance(r.get("import"), str) and _MOD.match(r["import"]))
        if ok:
            forbidden.append({"from": r["from"], "import": r["import"],
                              "why": _clean_why(r["why"]) if r.get("why") else ""})
        else:
            notes.append(f"forbidden[{i}] needs `from` and `import` module names; skipped")
    if len(raw) > MAX_FORBIDDEN:
        notes.append(f"only the first {MAX_FORBIDDEN} forbidden rules are used")

    if not layers and not forbidden:
        return None, notes + [f"{name} has no usable rules"]
    return {"layers": layers, "forbidden": forbidden}, notes


# ---------------------------------------------------------------- matching
def _under(mod, prefix):
    """`shop.api` covers `shop.api` and `shop.api.routes`, not `shop.apix`."""
    return mod == prefix or mod.startswith(prefix + ".")


def _mod(path):
    m = module_name(path)
    return m[4:] if m.startswith("src.") else m   # src/ layout: rules name the package


def _layer(mod, layers):
    """Index of the most specific layer containing mod (0 = top), or None."""
    best = None
    for i, pre in enumerate(layers):
        if _under(mod, pre) and (best is None or len(pre) > len(layers[best])):
            best = i
    return best


def _imported(imp):
    """Dotted name of what an import pulls in: the internal module it resolved to,
    else the external name as written."""
    if imp["target"]:
        return _mod(imp["target"])
    name = imp["name"]
    return name[:-2] if name.endswith(".*") else name


MAX_HOPS = 3                # re-export forwards followed (same limit as structure.resolve_symbol)


def _home(repo, path, name, hops=0):
    """Where `name`, imported from the module at `path`, really comes from, following
    re-exports (`from shop.orders import checkout` in shop/__init__.py; `import *` too).
    Returns a dotted module name (internal or external), or None if it can't be followed
    (unknown name, or more than MAX_HOPS forwards). Parse-only: never runs repo code."""
    fi = repo.info.get(path) if repo else None
    if fi is None:
        return None
    if name in fi.defs:
        return _mod(path)
    if hops >= MAX_HOPS:
        return None
    b = fi.bindings.get(name)
    if b and b[0] == "sym":
        return _home(repo, b[1], b[2], hops + 1)
    if b and b[0] == "mod" and b[1]:
        return _mod(b[1])
    if b and b[0] == "ext":
        return b[1]                         # e.g. `from sqlite3 import connect` -> "sqlite3.connect"
    for sp in fi.stars:
        r = _home(repo, sp, name, hops + 1)
        if r:
            return r
    return None


def _attr_homes(fi, repo):
    """{id(import): [real homes]} for names reached through a module binding by attribute:
    `import shop` + `shop.checkout()`, `from shop import helpers` + `helpers.connect()`,
    `import shop.orders` + `shop.orders.checkout`. Submodules on the way are walked; the
    last name is followed like a from-import (_home). Parse-only."""
    by_local = {}
    for imp in fi.imports:
        loc = imp.get("local")
        if not loc or not imp["target"] or imp.get("sym"):
            continue
        by_local.setdefault(loc, imp)
        if "." in loc:                      # `import a.b.c` also binds `a` and `a.b`
            parts = loc.split(".")
            for i in range(1, len(parts)):
                by_local.setdefault(".".join(parts[:i]), imp)
    out = {}
    if not by_local or repo is None:
        return out
    stack = [fi.tree.root_node]
    while stack:
        node = stack.pop()
        if node.type == "attribute":
            par = node.parent
            if par is not None and par.type == "attribute" and par.child_by_field_name("object") == node:
                stack.extend(node.named_children)
                continue                    # only the outermost link of a chain
            chain = _dotted_chain(node)
            if chain:
                for k in range(len(chain) - 1, 0, -1):
                    key = ".".join(chain[:k])
                    b = fi.bindings.get(key)
                    if key in by_local and b and b[0] == "mod" and b[1]:
                        home = _walk_attrs(repo, b[1], chain[k:])
                        if home:
                            out.setdefault(id(by_local[key]), []).append(home)
                        break
        stack.extend(node.named_children)
    return out


def _walk_attrs(repo, path, parts):
    cur, home = path, None
    for part in parts:
        sub = repo.modules.get(f"{module_name(cur)}.{part}")
        if sub:
            cur, home = sub, _mod(sub)      # a submodule: keep walking
            continue
        return _home(repo, cur, part) or home
    return home


def _file_violations(fi, rules, repo=None):
    """{key: violation} for one parsed file. key excludes the line number so the
    same import on main and in the PR compares equal. With `repo`, a name imported
    through a re-export is also checked against where it really lives (M7)."""
    src = _mod(fi.path)
    layers, out = rules["layers"], {}
    attrs = _attr_homes(fi, repo)
    for imp in fi.imports:
        if imp.get("typing"):
            continue                       # type-only import: never runs
        written = _imported(imp)
        real = [_home(repo, imp["target"], imp["sym"])] if imp.get("sym") else []
        real += sorted(set(attrs.get(id(imp), ())))
        # the written module first, then real homes (re-exports, attribute access)
        dsts = [d for d in dict.fromkeys([written] + real) if d and not (_under(d, src) or _under(src, d))]
        found = {}                         # one layer violation per import, one per forbidden rule;
        for dst in dsts:                   # the written module wins over the real home
            ls, ld = _layer(src, layers), _layer(dst, layers)
            if ls is not None and ld is not None and ld < ls:
                found.setdefault("layer", (("layer", layers[ld], dst),
                                 {"kind": "layer", "rule": f"{layers[ls]} may not import {layers[ld]} (a higher layer)",
                                  "why": ""}))
            for n, r in enumerate(rules["forbidden"]):
                if _under(src, r["from"]) and _under(dst, r["import"]):
                    found.setdefault(("forbidden", n), (("forbidden", n, dst),
                                     {"kind": "forbidden", "rule": f"{r['from']} may not import {r['import']}",
                                      "why": r["why"]}))
        for key, v in found.values():
            dst = key[-1]
            via = written if dst != written else None
            out.setdefault(key, {**v, "file": fi.path, "line": imp["line"], "module": src,
                                 "imports": dst, "via": via, "lazy": not imp["runtime"],
                                 "names": _bound_names(fi, imp)})  # NEW (M7): for the repeat filter
    return out


def _bound_names(fi, imp):
    """Local names this file binds to the imported module (e.g. `order_total` for
    `from shop.orders import order_total`, `sqlite3` for `import sqlite3`). A function
    that uses one of them depends on the import that broke the rule."""
    names = set()
    if imp.get("sym"):                      # one name per `from X import name` entry
        return [imp["local"]] if fi.bindings.get(imp["local"]) == ("sym", imp["target"], imp["sym"]) else []
    for local, b in fi.bindings.items():
        if imp["target"] and b[0] in ("mod", "sym") and b[1] == imp["target"]:
            names.add(local)
        elif not imp["target"] and b[0] == "ext" and _under(b[1], _imported(imp)):
            names.add(local.split(".")[0])
    return sorted(names)


# ---------------------------------------------------------------- entry point
def check(repo_root, pr_files, views=None):
    """None if the repo has no rules file (M6 off). Otherwise a dict with status
    "ok" or "error". Never raises for a bad config; callers still wrap it.
    views: structure.repo_views() if the caller already parsed the repo (M8)."""
    t0 = time.monotonic()
    rules, notes = load_rules(repo_root)
    config_in_pr = any({CONFIG, OLD_CONFIG} & {f.get("filename"), f.get("previous_filename")} for f in pr_files)
    if rules is None and not notes:
        return None
    base_ctx = {"config": config_name(repo_root), "notes": notes, "config_in_pr": config_in_pr, "violations": []}
    if rules is None:
        return {"status": "error", **base_ctx}

    # Same repo views as structure.py (shared when the caller passes them).
    views = views or repo_views(repo_root, pr_files)
    limits = set(views["limits"])
    head, base, changed, renamed_from = views["head"], views["base"], views["changed"], views["renamed_from"]

    # Files the PR didn't touch can still gain a violation through one it did (it changes
    # what a re-export points at). Re-check importers of changed files, MAX_HOPS + 1 levels up.
    importers = {}
    for p, fi in head.info.items():
        for imp in fi.imports:
            if imp["target"] and imp["target"] != p:
                importers.setdefault(imp["target"], set()).add(p)
    in_pr = changed & set(head.info)
    affected, frontier = set(), set(in_pr)
    for _ in range(MAX_HOPS + 1):
        frontier = {q for p in frontier for q in importers.get(p, ())} - in_pr - affected
        affected |= frontier
    if len(affected) > MAX_AFFECTED:
        limits.add(f"re-checked {MAX_AFFECTED} of {len(affected)} files importing changed files")
        affected = set(sorted(affected)[:MAX_AFFECTED])

    found = []
    for path in sorted(in_pr | affected):
        now = _file_violations(head.info[path], rules, head)
        old_fi = base.info.get(renamed_from.get(path, path))
        before = _file_violations(old_fi, rules, base) if old_fi else {}
        found += [{**v, "outside_pr": path not in in_pr} for k, v in now.items() if k not in before]
    found.sort(key=lambda v: (v["file"], v["line"]))

    ctx = {"status": "ok", **base_ctx, "violations": found,
           "rules": {"layers": len(rules["layers"]), "forbidden": len(rules["forbidden"])},
           "stats": {"files_checked": len(in_pr), "importers_checked": len(affected),
                     "seconds": round(time.monotonic() - t0, 2)},
           "limits_hit": sorted(limits)}
    log_summary(ctx)
    return ctx


def log_summary(ctx):
    s = ctx["stats"]
    print(f"[rules] {ctx['rules']['layers']} layer(s), {ctx['rules']['forbidden']} forbidden rule(s); "
          f"checked {s['files_checked']} PR file(s) + {s.get('importers_checked', 0)} importer(s) in {s['seconds']}s; "
          f"{len(ctx['violations'])} new violation(s)")
    for v in ctx["violations"]:
        via = f" (via {safe_label(v['via'])})" if v.get("via") else ""
        print(f"[rules]   {safe_path(v['file'])}:{v['line']} imports {safe_label(v['imports'])}{via}: "
              f"{v['kind']} ({safe_label(v['rule'])})")
    for n in ctx["notes"]:
        print(f"[rules] note: {n}")


# ---------------------------------------------------------------- outputs
def _line(v):
    where = f"{safe_path(v['file'])}:{v['line']}" + (" (inside a function)" if v["lazy"] else "") \
        + (" (file not in this PR; changed by a file it imports through)" if v.get("outside_pr") else "")
    dst = safe_label(v["imports"]) + (f" (via {safe_label(v['via'])})" if v.get("via") else "")
    return where, dst, safe_label(v["rule"]), v["why"]


def prompt_block(ctx):
    """Trusted facts for the model, so it doesn't repeat them as findings."""
    if not ctx or ctx.get("status") != "ok" or not ctx["violations"]:
        return ""
    lines = ["<rules>",  # what to do with these is in the system prompt (one place)
             f"Rule violations this PR adds (from the repository's {ctx.get('config', CONFIG)} on main):"]
    for v in ctx["violations"][:MAX_SHOWN]:
        where, dst, rule, why = _line(v)
        lines.append(f"- {where} imports {dst}: {rule}" + (f" (reason: {why})" if why else ""))
    text = "\n".join(lines)
    if len(text) > PROMPT_CHAR_CAP:
        text = text[:PROMPT_CHAR_CAP - 20] + "\n…(truncated)"
    return text + "\n</rules>"


def render_md(ctx):
    """Summary-comment section. Deterministic: shown even if the LLM call fails."""
    if not ctx:
        return ""
    e = lambda s: s.replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")
    out = ["", "### Architecture rules", ""]
    if ctx["config_in_pr"]:
        out += ["_This PR edits the rules file; the rules from main were used._", ""]
    if ctx["status"] != "ok":
        out += [f"_{e(n)}_" for n in ctx["notes"]] + [""]
        return "\n".join(out)
    vs = ctx["violations"]
    if vs:
        out += [f"{len(vs)} new violation(s) of `{ctx.get('config', CONFIG)}`:", "",
                "| Where | Import | Rule broken | Why |", "|---|---|---|---|"]
        for v in vs[:MAX_SHOWN]:
            where, dst, rule, why = _line(v)
            out.append(f"| `{e(where)}` | `{e(dst)}` | {e(rule)} | {e(why) or '—'} |")
        if len(vs) > MAX_SHOWN:
            out.append(f"\n_+{len(vs) - MAX_SHOWN} more not shown._")
        out.append("")
    else:
        r = ctx["rules"]
        out += [f"No new violations ({r['layers']} layer(s), {r['forbidden']} forbidden rule(s) from main).", ""]
    if ctx["notes"]:
        out += ["<sub>" + "; ".join(e(n) for n in ctx["notes"]) + "</sub>", ""]
    if ctx["limits_hit"]:
        out += ["<sub>partial: " + e("; ".join(ctx["limits_hit"])) + "</sub>", ""]
    return "\n".join(out)
