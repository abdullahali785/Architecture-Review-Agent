"""M4 structural context: who depends on each changed symbol, and what it depends on.

Parse-only (tree-sitter). Never imports or executes repo code.
Repo view = base checkout on disk (trusted) + the PR's changed .py files overlaid
from pr-files.json (content at head). Base files on disk are also parsed on their
own to diff signatures and import cycles (before vs after).

Resolution is import-aware name matching, not type inference:
  resolved  name bound by an import (incl. aliases, relative imports, one hop of
            package re-exports) or defined in the same module
  star      only reachable through `from x import *`
  name-only `<something>.name(...)` where <something> is not a known module
            (usually an instance/method call) -> counted separately, never in fan-in
"""
import os
import re
import time
from collections import defaultdict

import tree_sitter_python as tspython
from tree_sitter import Language, Parser

PARSER = Parser(Language(tspython.language()))

# Limits (hit -> partial result, flagged in log, comment, and prompt; never a failure)
MAX_FILES = 3000            # .py files parsed
MAX_FILE_BYTES = 400_000    # bigger files are skipped (usually generated)
TIME_BUDGET_S = 30          # wall clock for the whole analysis
MAX_CALLERS_SHOWN = 6       # per symbol, in prompt/comment
MAX_FANOUT_SHOWN = 8
MAX_CYCLES_SHOWN = 3
PROMPT_CHAR_CAP = 6000
SKIP_DIRS = {".git", ".github", "node_modules", "__pycache__", ".venv", "venv", "env",
             ".tox", ".mypy_cache", ".pytest_cache", "build", "dist", "site-packages",
             ".eggs", ".architecture-review-index", ".fastembed-cache"}  # last two: our caches, restored into the checkout

_SAFE_PATH = re.compile(r"[^A-Za-z0-9_./-]")


def safe_path(p):
    """Paths come from the PR (attacker-chosen). Restrict charset + length before
    they enter the trusted block or the comment."""
    p = _SAFE_PATH.sub("?", p)
    return p if len(p) <= 100 else "…" + p[-99:]


_SAFE_LABEL = re.compile(r"[^A-Za-z0-9_.:() ]")


def safe_label(n):
    n = _SAFE_LABEL.sub("?", n)
    return n if len(n) <= 80 else n[:79] + "…"


def safe_name(n):
    n = re.sub(r"[^A-Za-z0-9_]", "?", n)
    return n if len(n) <= 60 else n[:59] + "…"


def _txt(node):
    return node.text.decode("utf-8", "replace")


def module_name(path):
    mod = path[:-3].replace("/", ".")
    if mod.endswith(".__init__"):
        mod = mod[: -len(".__init__")]
    return mod


def is_test_path(path):
    base = path.rsplit("/", 1)[-1]
    return ("/tests/" in "/" + path or "/test/" in "/" + path
            or base.startswith("test_") or base.endswith("_test.py") or base == "conftest.py")


# ---------------------------------------------------------------- per-file facts

class FileInfo:
    __slots__ = ("path", "module", "package", "tree", "src", "defs", "imports",
                 "bindings", "stars", "all_names")

    def __init__(self, path, src):
        self.path = path
        self.module = module_name(path)
        is_pkg = path.endswith("/__init__.py") or path == "__init__.py"
        self.package = self.module if is_pkg else self.module.rpartition(".")[0]
        self.src = src
        self.tree = PARSER.parse(src)
        self.defs = {}          # top-level name -> (type, outer node, inner def node)
        self.imports = []       # dicts, see _collect_imports
        self.bindings = {}      # local name -> ("mod", path) | ("sym", path, name) | ("ext", dotted)
        self.stars = []         # paths of internal modules star-imported
        self.all_names = None   # __all__ if a literal list/tuple
        self._collect_defs()


    def _collect_defs(self):
        for ch in self.tree.root_node.named_children:
            inner = ch.child_by_field_name("definition") if ch.type == "decorated_definition" else ch
            if inner is not None and inner.type in ("function_definition", "class_definition"):
                name = _txt(inner.child_by_field_name("name"))
                kind = "class" if inner.type == "class_definition" else "function"
                self.defs[name] = (kind, ch, inner)
            elif ch.type == "expression_statement" and ch.named_children:
                a = ch.named_children[0]
                if a.type == "assignment" and _txt(a.child_by_field_name("left") or a) == "__all__":
                    right = a.child_by_field_name("right")
                    if right is not None and right.type in ("list", "tuple"):
                        self.all_names = {_txt(s).strip("'\"") for s in right.named_children
                                          if s.type == "string"}


def _module_level_nodes(root):
    """Yield (import node, kind). kind is "runtime" (module body, if/try/with/class
    bodies: runs at import time), "lazy" (inside a function: runs when called), or
    "typing" (under `if TYPE_CHECKING:`: never runs)."""
    stack = [(root, "runtime")]
    while stack:
        node, kind = stack.pop()
        for ch in node.named_children:
            t = ch.type
            if t in ("import_statement", "import_from_statement"):
                yield ch, kind
            elif t in ("function_definition", "lambda"):
                yield from ((n, "lazy") for n in _all_imports(ch))
            elif t == "if_statement" and "TYPE_CHECKING" in _txt(ch.child_by_field_name("condition")):
                cons = ch.child_by_field_name("consequence")
                for n in _all_imports(cons):
                    yield n, "typing"
                for alt in ch.children_by_field_name("alternative"):
                    stack.append((alt, kind))
            elif t in ("decorated_definition", "class_definition", "block", "if_statement",
                       "elif_clause", "else_clause", "try_statement", "except_clause",
                       "finally_clause", "with_statement"):
                stack.append((ch, kind))


def _all_imports(node):
    if node is None:
        return
    stack = [node]
    while stack:
        n = stack.pop()
        if n.type in ("import_statement", "import_from_statement"):
            yield n
        else:
            stack.extend(n.named_children)


class Repo:
    def __init__(self, files):
        """files: {path: bytes}"""
        self.limits_hit = []
        self.info = {}
        for path, src in files.items():
            try:
                self.info[path] = FileInfo(path, src)
            except Exception as e:  # never fail the review on one odd file
                print(f"[structure] parse failed {safe_path(path)}: {e}")
        self.modules = {}
        for path in sorted(self.info, key=lambda p: (p.count("/"), p)):
            fi = self.info[path]
            self.modules.setdefault(fi.module, path)
            if fi.module.startswith("src."):
                self.modules.setdefault(fi.module[4:], path)
        for fi in self.info.values():
            self._collect_imports(fi)

    # --- module resolution
    def resolve_module(self, dotted, fi):
        if dotted in self.modules:
            return self.modules[dotted]
        # script-dir semantics: `python agent/action.py` puts agent/ on sys.path
        if fi.package or "/" in fi.path:
            sib = fi.path.rpartition("/")[0].replace("/", ".") + "." + dotted
            if sib in self.modules:
                return self.modules[sib]
        return None

    def _relative_base(self, fi, level):
        parts = fi.package.split(".") if fi.package else []
        up = level - 1
        if up > len(parts):
            return None
        return ".".join(parts[: len(parts) - up]) if up else ".".join(parts)

    def _collect_imports(self, fi):
        for node, kind in _module_level_nodes(fi.tree.root_node):
            runtime = kind == "runtime"   # cycles: only imports that run at import time
            typing = kind == "typing"     # M6 rules: skip type-only imports, count lazy ones
            line = node.start_point[0] + 1
            if node.type == "import_statement":
                for nm in node.children_by_field_name("name"):
                    if nm.type == "aliased_import":
                        dotted = _txt(nm.child_by_field_name("name"))
                        local = _txt(nm.child_by_field_name("alias"))
                    else:
                        dotted = local = _txt(nm)
                    target = self.resolve_module(dotted, fi)
                    fi.imports.append({"line": line, "runtime": runtime, "typing": typing,"target": target,
                                       "name": dotted, "local": local})
                    fi.bindings[local] = ("mod", target) if target else ("ext", dotted)
                    if nm.type != "aliased_import" and "." in dotted:
                        # `import a.b.c` also binds `a`; record prefixes for attribute chains
                        for i in range(1, dotted.count(".") + 1):
                            pre = ".".join(dotted.split(".")[:i])
                            t2 = self.resolve_module(pre, fi)
                            fi.bindings.setdefault(pre, ("mod", t2) if t2 else ("ext", pre))
                continue
            # from-import
            modnode = node.child_by_field_name("module_name")
            if modnode is None:
                continue
            if modnode.type == "relative_import":
                prefix = next((c for c in modnode.named_children if c.type == "import_prefix"), None)
                level = len(_txt(prefix)) if prefix is not None else 1
                rest = next((c for c in modnode.named_children if c.type == "dotted_name"), None)
                base = self._relative_base(fi, level)
                if base is None:
                    continue
                dotted = ".".join(x for x in (base, _txt(rest) if rest is not None else "") if x)
                modpath = self.modules.get(dotted)
            else:
                dotted = _txt(modnode)
                modpath = self.resolve_module(dotted, fi)
            if any(c.type == "wildcard_import" for c in node.named_children):
                if modpath:
                    fi.stars.append(modpath)
                fi.imports.append({"line": line, "runtime": runtime, "typing": typing,"target": modpath,
                                   "name": dotted + ".*"})
                continue
            for nm in node.children_by_field_name("name"):
                if nm.type == "aliased_import":
                    name = _txt(nm.child_by_field_name("name"))
                    local = _txt(nm.child_by_field_name("alias"))
                else:
                    name = local = _txt(nm)
                sub = self.modules.get(f"{dotted}.{name}") if dotted else self.modules.get(name)
                if sub:   # `from pkg import submodule`
                    fi.bindings[local] = ("mod", sub)
                    fi.imports.append({"line": line, "runtime": runtime, "typing": typing,"target": sub,
                                       "name": f"{dotted}.{name}", "local": local})
                elif modpath:
                    fi.bindings[local] = ("sym", modpath, name)
                    fi.imports.append({"line": line, "runtime": runtime, "typing": typing,"target": modpath,
                                       "name": dotted, "sym": name, "local": local})  # sym/local: M7 re-exports
                else:
                    fi.bindings[local] = ("ext", f"{dotted}.{name}")
                    fi.imports.append({"line": line, "runtime": runtime, "typing": typing,"target": None,
                                       "name": dotted})

    # --- symbol resolution (follows re-exports like pkg/__init__.py, max 3 hops)
    def resolve_symbol(self, path, name, depth=0):
        fi = self.info.get(path)
        if fi is None or depth > 3:
            return None
        if name in fi.defs:
            return (path, name)
        b = fi.bindings.get(name)
        if b and b[0] == "sym":
            return self.resolve_symbol(b[1], b[2], depth + 1)
        for sp in fi.stars:
            r = self.resolve_symbol(sp, name, depth + 1)
            if r:
                return r
        return None

    def import_graph(self):
        g = defaultdict(set)
        for p, fi in self.info.items():
            for imp in fi.imports:
                if imp["runtime"] and imp["target"] and imp["target"] != p:
                    g[p].add(imp["target"])
        return g


# ---------------------------------------------------------------- reference scan

# Strings are NOT skipped: the parser keeps their text as plain string_content (never an
# identifier), and an f-string's {...} holds real code, e.g. f"{safe_path(p)}" calls safe_path.
_SKIP_SUBTREES = {"import_statement", "import_from_statement", "future_import_statement", "comment"}


def _dotted_chain(node):
    parts = []
    while node.type == "attribute":
        parts.append(_txt(node.child_by_field_name("attribute")))
        node = node.child_by_field_name("object")
    if node.type != "identifier":
        return None
    parts.append(_txt(node))
    return parts[::-1]


def _is_binding_position(node):
    """identifier that declares a name rather than using it"""
    par = node.parent
    if par is None:
        return True
    t = par.type
    if t in ("function_definition", "class_definition") and par.child_by_field_name("name") == node:
        return True
    if t in ("parameters", "lambda_parameters", "list_splat_pattern", "dictionary_splat_pattern"):
        return True
    if t in ("default_parameter", "typed_default_parameter", "keyword_argument") \
            and par.child_by_field_name("name") == node:
        return True
    if t == "typed_parameter" and par.named_children and par.named_children[0] == node:
        return True
    return False


def _ref_kind(node):
    par = node.parent
    if par is None:
        return "ref"
    if par.type == "call" and par.child_by_field_name("function") == node:
        gp = par.parent
        return "decorator" if gp is not None and gp.type == "decorator" else "call"
    if par.type == "decorator":
        return "decorator"
    if par.type == "argument_list" and par.parent is not None and par.parent.type == "class_definition":
        return "inherit"
    return "ref"


def resolve_chain(repo, fi, chain):
    """`a.b.C.method` -> (path, "C") if the longest bound prefix is an internal module.
    Returns False if the chain does not start with a module binding, None if it does
    but the symbol could not be resolved."""
    for k in range(len(chain) - 1, 0, -1):
        b = fi.bindings.get(".".join(chain[:k]))
        if b and b[0] == "mod" and b[1]:
            cur = b[1]
            for part in chain[k:]:
                sym = repo.resolve_symbol(cur, part)
                if sym:
                    return sym
                nb = repo.info[cur].bindings.get(part) if cur in repo.info else None
                sub = repo.modules.get(module_name(cur) + "." + part)
                if nb and nb[0] == "mod" and nb[1]:
                    cur = nb[1]
                elif sub:
                    cur = sub
                else:
                    return None
            return None
        if b:
            return False
    return False


def scan_refs(repo, fi, targets, target_names, out, name_only):
    """Append reference records for targets {(path,name)} found in file fi."""
    own_spans = {}  # skip recursion: a target's own body referencing itself
    for (tp, tn) in targets:
        if tp == fi.path and tn in fi.defs:
            n = fi.defs[tn][1]
            own_spans[tn] = (n.start_byte, n.end_byte)

    def hit(sym, node, conf, enclosing):
        if sym is None or sym not in targets:
            return
        sp = own_spans.get(sym[1]) if sym[0] == fi.path else None
        if sp and sp[0] <= node.start_byte < sp[1]:
            return
        out[sym].append({"file": fi.path, "line": node.start_point[0] + 1,
                         "kind": _ref_kind(node), "enclosing": enclosing, "conf": conf})

    # local aliases bound to a target: `from shop.orders import process_order as po` -> "po"
    aliases = {local for local, b in fi.bindings.items()
               if b[0] == "sym" and repo.resolve_symbol(b[1], b[2]) in targets}
    watch = target_names | aliases

    stack = [(fi.tree.root_node, "<module>")]
    while stack:
        node, enc = stack.pop()
        t = node.type
        if t in _SKIP_SUBTREES:
            continue
        if t in ("function_definition", "class_definition"):
            nm = node.child_by_field_name("name")
            new_enc = _txt(nm) if enc == "<module>" else f"{enc}.{_txt(nm)}"
            # decorators/superclasses/defaults evaluate in the outer scope; fine to use new_enc
            for ch in node.children:
                stack.append((ch, new_enc))
            continue
        if t == "attribute":
            chain = _dotted_chain(node)
            if chain is not None and any(c in target_names for c in chain[1:]):
                res = resolve_chain(repo, fi, chain)
                if res is not False:      # chain starts with a module binding
                    hit(res, node, "resolved", enc)
                    continue
            last = _txt(node.child_by_field_name("attribute"))
            if last in target_names:
                par = node.parent
                if par is not None and par.type == "call" and par.child_by_field_name("function") == node:
                    name_only[last].append({"file": fi.path, "line": node.start_point[0] + 1})
            obj = node.child_by_field_name("object")
            if obj is not None:
                stack.append((obj, enc))
            continue
        if t == "identifier":
            name = _txt(node)
            if name not in watch or _is_binding_position(node):
                continue
            b = fi.bindings.get(name)
            if b:
                if b[0] == "sym":
                    hit(repo.resolve_symbol(b[1], b[2]), node, "resolved", enc)
            elif name in fi.defs:
                hit((fi.path, name), node, "resolved", enc)
            else:
                for sp in fi.stars:
                    r = repo.resolve_symbol(sp, name)
                    if r:
                        hit(r, node, "star", enc)
                        break
            continue
        stack.extend((ch, enc) for ch in node.children)


# ---------------------------------------------------------------- per-symbol extras

def _signature(fi, name):
    d = fi.defs.get(name) if fi else None
    if not d:
        return None
    kind, _outer, inner = d
    if kind == "class":
        body = inner.child_by_field_name("body")
        init = None
        for ch in body.named_children if body is not None else []:
            c = ch.child_by_field_name("definition") if ch.type == "decorated_definition" else ch
            if c is not None and c.type == "function_definition" and _txt(c.child_by_field_name("name")) == "__init__":
                init = c
        if init is None:
            return "(no __init__)"
        params = _txt(init.child_by_field_name("parameters"))
        return "__init__" + re.sub(r"\s+", " ", params)
    params = re.sub(r"\s+", " ", _txt(inner.child_by_field_name("parameters")))
    ret = inner.child_by_field_name("return_type")
    return params + (" -> " + re.sub(r"\s+", " ", _txt(ret)) if ret is not None else "")


def _params(fi, name):
    """[(name, kind, has_default)] kind in pos | kwonly | varargs | varkw"""
    d = fi.defs.get(name) if fi else None
    if not d:
        return None
    kind, _o, inner = d
    if kind == "class":
        body = inner.child_by_field_name("body")
        inner = None
        for ch in body.named_children if body is not None else []:
            c = ch.child_by_field_name("definition") if ch.type == "decorated_definition" else ch
            if c is not None and c.type == "function_definition" and _txt(c.child_by_field_name("name")) == "__init__":
                inner = c
        if inner is None:
            return []
    out, mode = [], "pos"
    for p in inner.child_by_field_name("parameters").named_children:
        t = p.type
        if t == "keyword_separator":
            mode = "kwonly"; continue
        if t == "positional_separator":
            continue
        if t == "list_splat_pattern" or (t == "typed_parameter" and p.named_children and p.named_children[0].type == "list_splat_pattern"):
            out.append(("*", "varargs", True)); mode = "kwonly"; continue
        if t == "dictionary_splat_pattern" or (t == "typed_parameter" and p.named_children and p.named_children[0].type == "dictionary_splat_pattern"):
            out.append(("**", "varkw", True)); continue
        if t == "identifier":
            out.append((_txt(p), mode, False))
        elif t == "typed_parameter":
            out.append((_txt(p.named_children[0]), mode, False))
        elif t in ("default_parameter", "typed_default_parameter"):
            out.append((_txt(p.child_by_field_name("name")), mode, True))
    if out and out[0][0] in ("self", "cls") and d[0] == "class":
        out = out[1:]
    return out


def compat(before, after):
    """'compatible' if every existing call shape still works; else a short reason."""
    if before is None or after is None:
        return "unknown"
    has_varkw = any(k == "varkw" for _, k, _ in after)
    has_varargs = any(k == "varargs" for _, k, _ in after)
    old_pos = [n for n, k, _ in before if k == "pos"]
    new_pos = [n for n, k, _ in after if k == "pos"]
    if new_pos[:len(old_pos)] != old_pos and not has_varargs:
        return "positional parameters removed/reordered/renamed"
    new_by = {n: (k, dflt) for n, k, dflt in after}
    for n, k, dflt in before:
        if k in ("varargs", "varkw"):
            if not any(k2 == k for _, k2, _ in after):
                return f"{'*args' if k == 'varargs' else '**kwargs'} removed"
            continue
        if n not in new_by and not has_varkw:
            return f"parameter '{n}' removed"
        if dflt and n in new_by and not new_by[n][1]:
            return f"parameter '{n}' lost its default"
    old_names = {n for n, _, _ in before}
    for n, k, dflt in after:
        if n not in old_names and k in ("pos", "kwonly") and not dflt:
            return f"new required parameter '{n}'"
    return "compatible"


def _fanout(repo, fi, name):
    _kind, outer, _inner = fi.defs[name]
    seen = {}
    stack = [outer]
    while stack:
        n = stack.pop()
        if n.type == "call":
            fn = n.child_by_field_name("function")
            label = None
            chain = _dotted_chain(fn) if fn is not None else None
            if chain:
                for k in range(len(chain), 0, -1):
                    key = ".".join(chain[:k])
                    b = fi.bindings.get(key)
                    if b is None:
                        continue
                    rest = chain[k:]
                    if b[0] == "ext":
                        label = ".".join([b[1]] + rest) + " (external)"
                    elif b[0] == "mod" and rest:
                        label = module_name(b[1]) + "." + rest[0]
                    elif b[0] == "sym":
                        r = repo.resolve_symbol(b[1], b[2])
                        label = (module_name(r[0]) + "." + r[1]) if r else b[2]
                    break
                else:
                    if len(chain) == 1 and chain[0] in fi.defs and chain[0] != name:
                        label = chain[0] + " (same module)"
            if label:
                seen[label] = seen.get(label, 0) + 1
        stack.extend(n.named_children)
    return sorted(seen, key=lambda k: (-seen[k], k))


# ---------------------------------------------------------------- cycles

def _sccs(graph, nodes):
    """Tarjan, iterative. Returns list of SCCs with size > 1."""
    index, low, on, st, out = {}, {}, set(), [], []
    counter = [0]
    for start in nodes:
        if start in index:
            continue
        work = [(start, iter(sorted(graph.get(start, ()))))]
        index[start] = low[start] = counter[0]; counter[0] += 1
        st.append(start); on.add(start)
        while work:
            v, it = work[-1]
            advanced = False
            for w in it:
                if w not in index:
                    index[w] = low[w] = counter[0]; counter[0] += 1
                    st.append(w); on.add(w)
                    work.append((w, iter(sorted(graph.get(w, ())))))
                    advanced = True
                    break
                elif w in on:
                    low[v] = min(low[v], index[w])
            if advanced:
                continue
            work.pop()
            if work:
                low[work[-1][0]] = min(low[work[-1][0]], low[v])
            if low[v] == index[v]:
                comp = []
                while True:
                    w = st.pop(); on.discard(w); comp.append(w)
                    if w == v:
                        break
                if len(comp) > 1:
                    out.append(set(comp))
    return out


def _cycle_path(graph, comp, start):
    """Shortest path start -> ... -> start inside one SCC (BFS)."""
    prev, q = {start: None}, [start]
    for v in q:
        for w in sorted(graph.get(v, ())):
            if w not in comp:
                continue
            if w == start:
                path = [v]
                while prev[path[-1]] is not None:
                    path.append(prev[path[-1]])
                return path[::-1] + [start]
            if w not in prev:
                prev[w] = v
                q.append(w)
    return [start]


def new_cycles(head_g, base_g, changed, head_nodes, base_nodes):
    base_comp = {}
    for c in _sccs(base_g, base_nodes):
        for m in c:
            base_comp[m] = c
    found = []
    for comp in _sccs(head_g, head_nodes):
        touched = comp & changed
        if not touched:
            continue
        if any(m in base_comp and comp <= base_comp[m] for m in comp):
            continue  # this cycle already existed before the PR
        # anchor on a module that newly joined a cycle, so the path shown is the new loop
        old_members = set().union(*(base_comp[m] for m in comp if m in base_comp)) if comp else set()
        fresh = sorted(comp - old_members) or sorted(touched)
        anchor = next((m for m in fresh if m in changed), fresh[0])
        found.append(_cycle_path(head_g, comp, anchor))
    return found


# ---------------------------------------------------------------- entry point

def _walk_disk(root, limits):
    out = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
        for fn in sorted(filenames):
            if not fn.endswith(".py"):
                continue
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if os.path.islink(full):
                continue  # never follow symlinks out of the checkout
            try:
                if os.path.getsize(full) > MAX_FILE_BYTES:
                    limits.add("file>400KB skipped")
                    continue
                with open(full, "rb") as f:
                    out[rel] = f.read()
            except OSError:
                continue
            if len(out) >= MAX_FILES:
                limits.add(f"repo>{MAX_FILES} .py files (rest skipped)")
                return out
    return out


def repo_views(repo_root, pr_files):
    """M8: the repo as main has it (base) and as this PR would leave it (head: main with the
    PR's .py files overlaid), each parsed once and shared by build_context and rules.check."""
    limits = set()
    base_files = _walk_disk(repo_root, limits)
    head_files, changed, renamed_from = dict(base_files), set(), {}
    for f in pr_files:
        fn = f.get("filename", "")
        if not fn.endswith(".py"):
            continue
        changed.add(fn)
        if f.get("previous_filename"):
            renamed_from[fn] = f["previous_filename"]
            head_files.pop(f["previous_filename"], None)
        if f.get("status") == "removed":
            head_files.pop(fn, None)
        elif isinstance(f.get("content"), (str, bytes)):
            c = f["content"]
            data = c.encode("utf-8") if isinstance(c, str) else c
            if len(data) <= MAX_FILE_BYTES:
                head_files[fn] = data
    return {"base_files": base_files, "head": Repo(head_files), "base": Repo(base_files),
            "changed": changed, "renamed_from": renamed_from, "limits": limits}


def build_context(repo_root, pr_files, results, views=None):
    """pr_files: iterable of {filename, status, content?}; results: M1 symbols.
    views: repo_views() if the caller already parsed the repo (M8). Returns a plain dict."""
    t0 = time.monotonic()
    views = views or repo_views(repo_root, pr_files)
    limits = set(views["limits"])
    base_files, head, base, changed = views["base_files"], views["head"], views["base"], views["changed"]
    base_changed = {p: base_files[p] for p in changed if p in base_files}

    targets = {(r["file"], r["symbol"]) for r in results
               if r["file"] in head.info and r["symbol"] in head.info[r["file"]].defs}
    names = {n for _, n in targets}
    refs = defaultdict(list)
    name_only = defaultdict(list)
    needles = [n.encode() for n in names]
    scanned = 0
    for path, fi in head.info.items():
        if time.monotonic() - t0 > TIME_BUDGET_S:
            limits.add(f"time budget {TIME_BUDGET_S}s hit (some files not scanned)")
            break
        if needles and any(nd in fi.src for nd in needles):   # cheap text prefilter
            scan_refs(head, fi, targets, names, refs, name_only)
            scanned += 1

    symbols = []
    for r in results:
        key = (r["file"], r["symbol"])
        if key not in targets:
            continue
        fi = head.info[r["file"]]
        rs = sorted(refs.get(key, []), key=lambda x: (x["file"], x["line"]))
        files_in = {x["file"] for x in rs}
        test_refs = sum(1 for x in rs if is_test_path(x["file"]))
        sig_before = _signature(base.info.get(r["file"]), r["symbol"]) if r["file"] in base_changed else None
        sig_after = _signature(fi, r["symbol"])
        # Compare against the base checkout (tip of main), not M1's change_kind: M1 diffs
        # against the merge-base, so a file main gained after the branch was cut shows
        # as "added" even though callers on main already depend on it.
        sig_changed = (sig_before is not None and sig_after is not None
                       and sig_before != sig_after)
        stale = [x for x in rs if x["file"] not in changed] if sig_changed else []
        verdict = compat(_params(base.info.get(r["file"]), r["symbol"]), _params(fi, r["symbol"])) if sig_changed else None
        no_only = name_only.get(r["symbol"], []) if fi.defs[r["symbol"]][0] == "function" else []
        unused = None
        exists_on_base = sig_before is not None
        if r.get("change_kind") == "added" and not exists_on_base and not rs:
            if is_test_path(r["file"]) or r["symbol"].startswith("test"):
                unused = None
            elif fi.defs[r["symbol"]][1].type == "decorated_definition":
                unused = None   # likely registered by a framework (@app.route, @fixture...)
            elif fi.all_names and r["symbol"] in fi.all_names:
                unused = None   # deliberately exported
            elif r["symbol"] in ("main",) or r["file"].endswith("__main__.py"):
                unused = None
            else:
                unused = "no references found" + (" (but same-name attribute calls exist)" if no_only else "")
        symbols.append({
            "file": r["file"], "symbol": r["symbol"], "type": r.get("type"),
            "change_kind": r.get("change_kind"),
            "fan_in": len(rs), "fan_in_files": len(files_in), "fan_in_tests": test_refs,
            "conf": {"resolved": sum(1 for x in rs if x["conf"] == "resolved"),
                     "star": sum(1 for x in rs if x["conf"] == "star")},
            "name_only": len(no_only),
            "callers": rs,
            "signature": {"before": sig_before, "after": sig_after, "verdict": verdict} if sig_changed else None,
            "callers_not_updated": stale,
            "fan_out": _fanout(head, fi, r["symbol"]),
            "unused": unused,
        })

    head_g, base_g = head.import_graph(), base.import_graph()
    cycles = new_cycles(head_g, base_g, changed & set(head.info),
                        sorted(head.info), sorted(base.info))
    module_imports = {}
    for p in sorted(changed & set(head.info)):
        internal = sorted({module_name(t) for t in head_g.get(p, ())})
        importers = sorted(q for q, outs in head_g.items() if p in outs)
        module_imports[p] = {"imports": internal, "imported_by": [module_name(q) for q in importers]}

    ctx = {"symbols": symbols, "cycles": [[module_name(p) for p in c] for c in cycles],
           "cycle_paths": cycles, "modules": module_imports,
           "stats": {"files_parsed": len(head.info), "files_scanned": scanned,
                     "seconds": round(time.monotonic() - t0, 2)},
           "limits_hit": sorted(limits)}
    log_summary(ctx)
    return ctx


# ---------------------------------------------------------------- outputs

def _caller_str(c):
    return f"{safe_path(c['file'])}:{c['line']} {safe_name(c['enclosing'].split('.')[-1]) if c['enclosing'] != '<module>' else '<module>'}" \
           + ("" if c["kind"] in ("call", "ref") else f" [{c['kind']}]")


def log_summary(ctx):
    s = ctx["stats"]
    print(f"[structure] parsed {s['files_parsed']} files, scanned {s['files_scanned']} for refs, {s['seconds']}s")
    for lim in ctx["limits_hit"]:
        print(f"[structure] LIMIT: {lim}")
    for sym in ctx["symbols"]:
        bits = [f"fan-in {sym['fan_in']} in {sym['fan_in_files']} files"
                f" (resolved {sym['conf']['resolved']}, star {sym['conf']['star']}, tests {sym['fan_in_tests']})",
                f"name-only {sym['name_only']}", f"fan-out {len(sym['fan_out'])}"]
        if sym["signature"]:
            bits.append(f"SIGNATURE {sym['signature']['before']} -> {sym['signature']['after']} [{sym['signature']['verdict']}]; "
                        f"{len(sym['callers_not_updated'])} callers not updated")
        if sym["unused"]:
            bits.append("UNUSED")
        print(f"[structure] {safe_path(sym['file'])}::{safe_name(sym['symbol'])}: " + "; ".join(bits))
        for c in sym["callers"][:MAX_CALLERS_SHOWN]:
            print(f"[structure]     <- {_caller_str(c)} ({c['conf']})")
    for c in ctx["cycles"]:
        print("[structure] NEW CYCLE: " + " -> ".join(safe_path(m) for m in c))


def prompt_block(ctx, id_map):
    """Trusted metadata for the model. id_map: {(file, symbol): "S1"} for sent symbols only."""
    if not ctx or not ctx.get("symbols"):
        return ""
    lines = ["<structure>",
             "The repo as this PR would leave it, parsed (never run). Counts are lower bounds: "
             "dynamic calls, calls through self/instances and entry points outside Python are missed."]
    if ctx["limits_hit"]:
        lines.append("PARTIAL ANALYSIS: " + "; ".join(ctx["limits_hit"]))
    detail = []
    for sym in ctx["symbols"]:
        sid = id_map.get((sym["file"], sym["symbol"]))
        if not sid:
            continue
        b = [f"{sid} {safe_path(sym['file'])}::{safe_name(sym['symbol'])} ({sym['type']}, {sym['change_kind']})",
             f"  fan-in: {sym['fan_in']} refs in {sym['fan_in_files']} files ({sym['fan_in_tests']} from tests)"
             + (f", {sym['conf']['star']} only via *-import" if sym['conf']['star'] else "")
             + (f"; +{sym['name_only']} unresolved same-name attribute calls" if sym['name_only'] else "")]
        if sym["signature"]:
            b.append(f"  signature changed: {sym['signature']['before']} -> {sym['signature']['after']} "
                     f"[{'backward-compatible' if sym['signature']['verdict'] == 'compatible' else 'BREAKING: ' + sym['signature']['verdict']}]; "
                     f"{len(sym['callers_not_updated'])} reference(s) in files this PR does not touch"
                     + (": " + ", ".join(_caller_str(c) for c in sym["callers_not_updated"][:4])
                        if sym["callers_not_updated"] else ""))
        if sym["unused"]:
            b.append(f"  new symbol: {sym['unused']}")
        if sym["fan_out"]:
            fo = sym["fan_out"]
            b.append("  calls: " + ", ".join(safe_label(x) for x in fo[:MAX_FANOUT_SHOWN])
                     + (f" (+{len(fo) - MAX_FANOUT_SHOWN})" if len(fo) > MAX_FANOUT_SHOWN else ""))
        callers = [c for c in sym["callers"] if c not in sym["callers_not_updated"]]
        detail.append((b, callers))
        lines.extend(b)
    # attach cycles to a sent symbol in one of the cycle's modules
    for path in ctx["cycle_paths"][:MAX_CYCLES_SHOWN]:
        anchor = next((id_map[(s["file"], s["symbol"])] for s in ctx["symbols"]
                       if s["file"] in path and (s["file"], s["symbol"]) in id_map), None)
        lines.append("NEW import cycle introduced by this PR: "
                     + " -> ".join(safe_path(module_name(p)) for p in path)
                     + (f" (attach any finding to {anchor})" if anchor else ""))
    text = "\n".join(lines)
    # spend leftover budget on caller lists
    extra = []
    for b, callers in detail:
        if callers:
            extra.append(f"{b[0].split(' ')[0]} callers: " + ", ".join(_caller_str(c) for c in callers[:MAX_CALLERS_SHOWN])
                         + (f" (+{len(callers) - MAX_CALLERS_SHOWN})" if len(callers) > MAX_CALLERS_SHOWN else ""))
    for e in extra:
        if len(text) + len(e) + 20 > PROMPT_CHAR_CAP:
            break
        text += "\n" + e
    if len(text) > PROMPT_CHAR_CAP:
        text = text[:PROMPT_CHAR_CAP - 20] + "\n…(truncated)"
    return text + "\n</structure>"


def render_md(ctx):
    """Collapsed section for the PR comment. Deterministic, model-independent."""
    if not ctx or not ctx.get("symbols"):
        return ""
    e = lambda s: s.replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")
    rows = []
    for s in ctx["symbols"]:
        notes = []
        if s["signature"]:
            v = s["signature"]["verdict"]
            notes.append(("signature changed (compatible)" if v == "compatible" else f"**breaking**: {v}")
                         + f", {len(s['callers_not_updated'])} untouched ref(s)")
        if s["unused"]:
            notes.append("new, no references")
        if s["name_only"]:
            notes.append(f"+{s['name_only']} unresolved attr calls")
        top = ", ".join(e(_caller_str(c)) for c in s["callers"][:3]) + (" …" if len(s["callers"]) > 3 else "")
        rows.append(f"| `{e(safe_name(s['symbol']))}` `{e(safe_path(s['file']))}` | {s['fan_in']} / {s['fan_in_files']} | "
                    f"{len(s['fan_out'])} | {top or '—'} | {e('; '.join(notes)) or '—'} |")
    out = ["", "<details><summary>Structure: fan-in, callers, cycles</summary>", "",
           "| symbol | fan-in (refs / files) | fan-out | top callers | notes |",
           "|---|---|---|---|---|", *rows]
    if ctx["cycles"]:
        out += ["", "**New import cycle(s):** " + "; ".join(
            " → ".join(f"`{e(safe_path(m))}`" for m in c) for c in ctx["cycles"][:MAX_CYCLES_SHOWN])]
    st = ctx["stats"]
    out += ["", f"<sub>parsed {st['files_parsed']} files in {st['seconds']}s; name-based resolution, counts are lower bounds"
                + (f"; partial: {e('; '.join(ctx['limits_hit']))}" if ctx["limits_hit"] else "") + "</sub>",
            "", "</details>"]
    return "\n".join(out)
