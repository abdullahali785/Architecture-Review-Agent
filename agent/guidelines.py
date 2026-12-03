"""Team guidelines (M8): design rules a repo already wrote down, for AI tools or people
(AGENTS.md, CLAUDE.md, .cursorrules, ARCHITECTURE.md, ADRs, ...). Read from the base checkout
only, so a PR can't rewrite the rules it is judged by. Sent to Claude as untrusted context;
a finding may cite a rule by quoting it, and cite() keeps that only if the quote is really there.
"""
import glob
import os

MAX_CHARS = 8000          # all guideline text per review (~2k tokens)
MAX_FILE_BYTES = 50_000   # bigger files are skipped (usually not a rules file)
MIN_QUOTE = 12            # shorter quotes match too much to count as a citation

# Most specific first: nested files next to the changed code, then the repo-wide ones.
NESTED = ("AGENTS.md", "CLAUDE.md")
ROOT = ("AGENTS.md", "CLAUDE.md", "ARCHITECTURE.md", "docs/ARCHITECTURE.md", ".cursorrules",
        ".cursor/rules/*.md", ".cursor/rules/*.mdc", "CONTRIBUTING.md", "docs/adr/*.md", "docs/decisions/*.md")


def _read(root, rel):
    full = os.path.join(root, rel)
    if os.path.islink(full) or not os.path.isfile(full) or os.path.getsize(full) > MAX_FILE_BYTES:
        return None
    try:
        with open(full, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


def load(root, changed_paths):
    """[{path, text}] within MAX_CHARS. changed_paths: files the PR touches (for nested files)."""
    wanted = []
    dirs = set()
    for p in changed_paths:
        d = os.path.dirname(p)
        while d:
            dirs.add(d)
            d = os.path.dirname(d)
    for d in sorted(dirs, key=lambda d: (-d.count("/"), d)):  # deepest first
        wanted += [f"{d}/{n}" for n in NESTED]
    for pattern in ROOT:
        hits = sorted(glob.glob(os.path.join(root, pattern))) if "*" in pattern else [os.path.join(root, pattern)]
        wanted += [os.path.relpath(h, root).replace(os.sep, "/") for h in hits]
    out, used, seen = [], 0, set()
    for rel in wanted:
        if rel in seen:
            continue
        seen.add(rel)
        text = _read(root, rel)
        if not text or not text.strip():
            continue
        room = MAX_CHARS - used
        if room <= 200:
            break
        if len(text) > room:
            mark = "\n…(truncated)"
            text = text[:room - len(mark)].rsplit("\n", 1)[0] + mark   # the mark fits inside the cap
        out.append({"path": rel, "text": text})
        used += len(text)
    return out


def _norm(s):
    return " ".join(s.split()).strip(" -*#>`\"'").lower()


def cite(quote, files):
    """{path, line} of the guideline line that contains quote (whitespace/case-insensitive),
    or None. The quote is Claude's; the location we return is from our own copy of the file."""
    q = _norm(quote or "")
    if len(q) < MIN_QUOTE:
        return None
    for f in files:
        for i, line in enumerate(f["text"].splitlines(), 1):
            if q in _norm(line):
                return {"path": f["path"], "line": i}
    return None
