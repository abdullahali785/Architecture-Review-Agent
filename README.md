# ArchReview

A GitHub Action that reviews Python pull requests for **design and architecture** problems
with AI: duplicated logic, code that bypasses an existing abstraction, layering breaks,
import cycles, breaking API changes, hidden shared state. It is not a linter or a bug finder:
it comments only when something is worth a reviewer's time.

**Website:** [abdullahali785.github.io/archreview](https://abdullahali785.github.io/archreview/)

## What you get on each pull request

- **Merge confidence (0–10)** at the top, computed from the review's facts, with a dropdown
  that shows every point it lost and why. Design only: no tests or CI are run.
- **A short findings table**, one row per root cause, with a suggested fix.
- **Inline comments** on the line the problem is on (at most one per function).
- **Only this PR's problems count.** Problems on lines the PR didn't change are listed in a
  collapsed "Already on main" section: no inline comments, no effect on merge confidence.
- **Architecture rules** you declare in `.architecture-review.yml`, checked by code, not AI.
- **Your team's own rules** from `AGENTS.md`, `CLAUDE.md`, `ARCHITECTURE.md` and similar files,
  cited when broken (`breaks AGENTS.md:4`).
- When a later push fixes a finding, the bot replies "Looks addressed". When nothing reviewable
  changed, it doesn't call the AI again.

## Install (3 steps)

1. Add your API key as a repository secret named `AI_API_KEY`
   (Settings → Secrets and variables → Actions).
2. Copy the three workflows from [`templates/`](templates/) into `.github/workflows/`:
   - `architecture-review.yml`: reviews pull requests.
   - `index-main.yml`: keeps an index of your default branch for "similar existing code".
   - `setup.yml`: a one-time review of the code already on your default branch.
3. Run **Index main** once, then **Architecture baseline** (Actions tab → Run workflow).
   Open a pull request: the review appears as a comment.

The baseline run reviews the code already on your default branch and shows the top problems in
the run summary (full report as a downloadable artifact):

![Architecture baseline run summary: the top 5 design problems with where, problem and fix](docs/baseline.png)

## Settings

All optional, set under `with:` in `architecture-review.yml` (or `setup.yml` for the setup ones).

| Input | Default | What it does |
|---|---|---|
| `model` | `claude-sonnet-5-5` | AI model |
| `max-calls` | `1` | AI calls per review (1–8). Raise it for big PRs |
| `low-findings` | `folded` | Optional improvements: `folded` (collapsed, only when nothing bigger), `summary`, `off` |
| `huge-pr` | `50` | Changed functions before the review suggests splitting the PR |
| `trusted-authors` | `OWNER,MEMBER,COLLABORATOR` | Reviewed automatically. Anyone else needs the label |
| `review-label` | `ai-review` | Label a maintainer adds to review an outside PR |
| `review-label-mode` | `once` | `once`: label removed after its review. `keep`: every push reviewed |
| `setup-max-calls` | `20` | Setup: AI calls for the riskiest code on your default branch |
| `full-review` | `false` | Setup: also review every file (cost shown first) |
| `max-cost` | `10` | Setup: skip the full review if its estimate is above this many USD |

## Architecture rules (optional)

Add `.architecture-review.yml` to your default branch. Rules are always read from the default branch,
so a pull request can't loosen them.

```yaml
layers:              # top to bottom: a layer may import only layers below it
  - shop.api
  - shop.orders
  - shop.db
forbidden:
  - from: shop.api
    import: sqlite3
    why: "API code must go through OrderRepository"
```

## Cost

You pay your AI provider (Anthropic) directly; there is no subscription. A typical review is one call:
about **$0.01–0.03**. Pushes that don't change reviewable code cost nothing. The setup review of
the riskiest code is about $1 (at most ~$3 with the default 20 calls); a full review of a
100k-line repo is about $8–12 and shows its estimate first (it is skipped above `max-cost`).

## Security

PR code never runs, your key reaches only the step that calls the AI model, and your code goes only
to the AI provider's API (Anthropic). Details in [SECURITY.md](SECURITY.md).

## Limits

- Python only (more languages are planned).
- Design and architecture only: no style, no line-level bugs, no tests.
- Repos up to 3,000 Python files; very large repos build their first index over a few runs.

## License

[MIT](LICENSE)
