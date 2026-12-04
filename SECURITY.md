# Security

## How the action handles your code and secrets

- **PR code never runs.** Reviews use `pull_request_target` with your default branch checked
  out. The PR's files are read through the GitHub API as data and parsed, never executed. The
  action stops if the PR's code is checked out.
- **Your API key** goes only to the one step that calls the AI model. The GitHub token stays in the
  steps that read the PR and post comments; Python never sees it.
- **Where your code goes:** the changed functions (plus a little related code from your default
  branch) are sent to Anthropic's API with your key. Nothing else leaves GitHub. There is no
  server of ours.
- **Least privilege:** `contents: read` and `pull-requests: write`. The bot never approves,
  blocks or resolves anything.
- **Untrusted text:** code, comments and guideline files are wrapped as data in the prompt.
  Text in a PR that tries to instruct the reviewer is flagged in the comment.
- **Outside contributors** are reviewed only after a maintainer adds the `ai-review` label
  (removed again after one review by default).

## Pinning

`@v1` follows the latest 1.x release. For the strictest setup, pin a full commit SHA instead:
`uses: abdullahali785/Architecture-Review-Agent@<sha> # v1.0.0`.

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting on this repository
(Security → Report a vulnerability). Don't open a public issue.
