#!/usr/bin/env bash
# Stops the action when the calling workflow is set up unsafely (M8).
# review: must be pull_request_target with the BASE branch checked out (never the PR's code).
# index:  must run on the default branch (push / schedule / manual), the only place caches are saved.
# setup:  the one-time review of main: started by hand (workflow_dispatch) on the default branch.
# Env: MODE EVENT REF DEFAULT_BRANCH BASE_SHA WORKSPACE
set -uo pipefail
fail() { echo "::error::$1"; exit 1; }

head=$(git -C "$WORKSPACE" rev-parse HEAD 2>/dev/null) || fail "No checkout found: add actions/checkout before this action."

case "$MODE" in
  review)
    [ "$EVENT" = "pull_request_target" ] || fail "mode: review must run on pull_request_target (got $EVENT). Use the template workflow."
    [ "$head" = "$BASE_SHA" ] || fail "The checkout is $head, not the base branch ($BASE_SHA). Never check out the PR's code: use actions/checkout with no ref."
    ;;
  index)
    case "$EVENT" in
      push|schedule|workflow_dispatch) ;;
      *) fail "mode: index runs on push, schedule or workflow_dispatch (got $EVENT)." ;;
    esac
    if [ -n "$DEFAULT_BRANCH" ] && [ "$REF" != "refs/heads/$DEFAULT_BRANCH" ]; then
      fail "mode: index must run on the default branch ($DEFAULT_BRANCH), not $REF."
    fi
    ;;
  setup)
    [ "$EVENT" = "workflow_dispatch" ] || fail "mode: setup is started by hand (workflow_dispatch), got $EVENT."
    if [ -n "$DEFAULT_BRANCH" ] && [ "$REF" != "refs/heads/$DEFAULT_BRANCH" ]; then
      fail "mode: setup must run on the default branch ($DEFAULT_BRANCH), not $REF."
    fi
    ;;
  *) fail "mode must be 'review', 'index' or 'setup' (got '$MODE')." ;;
esac
echo "Setup OK: mode $MODE on $EVENT at ${head:0:7}"
