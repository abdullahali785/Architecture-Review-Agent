// Posts inline review comments from review-inline.json (written by agent/action.py), and
// (M7) replies on the bot's own threads that look addressed, using review-state.json.
// Token lives only in this step. Rules enforced here, in trusted code:
//   - event is always COMMENT: the agent can never approve or block a PR
//   - dedupe: skip findings whose fingerprint a previous BOT comment already carries
//   - a bad line (422) never fails the job; the summary comment already has everything
//   - the bot never resolves threads (that needs contents: write; we keep least privilege).
//     It replies "Looks addressed ... Resolve this conversation if you agree" only when ALL hold:
//       1. this run was complete (no failed Claude calls, a key was available)
//       2. the symbol was reviewed this run, or is no longer part of the PR
//       3. its code changed since the comment (or it left the PR)
//       4. the finding was not raised again
//   - only BOT threads are replied to; replies are fixed text, at most one per state change
//   - the finding comes back: on an open "addressed" thread -> reply "Raised again";
//     on a thread a person resolved after the bot said "addressed" -> post it fresh;
//     on a thread a person resolved without that -> leave it (they dismissed it)
const fs = require('fs');

const { MARKER, MARK_RE, BOTS, botThreads } = require('./bot-threads.js');
const MAX_NEW = 10;     // hard cap per run, independent of the Python side
const MAX_ACTIONS = 20; // replies + marker updates per run
const HEX = /^[0-9a-f]{12}$/;

function readJson(name) {
  try { return JSON.parse(fs.readFileSync(name, 'utf8')); } catch { return null; }
}

// Shape check: plain maps of hashes; anything unexpected disables the stale check.
function validState(s) {
  const isMap = o => o && typeof o === 'object' && !Array.isArray(o);
  if (!isMap(s) || typeof s.complete !== 'boolean' || !Array.isArray(s.present)
      || !isMap(s.reviewed) || !isMap(s.files) || !isMap(s.renamed) || !isMap(s.in_pr)) return false;
  if (!s.present.every(x => HEX.test(x))) return false;
  if (!Object.values(s.reviewed).every(m => isMap(m) && Object.entries(m).every(([k, v]) => HEX.test(k) && HEX.test(v))))
    return false;
  if (!Object.values(s.in_pr).every(a => Array.isArray(a) && a.every(x => HEX.test(x)))) return false;
  if (!Object.values(s.files).every(v => ['parsed', 'unparsed', 'removed'].includes(v))) return false;
  return Object.values(s.renamed).every(v => typeof v === 'string');
}

// Why this thread looks addressed, or null to leave it open. Conditions 2 + 3 (1 and 4 by caller).
function addressed(t, state) {
  if (!t.sym || !t.code) return null;              // posted before M7: no hashes, leave alone
  const path = state.renamed[t.path] || t.path;
  const st = state.files[path];
  if (st === undefined) return 'this file is no longer part of the PR';
  if (st === 'removed') return 'this file was removed';
  if (st === 'unparsed') return null;               // can't see its symbols this run
  if (!(state.in_pr[path] || []).includes(t.sym)) return 'this code is no longer changed in the PR';
  const now = (state.reviewed[path] || {})[t.sym];
  if (!now) return null;                            // in the PR but not reviewed (size caps)
  if (now === t.code) return null;                  // same code: Claude just didn't repeat it
  return 'the code changed and this finding was not raised again';
}

async function postNew(github, core, owner, repo, pr, fresh) {
  const comments = fresh.map(c => ({ path: c.path, line: c.line, side: 'RIGHT', body: c.body }));
  try {
    await github.rest.pulls.createReview({
      owner, repo, pull_number: pr.number,
      commit_id: pr.head.sha,
      event: 'COMMENT', // hard-coded: never APPROVE / REQUEST_CHANGES
      body: 'Findings from Architecture Review Agent (summary in the main comment).',
      comments,
    });
    core.info(`Posted 1 review with ${comments.length} inline comment(s).`);
  } catch (e) {
    // One unresolvable line rejects the whole batch (422). Fall back to one at a time.
    core.warning(`Batch review failed (${e.status}): ${e.message}. Retrying individually.`);
    let ok = 0;
    for (const c of comments) {
      try {
        await github.rest.pulls.createReviewComment({
          owner, repo, pull_number: pr.number, commit_id: pr.head.sha, ...c,
        });
        ok++;
      } catch (e2) {
        core.warning(`Skipped ${c.path}:${c.line} (${e2.status}): ${e2.message}`);
      }
    }
    core.info(`Posted ${ok}/${comments.length} inline comment(s) individually.`);
  }
}

module.exports = async ({ github, context, core }) => {
  if (fs.existsSync('review-skip.json')) {   // M8: nothing reviewable changed; threads stay as they are
    core.info('Nothing reviewable changed; inline comments and threads left as they are.');
    return;
  }
  const { owner, repo } = context.repo;
  const pr = context.payload.pull_request;
  const sha7 = String(pr.head.sha).slice(0, 7);

  let wanted = readJson('review-inline.json');
  if (!Array.isArray(wanted)) {
    core.info('No review-inline.json; nothing to post inline.');
    wanted = [];
  }
  // Shape check: only these four fields, only expected types. Anything else is dropped.
  wanted = wanted.filter(c =>
    typeof c.path === 'string' && Number.isInteger(c.line) && c.line > 0 &&
    typeof c.body === 'string' && typeof c.fp === 'string' && HEX.test(c.fp));

  let state = readJson('review-state.json');
  if (state !== null && !validState(state)) {
    core.warning('review-state.json has an unexpected shape; not closing any threads.');
    state = null;
  }

  // Fingerprints already posted, by the BOT only, so a human (or PR author) can't
  // suppress a finding by pasting a fake marker into their own comment.
  let threads = null;
  try {
    threads = await botThreads(github, owner, repo, pr.number);
  } catch (e) {
    core.warning(`Could not list review threads (${e.message}); posting only, no thread updates.`);
  }
  const seen = new Set();
  if (threads) {
    // A thread a person resolved after the bot said "addressed" doesn't hide the finding
    // if it comes back: it is posted fresh.
    threads.filter(t => !(t.isResolved && t.lastStatus === 'addressed')).forEach(t => seen.add(t.fp));
  } else {
    const existing = await github.paginate(github.rest.pulls.listReviewComments, {
      owner, repo, pull_number: pr.number, per_page: 100,
    });
    for (const c of existing) {
      if (!BOTS.has(c.user?.login)) continue;
      const m = c.body.match(MARK_RE);
      if (m) seen.add(m[1]);
    }
  }

  const fresh = wanted.filter(c => !seen.has(c.fp)).slice(0, MAX_NEW);
  core.info(`Inline: ${wanted.length} found, ${wanted.length - fresh.length} already posted, ${fresh.length} new.`);
  if (fresh.length) await postNew(github, core, owner, repo, pr, fresh);

  if (!threads || !state) return;
  const present = new Set(state.present);
  let actions = 0;
  const act = async (what, fn) => {
    if (actions >= MAX_ACTIONS) return;
    actions++;
    try { await fn(); core.info(what); } catch (e) { core.warning(`${what} failed (${e.status ?? ''}): ${e.message}`); }
  };
  const reply = (t, text, status) => github.rest.pulls.createReplyForReviewComment({
    owner, repo, pull_number: pr.number, comment_id: t.firstId,
    body: `${text}\n\n<!-- pr-review-agent:status=${status} -->`,
  });

  for (const t of threads) {
    if (t.isResolved) continue;                     // closed by a person: theirs to reopen
    if (present.has(t.fp)) {
      if (t.lastStatus === 'addressed') {
        await act(`Raised again: ${t.path} (${t.fp})`, () =>
          reply(t, `Raised again in \`${sha7}\`, so this still applies.`, 'raised'));
      }
      // Remember the code as it is now, so "changed since" compares against the latest run
      // in which the finding was still raised.
      const path = state.renamed[t.path] || t.path;
      const now = (state.reviewed[path] || {})[t.sym];
      if (state.complete && t.sym && t.code && now && now !== t.code) {
        await act(`Updated marker on ${t.path} (${t.fp})`, () => github.rest.pulls.updateReviewComment({
          owner, repo, comment_id: t.firstId,
          body: t.firstBody.replace(MARK_RE, `${MARKER}${t.fp} sym=${t.sym} code=${now}`),
        }));
      }
      continue;
    }
    if (!state.complete || t.lastStatus === 'addressed') continue;
    const why = addressed(t, state);
    if (!why) continue;
    await act(`Looks addressed: ${t.path} (${t.fp}): ${why}`, () =>
      reply(t, `Looks addressed in \`${sha7}\`: ${why}. Resolve this conversation if you agree.`, 'addressed'));
  }
  if (actions >= MAX_ACTIONS) core.info(`Thread updates capped at ${MAX_ACTIONS} this run.`);
};
