// The bot's one summary comment on a PR (M8): found here, in one place, for fetch-pr-files.js
// (last review's fingerprint) and post-review.js (create / update / rewrite the footer).
// Only a comment written by the bot counts, so a person can't plant a fake fingerprint.
const MARKER = '<!-- pr-review-agent -->';
const BOT = 'github-actions[bot]';
const REVIEWED_RE = /<!-- pr-review-agent:reviewed fp=([0-9a-f]{16}) sha=([0-9a-f]{40}) -->/;
const FOOTER_RE = /<!-- pr-review-agent:footer -->[\s\S]*?<!-- \/pr-review-agent:footer -->/;
const SHA_RE = /^[0-9a-f]{40}$/;

async function findSummary(github, owner, repo, issue_number) {
  const comments = await github.paginate(github.rest.issues.listComments, { owner, repo, issue_number, per_page: 100 });
  return comments.find(c => c.user?.login === BOT && c.body?.includes(MARKER)) || null;
}

// {fingerprint, sha} of the last complete review, or null.
function lastReview(body) {
  const m = (body || '').match(REVIEWED_RE);
  return m ? { fingerprint: m[1], sha: m[2] } : null;
}

// Same comment, footer rewritten to say this commit was checked and nothing reviewable changed.
// The review itself (and its fingerprint marker) stays as it was. null if the body has no footer.
function skippedFooter(body, now) {
  const last = lastReview(body);
  if (!last || !FOOTER_RE.test(body) || !SHA_RE.test(now)) return null;
  const footer = ['<!-- pr-review-agent:footer -->',
    `<sub>Reviewed at <code>${last.sha.slice(0, 7)}</code>. Checked <code>${now.slice(0, 7)}</code>: ` +
    'no reviewable change since, so it was not reviewed again.</sub>',
    `<!-- pr-review-agent:reviewed fp=${last.fingerprint} sha=${last.sha} -->`,
    '<!-- /pr-review-agent:footer -->'].join('\n');
  return body.replace(FOOTER_RE, footer);
}

module.exports = { MARKER, findSummary, lastReview, skippedFooter };
