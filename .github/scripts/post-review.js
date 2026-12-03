// Posts or updates the bot's summary comment from review.md. When action.py found nothing
// reviewable changed (review-skip.json), only the comment's footer is rewritten (M8).
const fs = require('fs');
const { MARKER, findSummary, skippedFooter } = require('./summary-comment.js');

module.exports = async ({ github, context, core }) => {
  const { owner, repo } = context.repo;
  const issue_number = context.issue.number;
  const existing = await findSummary(github, owner, repo, issue_number);

  if (fs.existsSync('review-skip.json')) {
    const { now } = JSON.parse(fs.readFileSync('review-skip.json', 'utf8'));
    const body = existing && skippedFooter(existing.body, String(now));
    if (!body) {
      core.warning('Nothing reviewable changed, but the summary comment to update was not found.');
      return;
    }
    await github.rest.issues.updateComment({ owner, repo, comment_id: existing.id, body });
    core.info(`Nothing reviewable changed; updated the footer of comment ${existing.id}`);
    return;
  }

  const body = `${MARKER}\n${fs.readFileSync('review.md', 'utf8')}`;
  if (existing) {
    await github.rest.issues.updateComment({ owner, repo, comment_id: existing.id, body });
    core.info(`Updated comment ${existing.id}`);
  } else {
    const { data } = await github.rest.issues.createComment({ owner, repo, issue_number, body });
    core.info(`Created comment ${data.id}`);
  }
};
