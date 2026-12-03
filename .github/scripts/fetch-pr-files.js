// Fetches the PR's changed files + patches, plus full content at the head SHA
// for changed .py files, and writes it all to a JSON file for agent/action.py.
// The token stays in this step; Python never sees it.
const fs = require('fs');
const path = require('path');
const { botThreads, previousFindings } = require('./bot-threads.js');
const { findSummary, lastReview } = require('./summary-comment.js');

module.exports = async ({ github, context, core }) => {
  const { owner, repo } = context.repo;
  const pr = context.payload.pull_request;
  const headSha = pr.head.sha;

  const files = await github.paginate(github.rest.pulls.listFiles, {
    owner, repo, pull_number: pr.number, per_page: 100,
  });

  const out = [];
  for (const f of files) {
    const entry = {
      filename: f.filename,
      previous_filename: f.previous_filename ?? null,  // set only when status is "renamed"
      status: f.status,          // added | modified | removed | renamed | ...
      patch: f.patch ?? null,    // absent for binary / very large diffs
      content: null,
    };
    if (f.filename.endsWith('.py') && f.status !== 'removed') {
      const { data } = await github.rest.repos.getContent({
        owner, repo, path: f.filename, ref: headSha,
        mediaType: { format: 'raw' },   // plain text instead of base64 JSON
      });
      entry.content = data;
    }
    out.push(entry);
  }

  // NEW (M7): findings the bot already posted and are still open, so the next review keeps
  // the same label/severity for the same problem. Never fatal: a failure just means none.
  let previous = [];
  try {
    previous = previousFindings(await botThreads(github, owner, repo, pr.number));
  } catch (e) {
    core.warning(`Could not read previous findings (${e.message}); reviewing without them.`);
  }

  // NEW (M8): the last complete review's fingerprint, so Claude isn't called again when
  // nothing reviewable changed. Never fatal: a failure just means a normal review.
  let previousReview = null;
  try {
    const c = await findSummary(github, owner, repo, pr.number);
    previousReview = c ? lastReview(c.body) : null;
  } catch (e) {
    core.warning(`Could not read the last review (${e.message}); reviewing normally.`);
  }

  const outPath = path.join(process.env.RUNNER_TEMP, 'pr-files.json');
  fs.writeFileSync(outPath, JSON.stringify({ head_sha: headSha, files: out, previous_findings: previous,
                                             previous_review: previousReview }));
  core.info(`Wrote ${out.length} file(s) to ${outPath} ` +
            `(${out.filter(f => f.content !== null).length} with .py content), ${previous.length} previous finding(s)`);
  core.setOutput('path', outPath);
};