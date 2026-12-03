// The bot's own inline review threads on a PR, read once per step. One place, used by
// fetch-pr-files.js (previous findings for the prompt) and post-inline.js (dedupe, replies).
// Only threads whose FIRST comment is by the bot and carries our marker count, so a person
// can't plant a fake finding by pasting a marker into their own comment.
const MARKER = 'pr-review-agent:fp=';
const MARK_RE = /pr-review-agent:fp=([0-9a-f]{12})(?: sym=([0-9a-f]{12}) code=([0-9a-f]{12}))?/;
const STATUS_RE = /pr-review-agent:status=(addressed|raised|resolved)/g; // 'resolved': PR #7 wording
const BOTS = new Set(['github-actions[bot]', 'github-actions']); // REST vs GraphQL login
// First line of a bot comment, as llm_review.inline_comments renders it.
const HEADER_RE = /^\S+ \*\*([a-z-]+)\*\* · (high|medium|low) · `/;
const MAX_PREVIOUS = 50;
const MAX_MESSAGE = 300;

const THREADS_Q = `query($owner:String!,$repo:String!,$num:Int!,$after:String){
  repository(owner:$owner,name:$repo){pullRequest(number:$num){
    reviewThreads(first:50,after:$after){pageInfo{hasNextPage endCursor}
      nodes{id isResolved path
        head:comments(first:1){nodes{databaseId body author{login}}}
        recent:comments(last:30){nodes{body author{login}}}}}}}}`;

async function botThreads(github, owner, repo, num) {
  const out = [];
  let after = null;
  for (let page = 0; page < 20; page++) {
    const r = await github.graphql(THREADS_Q, { owner, repo, num, after });
    const rt = r.repository.pullRequest.reviewThreads;
    for (const t of rt.nodes) {
      const first = t.head.nodes[0];
      if (!first || !BOTS.has(first.author?.login)) continue;
      const m = first.body.match(MARK_RE);
      if (!m) continue;
      let lastStatus = null;
      for (const c of t.recent.nodes) {
        if (!BOTS.has(c.author?.login)) continue;
        for (const s of c.body.matchAll(STATUS_RE)) lastStatus = s[1] === 'resolved' ? 'addressed' : s[1];
      }
      out.push({ id: t.id, isResolved: t.isResolved, path: t.path, fp: m[1], sym: m[2] || null,
                 code: m[3] || null, firstId: first.databaseId, firstBody: first.body, lastStatus });
    }
    if (!rt.pageInfo.hasNextPage) break;
    after = rt.pageInfo.endCursor;
  }
  return out;
}

// Findings still open on the PR, for the next review prompt (M7). Skips threads a person
// resolved, threads the bot already called addressed, and comments from before M7 (no hashes).
// The message is Claude's earlier text: llm_review.py treats it as untrusted.
function previousFindings(threads) {
  const out = [];
  for (const t of threads) {
    if (t.isResolved || t.lastStatus === 'addressed' || !t.sym || !t.code) continue;
    const parts = t.firstBody.split('\n\n');
    const h = (parts[0] || '').match(HEADER_RE);
    if (!h) continue;
    out.push({ path: t.path, fp: t.fp, sym: t.sym, code: t.code, category: h[1], severity: h[2],
               message: (parts[1] || '').replace(/\s+/g, ' ').trim().slice(0, MAX_MESSAGE) });
    if (out.length >= MAX_PREVIOUS) break;
  }
  return out;
}

module.exports = { MARKER, MARK_RE, BOTS, botThreads, previousFindings };
