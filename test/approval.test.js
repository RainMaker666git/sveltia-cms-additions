import assert from 'node:assert/strict';
import { beforeEach, test } from 'node:test';

import { isAllowedGraphQL, seal, unseal, withApproval } from '../src/approval.js';

const env = { ADMIN_SECRET: 'a secret for the tests' }, REPO = 'shop/site', REAL = 'ghs_real';
const git = { kind: 'installation', provider: 'github', token: REAL, repository: REPO, expires_at: new Date(Date.now() + 3600e3).toISOString() };
let role, sent, files;
const service = { async fetch(request) {
  const { pathname } = new URL(request.url);
  if (/session$/.test(decodeURIComponent(pathname))) return Response.json({ user: { role }, git });
  if (/token$/.test(pathname)) return Response.json({ access_token: REAL, refresh_token: 'session', user: { role }, git });
  return Response.json({ reached: pathname });
} };
const github = async (url, options = {}) => {
  sent.push({ url, method: options.method ?? 'GET', auth: options.headers.get('Authorization'), body: options.body });
  return /\/files\?/.test(url) ? Response.json(files) : Response.json({ ok: true });
};
const worker = withApproval(service, github);
const call = (path, options) => worker.fetch(new Request(`https://cms.example${path}`, options), env, {});
const tokenOf = async () => (await (await call('/v1/auth/session')).json()).git.token;
const gh = async (method, path, body, token) => call(`/gh/api/v3${path}`, { method, headers: { Authorization: `token ${token ?? await tokenOf()}` }, ...(body ? { body: JSON.stringify(body) } : {}) });
const graphql = async (query, input) => call('/gh/api/graphql', { method: 'POST', headers: { Authorization: `token ${await tokenOf()}` }, body: JSON.stringify({ query, variables: { input } }) });
const base = `/repos/${REPO}`;
beforeEach(() => { role = 'editor'; sent = []; files = [{ filename: 'content/articles/a.json' }]; });

test('an editor never sees the GitHub token, an admin does', async () => {
  for (const path of ['/v1/auth/session', '/v1/auth/%73ession', '/v1/auth/token']) {
    const text = await (await call(path)).text();
    assert.ok(!text.includes(REAL), path);
    assert.match(text, /sealed\./);
  }
  role = 'viewer';
  assert.ok(!(await (await call('/v1/auth/session')).text()).includes(REAL));
  role = undefined;
  assert.ok(!(await (await call('/v1/auth/session')).text()).includes(REAL));
  role = 'admin';
  assert.equal(await tokenOf(), REAL);
});

test('a sealed token opens only with the same secret, unchanged and in time', async () => {
  const content = { token: REAL, repository: REPO, expires: Date.now() + 1000 }, sealed = await seal(content, 'one');
  assert.equal((await unseal(sealed, 'one')).token, REAL);
  assert.equal(await unseal(sealed, 'two'), null);
  assert.equal(await unseal(`${sealed.slice(0, -2)}AA`, 'one'), null);
  assert.equal(await unseal('sealed.x', 'one'), null);
  assert.equal(await unseal(await seal({ ...content, expires: Date.now() - 1 }, 'one'), 'one'), null);
  assert.equal((await gh('GET', base, undefined, 'sealed.a.b')).status, 401);
  assert.equal((await call(`/gh/api/v3${base}`)).status, 401);
});

test('an editor can read, and submit content on a cms branch', async () => {
  const allowed = [
    ['GET', `${base}/git/trees/main?recursive=1`],
    ['POST', `${base}/git/blobs`, { content: 'eA==', encoding: 'base64' }],
    ['POST', `${base}/git/trees`, { base_tree: 'abc', tree: [{ path: 'content/pages/home.json', mode: '100644', type: 'blob', content: '{}' }, { path: 'public/media/uploads/anh-1.webp', mode: '100644', type: 'blob', sha: null }] }],
    ['POST', `${base}/git/commits`, { message: 'x', tree: 'abc', parents: ['def'] }],
    ['PATCH', `${base}/git/refs/heads/cms/pages/home`, { sha: 'abc', force: false }],
    ['PATCH', `${base}/git/refs/heads/cms%2Fpages%2Fhome`, { sha: 'abc', force: false }],
    ['POST', `${base}/pulls`, { title: 'x', head: 'cms/pages/home', base: 'main', draft: true, body: '' }],
    ['PATCH', `${base}/issues/3`, { labels: ['sveltia-cms/pending_review'] }],
    ['POST', `${base}/issues/3/labels`, { labels: ['sveltia-cms/draft'] }],
    ['PATCH', `${base}/pulls/3`, { state: 'closed' }],
    ['DELETE', `${base}/git/refs/heads/cms/pages/home`],
  ];
  for (const [method, path, body] of allowed) {
    const response = await gh(method, path, body);
    assert.equal(response.status, 200, `${method} ${path}`);
    assert.equal(sent.at(-1).auth, `Bearer ${REAL}`);
    assert.equal(sent.at(-1).url, `https://api.github.com${path}`);
    assert.ok(!(await response.text()).includes(REAL));
  }
});

test('an editor cannot publish, touch the live branch or change anything but content', async () => {
  const tree = (path, more = {}) => ({ base_tree: 'abc', tree: [{ path, mode: '100644', type: 'blob', content: 'x', ...more }] });
  const refused = [
    ['PUT', `${base}/pulls/3/merge`, { sha: 'abc' }],
    ['POST', `${base}/merges`, { base: 'main', head: 'cms/x' }],
    ['PUT', `${base}/contents/content/pages/home.json`, { message: 'x', content: '', branch: 'main' }],
    ['PATCH', `${base}/git/refs/heads/main`, { sha: 'abc' }],
    ['PATCH', `${base}/git/refs/heads/cms/../main`, { sha: 'abc' }],
    ['PATCH', `${base}/git/refs/heads/cms%2F..%2Fmain`, { sha: 'abc' }],
    ['PATCH', `${base}/git/refs/heads/cms/%2e%2e/main`, { sha: 'abc' }],
    ['POST', `${base}/git/refs`, { ref: 'refs/heads/main2', sha: 'abc' }],
    ['DELETE', `${base}/git/refs/heads/main`],
    ['POST', `${base}/git/trees`, tree('package.json')],
    ['POST', `${base}/git/trees`, tree('content/../package.json')],
    ['POST', `${base}/git/trees`, tree('content/pages/home.ts')],
    ['POST', `${base}/git/trees`, tree('public/media/uploads/x.html')],
    ['POST', `${base}/git/trees`, tree('content/x.json', { mode: '120000' })],
    ['POST', `${base}/git/trees`, tree('content/x.json', { type: 'tree' })],
    ['POST', `${base}/git/trees`],
    ['POST', `${base}/pulls`, { title: 'x', head: 'other', base: 'main' }],
    ['PATCH', `${base}/pulls/3`, { base: 'cms/x' }],
    ['PATCH', `${base}/issues/3`, { labels: [], state: 'closed' }],
    ['PATCH', base, { private: false }],
    ['DELETE', base],
    ['POST', `${base}/dispatches`, { event_type: 'x' }],
    ['GET', '/repos/shop/other'],
    ['GET', '/user/repos'],
  ];
  for (const [method, path, body] of refused) assert.equal((await gh(method, path, body)).status, 403, `${method} ${path}`);
  assert.deepEqual(sent, []);
});

const COMMIT = 'mutation($input: CreateCommitOnBranchInput!) {\n createCommitOnBranch(input: $input) { commit { oid committedDate file_0: file(path: "content/a.json") { oid } } } }';
const commit = (over = {}) => ({ branch: { repositoryNameWithOwner: REPO, branchName: 'cms/pages/home' }, message: { headline: 'x' }, expectedHeadOid: 'a', fileChanges: { additions: [{ path: 'content/a.json', contents: '' }] }, ...over });
test('GraphQL changes follow the same rules', async () => {
  assert.equal((await graphql(COMMIT, commit())).status, 200);
  assert.equal((await graphql('query($owner: String!) { repository(owner: $owner, name: "x") { id } }')).status, 200);
  assert.equal((await graphql('mutation($input: CreateRefInput!) { createRef(input: $input) { ref { name } } }', { name: 'refs/heads/cms/pages/home', oid: 'a', repositoryId: 'r' })).status, 200);
  assert.equal((await graphql('mutation($input: MarkPullRequestReadyForReviewInput!) { markPullRequestReadyForReview(input: $input) { pullRequest { isDraft } } }', { pullRequestId: 'x' })).status, 200);
  const before = sent.length, refused = [
    [COMMIT, commit({ branch: { repositoryNameWithOwner: REPO, branchName: 'main' } })],
    [COMMIT, commit({ branch: { id: 'node' } })],
    [COMMIT, commit({ branch: { repositoryNameWithOwner: 'shop/other', branchName: 'cms/x' } })],
    [COMMIT, commit({ fileChanges: { deletions: [{ path: 'package.json' }] } })],
    ['mutation($input: CreateRefInput!) { createRef(input: $input) { ref { name } } }', { name: 'refs/heads/main', oid: 'a' }],
    ['mutation($input: EnablePullRequestAutoMergeInput!) { enablePullRequestAutoMerge(input: $input) { clientMutationId } }', { pullRequestId: 'x' }],
    ['mutation($input: MergePullRequestInput!) { mergePullRequest(input: $input) { clientMutationId } }', { pullRequestId: 'x' }],
    ['mutation($input: CreateRefInput!) { createRef(input: $input) { ref { name } } mergePullRequest(input: {pullRequestId: "x"}) { clientMutationId } }', { name: 'refs/heads/cms/x' }],
    ['mutation($input: CreateRefInput!) { createRef(input: $input) { ref { name } } } mutation b { mergePullRequest(input: {pullRequestId: "x"}) { clientMutationId } }', { name: 'refs/heads/cms/x' }],
    ['query a { viewer { login } } # "\n mutation b { mergePullRequest(input: {pullRequestId: "x"}) { clientMutationId } }'],
    ['mutation { mergePullRequest(input: {pullRequestId: "x"}) { clientMutationId } }'],
  ];
  for (const [query, input] of refused) assert.equal((await graphql(query, input)).status, 403, query);
  assert.equal(sent.length, before);
  assert.equal(isAllowedGraphQL(undefined, REPO), false);
});

test('an admin publishes a reviewed commit, if it holds content only', async () => {
  role = 'admin';
  assert.equal((await gh('PUT', `${base}/pulls/3/merge`, { sha: 'abc', merge_method: 'merge' })).status, 200);
  assert.deepEqual(sent.map(({ method, url }) => [method, url.split(REPO)[1]]), [['GET', '/pulls/3/files?per_page=100&page=1'], ['PUT', '/pulls/3/merge']]);
  assert.equal((await gh('PUT', `${base}/pulls/3/merge`, {})).status, 422);
  files = [{ filename: 'content/a.json' }, { filename: 'package.json' }];
  assert.equal((await gh('PUT', `${base}/pulls/3/merge`, { sha: 'abc' })).status, 403);
  files = [{ filename: 'content/a.json', previous_filename: 'lib/a.ts' }];
  assert.equal((await gh('PUT', `${base}/pulls/3/merge`, { sha: 'abc' })).status, 403);
  assert.equal(sent.filter(({ method }) => method === 'PUT').length, 1);
  assert.equal((await gh('PATCH', `${base}/git/refs/heads/main`, { sha: 'abc', force: false })).status, 200);
});

test('only an admin schedules, because the service publishes scheduled entries by itself', async () => {
  const put = (path) => call(path, { method: 'PUT', headers: { Authorization: 'Bearer session' }, body: '{}' });
  for (const path of ['/v1/schedules', '/v1/%73chedules', '/t/shop/v1/schedules']) assert.equal((await put(path)).status, 403, path);
  role = 'admin';
  assert.equal((await (await put('/v1/schedules')).json()).reached, '/v1/schedules');
});

test('the browser may call it from the CMS page', async () => {
  const response = await call(`/gh/api/v3${base}`, { method: 'OPTIONS', headers: { Origin: 'https://shop.example', 'Access-Control-Request-Headers': 'authorization,x-github-api-version' } });
  assert.equal(response.status, 204);
  assert.equal(response.headers.get('Access-Control-Allow-Headers'), 'authorization,x-github-api-version');
  assert.deepEqual(await (await call('/gh/api/')).json(), { approval: 1 });
  assert.equal((await gh('GET', base)).headers.get('Access-Control-Allow-Origin'), '*');
});
