// Editors submit, admins publish.
//
// Sveltia CMS Additions gives editors and admins the same GitHub token, which can write to every branch, and GitHub Free
// has no branch rules for private repositories. This file sits in front of the service and closes that gap:
//
// 1. Whoever isn't an admin never gets the GitHub token. The service's answer carries a sealed copy only this Worker can
//    open, so the token can't be taken out of the browser and used elsewhere.
// 2. The CMS sends its GitHub requests to /gh (`api_root` in its configuration). A sealed token may read the repository,
//    and write content files to `cms/*` branches and their pull requests. Nothing else, and never the live branch.
// 3. An admin's requests pass, but a pull request that touches anything besides content can't be merged from the CMS.

const GITHUB = 'https://api.github.com';
const PREFIX = '/gh/api/';
const SEAL = 'sealed.';
/** Files the CMS manages. Anything else, such as code, never comes from an editor. */
const CONTENT = [/^content\/[^/].*\.json$/, /^public\/media\/uploads\/[^/].*\.(webp|jpe?g|png|gif|svg|avif|mp4|webm|pdf)$/i];
const LIVE_BRANCH = 'main';
const REFUSED = 'Tài khoản biên tập viên chỉ gửi bài để duyệt. Quản trị viên duyệt thì bài mới lên web.';

const encoder = new TextEncoder();
const toBase64Url = (bytes) => btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join('')).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
const fromBase64Url = (text) => Uint8Array.from(atob(text.replaceAll('-', '+').replaceAll('_', '/')), (char) => char.charCodeAt(0));

/** @param {string} secret The Worker's ADMIN_SECRET, from which this key is derived for this one use. */
async function sealingKey(secret) {
  const base = await crypto.subtle.importKey('raw', encoder.encode(secret), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: encoder.encode('cms-approval/github-token/v1') }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

/** @param {{ token: string, repository: string, expires: number }} content */
export async function seal(content, secret) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await sealingKey(secret), encoder.encode(JSON.stringify(content)));
  return `${SEAL}${toBase64Url(iv)}.${toBase64Url(new Uint8Array(data))}`;
}

/** @returns {Promise<{ token: string, repository: string } | null>} `null` if it was changed, made up or has expired. */
export async function unseal(sealed, secret) {
  try {
    const [iv, data] = sealed.slice(SEAL.length).split('.').map(fromBase64Url);
    const content = JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, await sealingKey(secret), data)));
    return content.expires > Date.now() ? content : null;
  } catch { return null; }
}

const isContent = (path) => typeof path === 'string' && !/(^|\/)\.{0,2}(\/|$)|[\\\0-\x1f]/.test(path) && CONTENT.some((pattern) => pattern.test(path));
const isDraftBranch = (branch) => typeof branch === 'string' && /^cms\/[^\s~^:?*[\\\x00-\x1f]+$/.test(branch) && !/\.\.|\/\/|\/$|@\{/.test(branch);
const only = (body, ...keys) => body !== null && typeof body === 'object' && !Array.isArray(body) && Object.keys(body).every((key) => keys.includes(key));

/** Writes an editor's CMS makes over REST: method, path below the repository, and what the body must look like. */
const REST_WRITES = [
  ['POST', /^\/git\/blobs$/],
  ['POST', /^\/git\/trees$/, (body) => only(body, 'base_tree', 'tree') && typeof body.base_tree === 'string' && Array.isArray(body.tree) && body.tree.every((file) => file?.type === 'blob' && file.mode === '100644' && isContent(file.path))],
  ['POST', /^\/git\/commits$/],
  ['PATCH', /^\/git\/refs\/heads\/(.+)$/, (body, [branch]) => isDraftBranch(branch) && only(body, 'sha', 'force')],
  ['DELETE', /^\/git\/refs\/heads\/(.+)$/, (body, [branch]) => isDraftBranch(branch)],
  ['POST', /^\/pulls$/, (body) => only(body, 'title', 'head', 'base', 'draft', 'body') && isDraftBranch(body.head) && body.base === LIVE_BRANCH],
  ['PATCH', /^\/pulls\/\d+$/, (body) => only(body, 'title', 'body', 'state')],
  ['PATCH', /^\/issues\/\d+$/, (body) => only(body, 'labels')],
  ['POST', /^\/issues\/\d+\/labels$/, (body) => only(body, 'labels')],
];

/** GraphQL changes an editor's CMS makes. */
const MUTATIONS = {
  createRef: ({ name }) => typeof name === 'string' && name.startsWith('refs/heads/') && isDraftBranch(name.slice('refs/heads/'.length)),
  createCommitOnBranch: ({ branch, fileChanges = {} }, repository) => only(branch, 'repositoryNameWithOwner', 'branchName') && branch.repositoryNameWithOwner?.toLowerCase() === repository.toLowerCase() && isDraftBranch(branch.branchName)
    && only(fileChanges, 'additions', 'deletions') && [...(fileChanges.additions ?? []), ...(fileChanges.deletions ?? [])].every(({ path }) => isContent(path)),
  convertPullRequestToDraft: () => true,
  markPullRequestReadyForReview: () => true,
};

/** A query without the word "mutation" can't change anything. With it, the whole text must be one known change. */
export function isAllowedGraphQL(body, repository) {
  const query = body?.query;
  if (typeof query !== 'string') return false;
  if (!/mutation|subscription/i.test(query)) return true;
  const text = query.replace(/"(?:[^"\\\n\r]|\\.)*"/g, "''");
  if (/["#]|\.\.\./.test(text)) return false;
  const [, name, rest] = text.match(/^\s*mutation\s*\(\s*\$input\s*:\s*\w+!\s*\)\s*\{\s*(\w+)\s*\(\s*input\s*:\s*\$input\s*\)\s*(\{[\s\S]*)$/) ?? [];
  if (!name || !Object.hasOwn(MUTATIONS, name)) return false;
  // One field only: after its own closing brace, nothing but the closing brace of the mutation.
  let depth = 0, end = 0;
  for (; end < rest.length; end += 1) { if (rest[end] === '{') depth += 1; if (rest[end] === '}') depth -= 1; if (!depth) break; }
  if (!/^\}\s*\}\s*$/.test(rest.slice(end))) return false;
  const input = body.variables?.input;
  return input !== null && typeof input === 'object' && MUTATIONS[name](input, repository);
}

const cors = (request) => ({
  'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE', 'Access-Control-Max-Age': '600',
  'Access-Control-Allow-Headers': request.headers.get('Access-Control-Request-Headers') ?? 'Authorization, Content-Type',
});
const answer = (request, status, message) => Response.json({ message }, { status, headers: { ...cors(request), 'Cache-Control': 'no-store' } });
const parse = (text) => { try { return JSON.parse(text); } catch { return undefined; } };

/** GitHub requests of the CMS, on behalf of whoever holds the token. */
async function gateway(request, env, github) {
  // Tokens travel in a header, never in a cookie, so any page may ask, and gets nothing without one.
  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors(request) });
  // The CMS asks this first, to know that the rules are in place.
  if (new URL(request.url).pathname === PREFIX) return Response.json({ approval: 1 }, { headers: cors(request) });
  const url = new URL(request.url), [, api, path = ''] = url.pathname.slice(PREFIX.length).match(/^(v3|graphql)(\/.*)?$/) ?? [];
  const [, given] = request.headers.get('Authorization')?.match(/^(?:token|bearer) (\S+)$/i) ?? [];
  if (!api) return answer(request, 404, 'Not Found');
  if (!given) return answer(request, 401, 'Requires authentication');
  const sealed = given.startsWith(SEAL), editor = sealed ? await unseal(given, env.ADMIN_SECRET) : null;
  if (sealed && !editor) return answer(request, 401, 'Bad credentials');

  let decoded;
  try { decoded = decodeURIComponent(path); } catch { return answer(request, 400, 'Bad request'); }
  const [, repository, below = ''] = decoded.match(/^\/repos\/([^/]+\/[^/]+)(\/.*)?$/) ?? [];
  const reading = request.method === 'GET';
  let body = reading ? undefined : request.body;

  const headers = new Headers({ 'User-Agent': 'cms-approval-gateway', Authorization: `Bearer ${editor?.token ?? given}` });
  for (const name of ['Accept', 'Content-Type', 'X-GitHub-Api-Version', 'If-None-Match', 'If-Modified-Since']) if (request.headers.has(name)) headers.set(name, request.headers.get(name));

  if (editor && api === 'graphql') {
    body = await request.text();
    if (request.method !== 'POST' || !isAllowedGraphQL(parse(body), editor.repository)) return answer(request, 403, REFUSED);
  } else if (editor) {
    if (repository?.toLowerCase() !== editor.repository.toLowerCase() || /(^|\/)\.\.?(\/|$)|\/\//.test(decoded)) return answer(request, 403, REFUSED);
    if (!reading) {
      const known = REST_WRITES.find(([method, pattern]) => method === request.method && pattern.test(below));
      if (!known) return answer(request, 403, REFUSED);
      const [, pattern, check] = known;
      if (check) {
        body = await request.text();
        if (!check(body ? parse(body) : undefined, pattern.exec(below).slice(1))) return answer(request, 403, REFUSED);
      }
    }
  } else if (request.method === 'PUT' && /^\/pulls\/\d+\/merge$/.test(below)) {
    body = await request.text();
    const refusal = await checkMerge(parse(body), `${GITHUB}${path.replace(/\/merge$/, '')}`, headers, github);
    if (refusal) return answer(request, refusal.status, refusal.message);
  }

  const response = await github(`${GITHUB}${api === 'graphql' ? '/graphql' : `${path}${url.search}`}`, { method: request.method, headers, ...(body ? { body, ...(body instanceof ReadableStream ? { duplex: 'half' } : {}) } : {}), redirect: 'manual' });
  const forwarded = new Response(response.body, response);
  for (const [name, value] of Object.entries(cors(request))) forwarded.headers.set(name, value);
  return forwarded;
}

/** Approving publishes what the pull request holds at that moment, so it has to be the reviewed commit, and content only. */
async function checkMerge(body, pull, headers, github) {
  if (!body?.sha) return { status: 422, message: 'Missing the reviewed commit.' };
  for (let page = 1; page <= 10; page += 1) {
    const response = await github(`${pull}/files?per_page=100&page=${page}`, { headers });
    if (!response.ok) return { status: response.status, message: 'Could not read the files of this pull request.' };
    const files = await response.json();
    if (files.some(({ filename, previous_filename: previous }) => !isContent(filename) || (previous && !isContent(previous)))) return { status: 403, message: 'Bài gửi duyệt này có tệp không phải nội dung web, nên không duyệt được trong CMS. Hãy báo người làm kỹ thuật.' };
    if (files.length < 100) return undefined;
  }
  return { status: 403, message: 'Too many files.' };
}

/** Swap the GitHub token in a sign-in answer for a sealed one, unless it goes to an admin. */
async function sealAnswer(response, secret) {
  if (!response.headers.get('Content-Type')?.includes('application/json')) return response;
  const text = await response.text(), body = parse(text), { git, user } = body ?? {};
  const headers = new Headers(response.headers);
  headers.delete('Content-Length');
  if (!git?.token || user?.role === 'admin') return new Response(text, { status: response.status, headers });
  const token = await seal({ token: git.token, repository: git.repository, expires: Date.parse(git.expires_at) }, secret);
  return new Response(JSON.stringify({ ...body, git: { ...git, token }, ...('access_token' in body ? { access_token: token } : {}) }), { status: response.status, headers });
}

/**
 * Put the approval rules in front of the service.
 * @param {{ fetch: (request: Request, env: any, ctx: any) => Promise<Response> }} service
 * @param {typeof fetch} [github] For the tests.
 */
export const withApproval = (service, github = (...args) => fetch(...args)) => ({
  async fetch(request, env, ctx) {
    const { pathname } = new URL(request.url);
    if (pathname.startsWith(PREFIX)) return gateway(request, env, github);
    let path;
    // The service decodes addresses too, so "/v1/%73chedules" is the same page to it.
    try { path = decodeURIComponent(pathname).toLowerCase(); } catch { return answer(request, 400, 'Bad request'); }
    // The service merges scheduled entries by itself, for editors too, which would skip the approval.
    if (path.includes('/v1/schedules') && !['GET', 'DELETE', 'OPTIONS'].includes(request.method)) {
      const session = await service.fetch(new Request(new URL(`${pathname.match(/^\/t\/[^/]+(?=\/)/)?.[0] ?? ''}/v1/auth/session`, request.url), { headers: { Authorization: request.headers.get('Authorization') ?? '' } }), env, ctx);
      if (!session.ok || (await session.json()).user?.role !== 'admin') return answer(request, 403, REFUSED);
    }
    // Every answer is looked at, not only those of the sign-in pages, so no address can slip a token through.
    return sealAnswer(await service.fetch(request, env, ctx), env.ADMIN_SECRET);
  },
});
