const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { spawn, spawnSync } = require('child_process');
const assert = require('assert');
const { MockGitHub, seedRepository, exec } = require('./mock-github.cjs');

const base = 'http://127.0.0.1:3101';
const token = 'github_pat_real_personal_token';
let ownerKey = '';
let requestCount = 0;

function ownerHeaders(extra = {}) {
  return { 'x-keyroom-owner': ownerKey, ...extra };
}
function auth(key, extra = {}) {
  return { authorization: 'Bearer ' + key, ...extra };
}
async function api(pathname, options = {}) {
  requestCount++;
  const response = await fetch(base + pathname, options);
  return response;
}
async function json(pathname, options = {}) {
  const response = await api(pathname, options);
  const data = await response.json().catch(() => ({}));
  return { response, data };
}
async function createGrant(body) {
  const { response, data } = await json('/api/grants', {
    method: 'POST',
    headers: ownerHeaders({ 'content-type': 'application/json' }),
    body: JSON.stringify(body)
  });
  assert.equal(response.status, 201, JSON.stringify(data));
  return data;
}
async function approveRequest(id) {
  const { response, data } = await json('/api/pending/' + id, { headers: ownerHeaders() });
  assert.equal(response.status, 200, JSON.stringify(data));
  return json('/api/pending/' + id + '/approve', {
    method: 'POST',
    headers: ownerHeaders({ 'content-type': 'application/json' }),
    body: JSON.stringify({ fingerprint: data.approvalHash })
  });
}
async function denyRequest(id) {
  return json('/api/pending/' + id + '/deny', { method: 'POST', headers: ownerHeaders({ 'content-type': 'application/json' }), body: '{}' });
}
function git(args, cwd) {
  const result = spawnSync('git', args, { cwd, encoding: 'utf8' });
  if (result.status !== 0) throw new Error('git ' + args.join(' ') + '\n' + result.stderr);
  return result.stdout;
}
function run(command, args, options = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, options);
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', chunk => { stdout += chunk; });
    child.stderr.on('data', chunk => { stderr += chunk; });
    child.on('error', reject);
    child.on('close', code => resolve({ code, stdout, stderr }));
  });
}
function cloneArgs(key) {
  const basic = Buffer.from('keyroom:' + key).toString('base64');
  return ['-c', 'http.extraHeader=Authorization: Basic ' + basic, '-c', 'credential.helper='];
}
function commitFile(cwd, file, content, message) {
  const target = path.join(cwd, file);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, content);
  git(['add', '.'], cwd);
  git(['commit', '-m', message], cwd);
}
function sha(cwd, ref) {
  return git(['rev-parse', ref], cwd).trim();
}
function bareShow(bare, spec) {
  const result = spawnSync('git', ['--git-dir=' + bare, 'show', spec], { encoding: 'utf8' });
  return result.status === 0 ? result.stdout : null;
}
function bareRev(bare, ref) {
  const result = spawnSync('git', ['--git-dir=' + bare, 'rev-parse', ref], { encoding: 'utf8' });
  return result.status === 0 ? result.stdout.trim() : null;
}
function assertNoSecret(value, secrets) {
  const text = typeof value === 'string' ? value : JSON.stringify(value);
  for (const secret of secrets) assert(!text.includes(secret), 'secret leaked');
}

(async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'keyroom-integration-'));
  const bare = seedRepository(root, {
    'docs/note.md': 'hello\n',
    'docs/private/secret.txt': 'do not expose through file tool\n',
    'docs/delete.md': 'delete me\n',
    'src/code.js': 'console.log("original")\n',
    'docs/link': { symlink: 'private/secret.txt' }
  });
  const mock = new MockGitHub(root);
  await mock.listen(3102);
  const broker = spawn(process.execPath, ['-r', './tests/mock-fetch.cjs', 'server.js'], {
    env: {
      ...process.env,
      PORT: '3101',
      KEYROOM_GIT_UPSTREAM_ORIGIN: 'http://127.0.0.1:3102'
    },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  let brokerErrors = '';
  broker.stderr.on('data', chunk => { brokerErrors += chunk; });
  await new Promise((resolve, reject) => {
    broker.stdout.once('data', resolve);
    broker.once('error', reject);
  });
  try {
    let result = await json('/api/connect', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ token })
    });
    assert.equal(result.response.status, 200, JSON.stringify(result.data));
    assert.equal(result.response.headers.get('set-cookie'), null);
    assert.equal(result.response.headers.get('x-frame-options'), 'DENY');
    assert(result.response.headers.get('content-security-policy').includes("frame-ancestors 'none'"));
    assert(!result.response.headers.get('content-security-policy').includes("'unsafe-inline'"));
    assert(!require('fs').readFileSync('public/app.js', 'utf8').includes('style="'));
    const ownerPage = await api('/');
    const ownerHtml = await ownerPage.text();
    assert.equal(ownerPage.status, 200);
    assert(ownerHtml.includes('/app.js') && !ownerHtml.includes('/recipient.js'), 'owner page must load only the owner bundle');
    const recipientPage = await api('/access');
    const recipientHtml = await recipientPage.text();
    assert.equal(recipientPage.status, 200);
    assert(recipientHtml.includes('/recipient.js') && !recipientHtml.includes('/app.js'), 'recipient page must load only the recipient bundle');
    ownerKey = result.data.ownerKey;
    assert(ownerKey);
    assert.equal((await api('/api/session')).status, 401);
    assert.equal((await api('/api/session', { headers: ownerHeaders() })).status, 200);
    assert.equal((await api('/api/repos', { headers: { authorization: 'Bearer ' + token } })).status, 401);

    const grant = await createGrant({
      label: 'scoped',
      repos: ['tester/project'],
      branch: 'main',
      prefix: 'docs',
      blockedPaths: ['docs/private'],
      permissions: ['read', 'write', 'delete'],
      duration: 30,
      idle: 10
    });
    const key = grant.key;
    assert(grant.grant.approval);
    assert.equal(grant.grant.maxRequests, 1000);
    assert.equal(grant.grant.rateMax, 60);
    const keyAuth = auth(key);

    result = await json('/api/content?repo=tester%2Fproject&path=docs%2Fnote.md&branch=main', { headers: keyAuth });
    assert.equal(result.response.status, 200, JSON.stringify(result.data));
    assert.equal(Buffer.from(result.data.result.content, 'base64').toString(), 'hello\n');
    assert.equal((await api('/api/content?repo=tester%2Fproject&path=docs%2Fprivate%2Fsecret.txt&branch=main', { headers: keyAuth })).status, 403);
    assert.equal((await api('/api/content?repo=tester%2Fproject&path=docs%2Flink&branch=main', { headers: keyAuth })).status, 403);
    assert.equal((await api('/api/content?repo=tester%2Fproject&path=src%2Fcode.js&branch=main', { headers: keyAuth })).status, 403);
    assert.equal((await api('/api/content?repo=tester%2Fother&path=docs%2Fnote.md&branch=main', { headers: keyAuth })).status, 403);
    assert.equal((await api('/api/content?repo=tester%2Fproject&path=docs%2Fnote.md&branch=other', { headers: keyAuth })).status, 403);

    result = await json('/api/content', {
      method: 'PUT',
      headers: keyAuth,
      body: JSON.stringify({ repo: 'tester/project', branch: 'main', path: 'docs/new.md', content: '# New\n', message: 'Add documentation' })
    });
    assert.equal(result.response.status, 202, JSON.stringify(result.data));
    const fileRequestId = result.data.request_id;
    assert.equal((await json('/api/pending/' + fileRequestId + '/approve', {
      method: 'POST',
      headers: ownerHeaders({ 'content-type': 'application/json' }),
      body: '{}'
    })).response.status, 400);
    let review = await json('/api/pending/' + fileRequestId, { headers: ownerHeaders() });
    assert.equal(review.response.status, 200);
    assert.equal(review.data.newContent, '# New\n');
    assert.equal(review.data.oldContent, '');
    assert.match(review.data.baseHead, /^[a-f0-9]{40}$/);
    assert.match(review.data.proposedBlobSha, /^[a-f0-9]{40}$/);
    assert.equal((await json('/api/pending/' + fileRequestId + '/approve', {
      method: 'POST',
      headers: ownerHeaders({ 'content-type': 'application/json' }),
      body: JSON.stringify({ fingerprint: '0'.repeat(64) })
    })).response.status, 409);
    result = await approveRequest(fileRequestId);
    assert.equal(result.response.status, 200, JSON.stringify(result.data));
    assert.equal(bareShow(bare, 'main:docs/new.md'), '# New\n');
    assert.equal((await approveRequest(fileRequestId)).response.status, 404);

    result = await json('/api/content', {
      method: 'DELETE',
      headers: keyAuth,
      body: JSON.stringify({ repo: 'tester/project', branch: 'main', path: 'docs/delete.md', message: 'Delete documentation', sha: bareRev(bare, 'main') && require('crypto').createHash('sha1').update('blob 10\0delete me\n').digest('hex') })
    });
    assert.equal(result.response.status, 202, JSON.stringify(result.data));
    const deleteId = result.data.request_id;
    review = await json('/api/pending/' + deleteId, { headers: ownerHeaders() });
    assert.equal(review.data.oldContent, 'delete me\n');
    assert.match(review.data.targetSha, /^[a-f0-9]{40}$/);
    assert.match(review.data.diff, /delete me/);
    result = await approveRequest(deleteId);
    assert.equal(result.response.status, 200, JSON.stringify(result.data));
    assert.equal(bareShow(bare, 'main:docs/delete.md'), null);

    const autoGrant = await createGrant({
      label: 'automatic files',
      repos: ['tester/project'],
      branch: 'main',
      permissions: ['read', 'write', 'delete'],
      approval: false,
      duration: 30,
      idle: 10
    });
    const autoAuth = auth(autoGrant.key, { 'content-type': 'application/json' });
    result = await json('/api/content', {
      method: 'PUT',
      headers: autoAuth,
      body: JSON.stringify({ repo: 'tester/project', branch: 'main', path: 'docs/auto.txt', content: 'safe documentation\n', message: 'Automatic docs' })
    });
    assert.equal(result.response.status, 200, JSON.stringify(result.data));
    for (const file of ['src/code.js', '.github/workflows/build.yml', 'CODEOWNERS', 'package.json', '.env', 'id_rsa', 'Dockerfile']) {
      result = await json('/api/content', {
        method: 'PUT',
        headers: autoAuth,
        body: JSON.stringify({ repo: 'tester/project', branch: 'main', path: file, content: 'sample', message: 'Blocked automatic write' })
      });
      assert.equal(result.response.status, 403, file + ' ' + JSON.stringify(result.data));
    }
    result = await json('/api/content', {
      method: 'DELETE',
      headers: autoAuth,
      body: JSON.stringify({ repo: 'tester/project', branch: 'main', path: 'docs/auto.txt', message: 'Delete automatically' })
    });
    assert.equal(result.response.status, 403);
    result = await json('/api/content', {
      method: 'PUT',
      headers: autoAuth,
      body: JSON.stringify({ repo: 'tester/project', branch: 'main', path: 'docs/secret.md', content: '-----BEGIN PRIVATE KEY-----\nabc', message: 'Secret' })
    });
    assert.equal(result.response.status, 403);
    result = await json('/api/content', {
      method: 'PUT',
      headers: autoAuth,
      body: JSON.stringify({ repo: 'tester/project', branch: 'main', path: 'docs/bad.txt', content: '\ud800', message: 'Bad unicode' })
    });
    assert.equal(result.response.status, 403);

    const account = await createGrant({
      label: 'account',
      repos: [],
      permissions: [],
      accountActions: ['profile_name', 'create_repo'],
      accountApproval: false,
      privateOnly: true,
      duration: 30,
      idle: 10
    });
    const accountAuth = auth(account.key, { 'content-type': 'application/json' });
    result = await json('/api/account', {
      method: 'POST',
      headers: accountAuth,
      body: JSON.stringify({ action: 'profile_name', name: 'New Display Name' })
    });
    assert.equal(result.response.status, 200, JSON.stringify(result.data));
    assert.equal(mock.state.profileName, 'New Display Name');
    assert.deepEqual(result.data.result, { name: 'New Display Name' });
    assert.equal((await json('/api/account', {
      method: 'POST',
      headers: accountAuth,
      body: JSON.stringify({ action: 'create_repo', name: 'public-repo', private: false })
    })).response.status, 403);
    result = await json('/api/account', {
      method: 'POST',
      headers: accountAuth,
      body: JSON.stringify({ action: 'create_repo', name: 'private-repo', private: true })
    });
    assert.equal(result.response.status, 202, JSON.stringify(result.data));
    const repoRequestId = result.data.request_id;
    assert.equal(mock.state.repos.length, 0);
    result = await approveRequest(repoRequestId);
    assert.equal(result.response.status, 200, JSON.stringify(result.data));
    assert.equal(mock.state.repos[0].name, 'private-repo');
    assert.equal(mock.state.repos[0].private, true);

    const apiGrant = await createGrant({
      label: 'api exact',
      repos: ['tester/project'],
      permissions: [],
      apiApproval: true,
      apiRules: [
        { effect: 'allow', method: 'GET', service: 'api', match: 'prefix', path: '/repos/tester/project' },
        { effect: 'allow', method: 'POST', service: 'api', match: 'exact', path: '/repos/tester/project/issues' },
        { effect: 'block', method: 'DELETE', service: 'api', match: 'prefix', path: '/repos/tester/project/issues' },
        { effect: 'allow', method: 'POST', service: 'uploads', match: 'exact', path: '/repos/tester/project/releases/1/assets' }
      ],
      duration: 30,
      idle: 10
    });
    const apiAuth = auth(apiGrant.key);
    result = await json('/github/repos/tester/project/issues?state=open', { headers: apiAuth });
    assert.equal(result.response.status, 200, JSON.stringify(result.data));
    assert.equal(result.data.githubAuth, true);
    assert.equal((await api('/github/repos/tester/project/issues/3', { method: 'DELETE', headers: apiAuth })).status, 403);
    assert.equal((await api('/github/repos/tester/project/issues/3/', { method: 'DELETE', headers: apiAuth })).status, 403, 'trailing slashes must not bypass blocks');
    assert.equal((await api('/github/repos/TESTER/PROJECT/ISSUES/3', { method: 'DELETE', headers: apiAuth })).status, 403);
    assert.equal((await api('/github/repos/tester/other', { headers: apiAuth })).status, 403);
    assert.equal((await api('/github/user', { headers: apiAuth })).status, 403);
    assert.equal((await api('/github/repos/tester/project/contents/docs/note.md', { headers: apiAuth })).status, 403);
    assert.equal((await api('/github/repos/tester%2fproject', { headers: apiAuth })).status, 400);
    assert.equal((await api('/github/repos/tester/project/issues/3', { method: 'PATCH', headers: apiAuth, body: '{}' })).status, 403);
    const beforeApiWrites = mock.requests.filter(r => r.method === 'POST' && r.path === '/repos/tester/project/issues').length;
    result = await json('/github/repos/tester/project/issues', {
      method: 'POST',
      headers: { ...apiAuth, 'content-type': 'application/json' },
      body: JSON.stringify({ title: 'Approved issue', body: 'Exact body' })
    });
    assert.equal(result.response.status, 202, JSON.stringify(result.data));
    assert.equal(mock.requests.filter(r => r.method === 'POST' && r.path === '/repos/tester/project/issues').length, beforeApiWrites);
    const apiPendingId = result.data.request_id;
    review = await json('/api/pending/' + apiPendingId, { headers: ownerHeaders() });
    assert.equal(review.data.method, 'POST');
    assert.equal(review.data.target, '/repos/tester/project/issues');
    assert.equal(review.data.body, JSON.stringify({ title: 'Approved issue', body: 'Exact body' }));
    assert.equal(review.data.bodySha256, crypto.createHash('sha256').update(JSON.stringify({ title: 'Approved issue', body: 'Exact body' })).digest('hex'));
    result = await approveRequest(apiPendingId);
    assert.equal(result.response.status, 200, JSON.stringify(result.data));
    assert.equal(result.data.result.status, 201);
    const apiResult = JSON.parse(Buffer.from(result.data.result.bodyBase64, 'base64').toString());
    assert.deepEqual(apiResult.body, { title: 'Approved issue', body: 'Exact body' });
    assert.equal(apiResult.githubAuth, true);
    assert.deepEqual(mock.state.lastWrite.body, { title: 'Approved issue', body: 'Exact body' });

    const autoApi = await createGrant({
      label: 'api automatic',
      repos: ['tester/project'],
      permissions: [],
      apiApproval: false,
      apiRules: [
        { effect: 'allow', method: 'POST', service: 'api', match: 'prefix', path: '/repos/tester/project' },
        { effect: 'allow', method: 'PATCH', service: 'api', match: 'prefix', path: '/repos/tester/project' },
        { effect: 'allow', method: 'POST', service: 'uploads', match: 'prefix', path: '/repos/tester/project' }
      ],
      duration: 30,
      idle: 10
    });
    const autoApiAuth = auth(autoApi.key, { 'content-type': 'application/json' });
    result = await json('/github/repos/tester/project/issues', {
      method: 'POST',
      headers: autoApiAuth,
      body: JSON.stringify({ title: 'Automatic issue' })
    });
    assert.equal(result.response.status, 201, JSON.stringify(result.data));
    assert.deepEqual(mock.state.lastWrite.body, { title: 'Automatic issue' });
    result = await json('/github/repos/tester/project/issues', {
      method: 'POST',
      headers: autoApiAuth,
      body: JSON.stringify({ title: 'Extra', unknown: true })
    });
    assert.equal(result.response.status, 403);
    assert.equal((await api('/github/repos/tester/project/issues/1', { method: 'PATCH', headers: autoApiAuth, body: '{}' })).status, 403);
    assert.equal((await api('/github/repos/tester/project/pulls', { method: 'POST', headers: autoApiAuth, body: JSON.stringify({ title: 'Blocked branch PR', head: 'feature', base: 'main', body: 'x' }) })).status, 403, 'automatic pull requests must respect branch controls');
    assert.equal((await api('/github/repos/tester/project/pulls/1/reviews', { method: 'POST', headers: autoApiAuth, body: JSON.stringify({ body: 'Approve this', event: 'APPROVE' }) })).status, 403, 'automatic reviews must not approve changes');
    assert.equal((await api('/uploads/repos/tester/project/releases/1/assets', { method: 'POST', headers: autoApiAuth, body: 'abc' })).status, 403);

    const contentsGrant = await createGrant({
      label: 'api contents',
      repos: ['tester/project'],
      permissions: [],
      apiSensitive: true,
      apiRules: [{ effect: 'allow', method: 'GET', service: 'api', match: 'prefix', path: '/repos/tester/project/contents' }],
      duration: 30,
      idle: 10
    });
    const contentsAuth = auth(contentsGrant.key);
    assert.equal((await api('/github/repos/tester/project/contents/docs/note.md?ref=main', { headers: contentsAuth })).status, 200);
    assert.equal((await api('/github/repos/tester/project/contents/docs/link?ref=main', { headers: contentsAuth })).status, 403, 'contents API must reject symlinks');
    assert.equal((await api('/github/repos/tester/project/contents/docs/note.md?ref=v1', { headers: contentsAuth })).status, 403, 'contents API must enforce branch scope and reject tag refs');

    const adminGrant = await createGrant({
      label: 'admin gates',
      repos: ['tester/project'],
      permissions: [],
      apiAccount: true,
      apiSensitive: false,
      apiApproval: false,
      apiRules: [
        { effect: 'allow', method: '*', service: 'api', match: 'prefix', path: '/' }
      ],
      duration: 30,
      idle: 10
    });
    const adminAuth = auth(adminGrant.key, { 'content-type': 'application/json' });
    assert.equal((await api('/github/user', { headers: adminAuth })).status, 200);
    assert.equal((await api('/github/user/keys', { headers: adminAuth })).status, 403);
    assert.equal((await api('/github/repos/tester/project/actions/secrets', { headers: adminAuth })).status, 403);
    assert.equal((await api('/github/repos/tester/project/git/refs/heads/main', { headers: adminAuth })).status, 403);
    assert.equal((await api('/github/repos/tester/project', { method: 'PATCH', headers: adminAuth, body: '{}' })).status, 403);
    assert.equal((await api('/github/repos/tester/project', { method: 'DELETE', headers: adminAuth })).status, 403);
    assert.equal((await api('/github/orgs/example/repos', { headers: adminAuth })).status, 403);

    const sensitiveGrant = await createGrant({
      label: 'sensitive api',
      repos: ['tester/project'],
      permissions: [],
      apiAccount: true,
      apiSensitive: true,
      apiApproval: false,
      apiRules: [
        { effect: 'allow', method: 'GET', service: 'api', match: 'prefix', path: '/' },
        { effect: 'allow', method: 'PATCH', service: 'api', match: 'exact', path: '/repos/tester/project' }
      ],
      duration: 30,
      idle: 10
    });
    const sensitiveAuth = auth(sensitiveGrant.key, { 'content-type': 'application/json' });
    assert.equal((await api('/github/user/keys', { headers: sensitiveAuth })).status, 200);
    assert.equal((await api('/github/repos/tester/project/actions/secrets', { headers: sensitiveAuth })).status, 200);
    assert.equal((await api('/github/repos/tester/project', { method: 'PATCH', headers: sensitiveAuth, body: '{}' })).status, 403, 'sensitive writes still need manual approval when approval is off');

    const uploadGrant = await createGrant({
      label: 'upload',
      repos: ['tester/project'],
      permissions: [],
      apiApproval: true,
      apiRules: [{ effect: 'allow', method: 'POST', service: 'uploads', match: 'exact', path: '/repos/tester/project/releases/1/assets' }],
      duration: 30,
      idle: 10
    });
    result = await json('/uploads/repos/tester/project/releases/1/assets?name=a.bin', {
      method: 'POST',
      headers: auth(uploadGrant.key, { 'content-type': 'application/octet-stream' }),
      body: Buffer.from([0, 1, 2, 255])
    });
    assert.equal(result.response.status, 202, JSON.stringify(result.data));
    const uploadId = result.data.request_id;
    review = await json('/api/pending/' + uploadId, { headers: ownerHeaders() });
    assert.equal(review.data.bodySize, 4);
    assert.equal(review.data.bodySha256, crypto.createHash('sha256').update(Buffer.from([0, 1, 2, 255])).digest('hex'));
    assert(review.data.warnings.some(x => /Binary upload/.test(x)));
    result = await approveRequest(uploadId);
    assert.equal(result.response.status, 200, JSON.stringify(result.data));
    assert.deepEqual([...mock.state.uploads[0].body], [0, 1, 2, 255]);

    const graphql = await createGrant({
      label: 'graphql',
      repos: ['tester/project'],
      permissions: [],
      apiAccount: true,
      apiSensitive: true,
      apiApproval: true,
      graphql: true,
      apiRules: [{ effect: 'allow', method: 'POST', service: 'api', match: 'exact', path: '/graphql' }],
      duration: 30,
      idle: 10
    });
    result = await json('/github/graphql', {
      method: 'POST',
      headers: auth(graphql.key, { 'content-type': 'application/json' }),
      body: JSON.stringify({ query: 'query { viewer { login } }' })
    });
    assert.equal(result.response.status, 202, JSON.stringify(result.data));
    const graphqlId = result.data.request_id;
    review = await json('/api/pending/' + graphqlId, { headers: ownerHeaders() });
    assert(review.data.warnings.some(x => /GraphQL/.test(x)));
    result = await approveRequest(graphqlId);
    assert.equal(result.response.status, 200, JSON.stringify(result.data));
    assert.equal(mock.state.graphql.length, 1);

    const gitGrant = await createGrant({
      label: 'git',
      repos: ['tester/project'],
      permissions: [],
      gitRead: true,
      gitWrite: true,
      gitApproval: true,
      duration: 30,
      idle: 10
    });
    assert(gitGrant.grant.gitWrite);
    const gitWork = path.join(root, 'git-work');
    await run('git', [...cloneArgs(gitGrant.key), 'clone', base + '/git/tester/project.git', gitWork]).then(r => {
      assert.equal(r.code, 0, r.stderr);
    });
    assert.equal(fs.readFileSync(path.join(gitWork, 'docs/note.md'), 'utf8'), 'hello\n');
    assert.equal(fs.readFileSync(path.join(gitWork, 'docs/private/secret.txt'), 'utf8'), 'do not expose through file tool\n');
    git(['config', 'user.name', 'Test'], gitWork);
    git(['config', 'user.email', 'test@example.com'], gitWork);
    const oldHead = sha(gitWork, 'HEAD');
    commitFile(gitWork, 'docs/pushed.md', 'pushed\n', 'Push documentation');
    const newHead = sha(gitWork, 'HEAD');
    let push = await run('git', [...cloneArgs(gitGrant.key), 'push', 'origin', 'HEAD:refs/heads/main'], { cwd: gitWork });
    assert.notEqual(push.code, 0);
    assert.match(push.stderr, /Owner approval required/);
    const gitRequestId = push.stderr.match(/Request ID: ([A-Za-z0-9_-]+)/)[1];
    review = await json('/api/pending/' + gitRequestId, { headers: ownerHeaders() });
    assert.equal(review.response.status, 200, JSON.stringify(review.data));
    assert.equal(review.data.refs[0].old, oldHead);
    assert.equal(review.data.refs[0].new, newHead);
    assert.equal(review.data.commands[0].changes[0].path, 'docs/pushed.md');
    assert.match(review.data.commands[0].diff, /pushed/);
    assert.equal(bareRev(bare, 'main'), oldHead);
    result = await approveRequest(gitRequestId);
    assert.equal(result.response.status, 200, JSON.stringify(result.data));
    assert.equal(bareRev(bare, 'main'), newHead);
    assert.equal(bareShow(bare, 'main:docs/pushed.md'), 'pushed\n');
    assert.equal((await approveRequest(gitRequestId)).response.status, 404);

    git(['checkout', '-b', 'secret-branch'], gitWork);
    commitFile(gitWork, 'docs/secret-branch.md', 'only on a disallowed branch\n', 'Secret branch content');
    const secretHead = sha(gitWork, 'HEAD');
    git(['push', bare, 'refs/heads/secret-branch'], gitWork);
    git(['checkout', 'main'], gitWork);
    assert(bareRev(bare, 'secret-branch'));
    let remoteRefs = await run('git', [...cloneArgs(gitGrant.key), 'ls-remote', base + '/git/tester/project.git']);
    assert.equal(remoteRefs.code, 0, remoteRefs.stderr);
    assert.match(remoteRefs.stdout, /refs\/heads\/main/);
    assert(!remoteRefs.stdout.includes('refs/heads/secret-branch'), 'Git advertisement must hide disallowed branches');
    const secretFetch = await run('git', [...cloneArgs(gitGrant.key), 'fetch', base + '/git/tester/project.git', 'secret-branch'], { cwd: gitWork });
    assert.notEqual(secretFetch.code, 0);
    const packet = value => {
      const body = Buffer.from(value, 'utf8');
      return Buffer.concat([Buffer.from((body.length + 4).toString(16).padStart(4, '0'), 'ascii'), body]);
    };
    const rawWant = Buffer.concat([packet('want ' + secretHead + ' multi_ack\n'), Buffer.from('0000', 'ascii'), packet('done\n')]);
    const rawGitAuth = 'Basic ' + Buffer.from('keyroom:' + gitGrant.key).toString('base64');
    const receiveAd = await api('/git/tester/project.git/info/refs?service=git-receive-pack', { headers: { authorization: rawGitAuth } });
    assert.equal(receiveAd.status, 200);
    const receiveAdText = await receiveAd.text();
    assert(receiveAdText.includes('refs/heads/main'));
    assert(!receiveAdText.includes('secret-branch'), 'push advertisement must hide disallowed branches');
    assert.equal((await api('/git/tester/project.git/git-upload-pack', {
      method: 'POST',
      headers: { authorization: rawGitAuth, 'content-type': 'application/x-git-upload-pack-request' },
      body: rawWant
    })).status, 403, 'server must reject wants outside allowed branch tips');
    const pathGit = await createGrant({
      label: 'path restricted git',
      repos: ['tester/project'],
      prefix: 'docs',
      permissions: ['read'],
      gitRead: true,
      duration: 30,
      idle: 10
    });
    const pathGitAuth = 'Basic ' + Buffer.from('keyroom:' + pathGit.key).toString('base64');
    assert.equal((await api('/git/tester/project.git/info/refs?service=git-upload-pack', { headers: { authorization: pathGitAuth } })).status, 403, 'path-restricted Git reads must fail closed');

    const branchGrant = await createGrant({
      label: 'git branches',
      repos: ['tester/project'],
      permissions: [],
      allowedBranches: ['main', 'feature'],
      gitRead: true,
      gitWrite: true,
      gitApproval: true,
      duration: 30,
      idle: 10
    });
    const branchWork = path.join(root, 'branch-work');
    await run('git', [...cloneArgs(branchGrant.key), 'clone', base + '/git/tester/project.git', branchWork]).then(r => assert.equal(r.code, 0, r.stderr));
    git(['config', 'user.name', 'Test'], branchWork);
    git(['config', 'user.email', 'test@example.com'], branchWork);
    git(['checkout', '-b', 'feature'], branchWork);
    commitFile(branchWork, 'docs/feature.md', 'feature\n', 'Feature documentation');
    const featureHead = sha(branchWork, 'HEAD');
    push = await run('git', [...cloneArgs(branchGrant.key), 'push', 'origin', 'HEAD:refs/heads/feature'], { cwd: branchWork });
    assert.notEqual(push.code, 0);
    const branchRequestId = push.stderr.match(/Request ID: ([A-Za-z0-9_-]+)/)[1];
    review = await json('/api/pending/' + branchRequestId, { headers: ownerHeaders() });
    assert.equal(review.data.commands[0].isNewBranch, true);
    assert.equal(review.data.commands[0].old, '0'.repeat(40));
    result = await approveRequest(branchRequestId);
    assert.equal(result.response.status, 200, JSON.stringify(result.data));
    assert.equal(bareRev(bare, 'feature'), featureHead);
    git(['tag', 'v1'], branchWork);
    push = await run('git', [...cloneArgs(branchGrant.key), 'push', 'origin', 'refs/tags/v1'], { cwd: branchWork });
    assert.notEqual(push.code, 0);
    assert.equal(bareRev(bare, 'refs/tags/v1'), null);
    push = await run('git', [...cloneArgs(branchGrant.key), 'push', 'origin', ':refs/heads/feature'], { cwd: branchWork });
    assert.notEqual(push.code, 0);
    assert.equal(bareRev(bare, 'feature'), featureHead);

    const autoBranch = await createGrant({
      label: 'automatic branches',
      repos: ['tester/project'],
      permissions: [],
      allowedBranches: ['main', 'automatic'],
      gitRead: true,
      gitWrite: true,
      gitApproval: false,
      duration: 30,
      idle: 10
    });
    const autoBranchWork = path.join(root, 'auto-branch-work');
    await run('git', [...cloneArgs(autoBranch.key), 'clone', base + '/git/tester/project.git', autoBranchWork]).then(r => assert.equal(r.code, 0, r.stderr));
    git(['config', 'user.name', 'Test'], autoBranchWork);
    git(['config', 'user.email', 'test@example.com'], autoBranchWork);
    git(['checkout', '-b', 'automatic'], autoBranchWork);
    commitFile(autoBranchWork, 'docs/automatic.md', 'automatic\n', 'Automatic new branch');
    push = await run('git', [...cloneArgs(autoBranch.key), 'push', 'origin', 'HEAD:refs/heads/automatic'], { cwd: autoBranchWork });
    assert.notEqual(push.code, 0);
    assert.match(push.stderr, /Automatic approval allows only/);
    assert.equal(bareRev(bare, 'automatic'), null);

    const autoGit = await createGrant({
      label: 'git automatic',
      repos: ['tester/project'],
      permissions: [],
      gitRead: true,
      gitWrite: true,
      gitApproval: false,
      duration: 30,
      idle: 10
    });
    const autoGitWork = path.join(root, 'auto-git-work');
    await run('git', [...cloneArgs(autoGit.key), 'clone', base + '/git/tester/project.git', autoGitWork]).then(r => assert.equal(r.code, 0, r.stderr));
    git(['config', 'user.name', 'Test'], autoGitWork);
    git(['config', 'user.email', 'test@example.com'], autoGitWork);
    const autoOld = sha(autoGitWork, 'HEAD');
    commitFile(autoGitWork, 'docs/auto-git.md', 'automatic\n', 'Automatic docs');
    const autoNew = sha(autoGitWork, 'HEAD');
    push = await run('git', [...cloneArgs(autoGit.key), 'push', 'origin', 'HEAD:refs/heads/main'], { cwd: autoGitWork });
    assert.equal(push.code, 0, push.stderr);
    assert.equal(bareRev(bare, 'main'), autoNew);
    commitFile(autoGitWork, 'src/code.js', 'console.log("blocked")\n', 'Code push');
    const codeHead = sha(autoGitWork, 'HEAD');
    push = await run('git', [...cloneArgs(autoGit.key), 'push', 'origin', 'HEAD:refs/heads/main'], { cwd: autoGitWork });
    assert.notEqual(push.code, 0);
    assert.match(push.stderr, /Automatic approval allows only/);
    assert.equal(bareRev(bare, 'main'), autoNew);
    git(['reset', '--hard', autoOld], autoGitWork);

    const secretGitWork = path.join(root, 'secret-git-work');
    await run('git', [...cloneArgs(gitGrant.key), 'clone', base + '/git/tester/project.git', secretGitWork]).then(r => assert.equal(r.code, 0, r.stderr));
    git(['config', 'user.name', 'Test'], secretGitWork);
    git(['config', 'user.email', 'test@example.com'], secretGitWork);
    commitFile(secretGitWork, 'docs/leak.md', 'github_pat_' + 'A'.repeat(60), 'Secret file');
    push = await run('git', [...cloneArgs(gitGrant.key), 'push', 'origin', 'HEAD:refs/heads/main'], { cwd: secretGitWork });
    assert.notEqual(push.code, 0);
    assert.match(push.stderr, /credential material|Could not be staged|Automatic|rejected/i);

    const readOnlyGit = await createGrant({
      label: 'git read only',
      repos: ['tester/project'],
      permissions: [],
      gitRead: true,
      gitWrite: false,
      duration: 30,
      idle: 10
    });
    const readOnlyWork = path.join(root, 'readonly-git-work');
    await run('git', [...cloneArgs(readOnlyGit.key), 'clone', base + '/git/tester/project.git', readOnlyWork]).then(r => assert.equal(r.code, 0, r.stderr));
    git(['config', 'user.name', 'Test'], readOnlyWork);
    git(['config', 'user.email', 'test@example.com'], readOnlyWork);
    commitFile(readOnlyWork, 'docs/nope.md', 'nope\n', 'Not allowed');
    push = await run('git', [...cloneArgs(readOnlyGit.key), 'push', 'origin', 'HEAD:refs/heads/main'], { cwd: readOnlyWork });
    assert.notEqual(push.code, 0);
    assert.match(push.stderr, /Git push is blocked|access key|denied|403/i);

    const pair = await createGrant({
      label: 'paired',
      repos: ['tester/project'],
      prefix: 'docs',
      blockedPaths: ['docs/private'],
      permissions: ['read'],
      credentialMode: 'paired',
      duration: 30,
      idle: 10
    });
    assert(!pair.key);
    assert(pair.pairing.code);
    assert.equal((await api('/api/access', { headers: auth(pair.pairing.grantId) })).status, 401);
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const jwk = publicKey.export({ format: 'jwk' });
    assert.equal((await json('/api/pair', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ grantId: pair.pairing.grantId, code: 'wrong', publicKey: jwk })
    })).response.status, 403);
    const privateJwk = privateKey.export({ format: 'jwk' });
    assert.equal((await json('/api/pair', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ grantId: pair.pairing.grantId, code: pair.pairing.code, publicKey: privateJwk })
    })).response.status, 400);
    const paired = await json('/api/pair', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ grantId: pair.pairing.grantId, code: pair.pairing.code, publicKey: jwk })
    });
    assert.equal(paired.response.status, 201, JSON.stringify(paired.data));
    const credentialId = paired.data.credentialId;
    function proofHeaders(method, url) {
      const timestamp = Date.now();
      const nonce = crypto.randomBytes(18).toString('base64url');
      const payload = ['v1', timestamp, nonce, method, url, '127.0.0.1:3101'].join('\n');
      const signature = crypto.sign('sha256', Buffer.from(payload), { key: privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url');
      return { 'x-keyroom-key': credentialId, 'x-keyroom-proof': `v1.${timestamp}.${nonce}.${signature}` };
    }
    assert.equal((await api('/api/access')).status, 401);
    const accessHeaders = proofHeaders('GET', '/api/access');
    result = await json('/api/access', { headers: accessHeaders });
    assert.equal(result.response.status, 200, JSON.stringify(result.data));
    assert.equal(result.data.grant.paired, true);
    assert.equal((await api('/api/access', { headers: accessHeaders })).status, 401);
    const queryHeaders = proofHeaders('GET', '/api/content?repo=tester%2Fproject&path=docs%2Fnote.md&branch=main');
    assert.equal((await api('/api/content?repo=tester%2Fproject&path=docs%2Fnote.md&branch=main', { headers: queryHeaders })).status, 200);
    assert.equal((await api('/api/content?repo=tester%2Fproject&path=docs%2Fprivate%2Fsecret.txt&branch=main', { headers: proofHeaders('GET', '/api/content?repo=tester%2Fproject&path=docs%2Fprivate%2Fsecret.txt&branch=main') })).status, 403);

    const handoffGrant = await createGrant({
      label: 'handoff',
      repos: ['tester/project'],
      permissions: ['read'],
      duration: 30,
      idle: 10
    });
    assert.equal((await json('/api/handoff', {
      method: 'POST',
      headers: ownerHeaders({ 'content-type': 'application/json' }),
      body: JSON.stringify({ key: handoffGrant.key, encryptedKey: 'AAAA' })
    })).response.status, 400);
    const encryptedKey = crypto.randomBytes(72).toString('base64');
    result = await json('/api/handoff', {
      method: 'POST',
      headers: ownerHeaders({ 'content-type': 'application/json' }),
      body: JSON.stringify({ key: handoffGrant.key, encryptedKey })
    });
    assert.equal(result.response.status, 201, JSON.stringify(result.data));
    const handoff = await json('/api/handoff/' + result.data.id);
    assert.equal(handoff.response.status, 200);
    assert.equal(handoff.data.encryptedKey, encryptedKey);
    assertNoSecret(handoff.data, [handoffGrant.key, token, ownerKey]);
    assert.equal((await api('/api/handoff/' + result.data.id)).status, 404, 'encrypted handoff must be one-time');

    const bounded = await createGrant({
      label: 'bounded pending',
      repos: ['tester/project'],
      permissions: ['write'],
      approval: true,
      duration: 30,
      idle: 10
    });
    const boundedAuth = auth(bounded.key, { 'content-type': 'application/json' });
    for (let i = 0; i < 20; i++) {
      result = await json('/api/content', {
        method: 'PUT',
        headers: boundedAuth,
        body: JSON.stringify({ repo: 'tester/project', branch: 'main', path: 'docs/pending-' + i + '.md', content: 'pending ' + i, message: 'Pending ' + i })
      });
      assert.equal(result.response.status, 202, 'pending ' + i + ' ' + JSON.stringify(result.data));
    }
    result = await json('/api/content', {
      method: 'PUT',
      headers: boundedAuth,
      body: JSON.stringify({ repo: 'tester/project', branch: 'main', path: 'docs/pending-overflow.md', content: 'overflow', message: 'Overflow' })
    });
    assert.equal(result.response.status, 429, JSON.stringify(result.data));
    await json('/api/grants/' + bounded.grant.id + '/revoke', { method: 'POST', headers: ownerHeaders() });

    result = await json('/api/grants/' + bounded.grant.id + '/revoke', { method: 'POST', headers: ownerHeaders() });
    assert.equal(result.response.status, 200);
    assert.equal((await api('/api/access', { headers: boundedAuth })).status, 401);

    const nonffOne = path.join(root, 'nonff-one');
    const nonffTwo = path.join(root, 'nonff-two');
    await run('git', [...cloneArgs(autoGit.key), 'clone', base + '/git/tester/project.git', nonffOne]).then(r => assert.equal(r.code, 0, r.stderr));
    await run('git', [...cloneArgs(autoGit.key), 'clone', base + '/git/tester/project.git', nonffTwo]).then(r => assert.equal(r.code, 0, r.stderr));
    for (const cwd of [nonffOne, nonffTwo]) {
      git(['config', 'user.name', 'Test'], cwd);
      git(['config', 'user.email', 'test@example.com'], cwd);
    }
    commitFile(nonffOne, 'docs/nonff-one.md', 'one\n', 'First fast-forward');
    push = await run('git', [...cloneArgs(autoGit.key), 'push', 'origin', 'HEAD:refs/heads/main'], { cwd: nonffOne });
    assert.equal(push.code, 0, push.stderr);
    const advanced = bareRev(bare, 'main');
    commitFile(nonffTwo, 'docs/nonff-two.md', 'two\n', 'Divergent change');
    push = await run('git', [...cloneArgs(autoGit.key), 'push', '--force', 'origin', 'HEAD:refs/heads/main'], { cwd: nonffTwo });
    assert.notEqual(push.code, 0);
    assert.equal(bareRev(bare, 'main'), advanced, 'non-fast-forward update must not reach GitHub');

    const linkWork = path.join(root, 'link-work');
    await run('git', [...cloneArgs(autoGit.key), 'clone', base + '/git/tester/project.git', linkWork]).then(r => assert.equal(r.code, 0, r.stderr));
    git(['config', 'user.name', 'Test'], linkWork);
    git(['config', 'user.email', 'test@example.com'], linkWork);
    fs.symlinkSync('../private/secret.txt', path.join(linkWork, 'docs/pushed-link'));
    git(['add', '.'], linkWork);
    git(['commit', '-m', 'Add symlink'], linkWork);
    const linkHead = sha(linkWork, 'HEAD');
    push = await run('git', [...cloneArgs(autoGit.key), 'push', 'origin', 'HEAD:refs/heads/main'], { cwd: linkWork });
    assert.notEqual(push.code, 0);
    assert.match(push.stderr, /[Ss]ymlink|links|blocked|rejected/);
    assert.equal(bareRev(bare, 'main'), advanced);
    assert.notEqual(bareRev(bare, 'main'), linkHead);

    const raceGrant = await createGrant({
      label: 'revocation race',
      repos: ['tester/project'],
      branch: 'main',
      permissions: ['write'],
      approval: false,
      duration: 30,
      idle: 10
    });
    const raceHead = bareRev(bare, 'main');
    let blobStartedResolve;
    const blobStarted = new Promise(resolve => { blobStartedResolve = resolve; });
    mock.state.blockedBlobs = true;
    mock.state.blobStarted = () => blobStartedResolve();
    const raceRequest = json('/api/content', {
      method: 'PUT',
      headers: auth(raceGrant.key, { 'content-type': 'application/json' }),
      body: JSON.stringify({ repo: 'tester/project', branch: 'main', path: 'docs/race.md', content: 'must not land\n', message: 'Race' })
    });
    await blobStarted;
    await json('/api/grants/' + raceGrant.grant.id + '/revoke', { method: 'POST', headers: ownerHeaders() });
    if (mock.state.releaseBlob) mock.state.releaseBlob();
    result = await raceRequest;
    assert.notEqual(result.response.status, 200, 'revoked in-flight write must not report success');
    mock.state.blockedBlobs = false;
    assert.equal(bareRev(bare, 'main'), raceHead, 'revoked in-flight write must not change the branch');
    assert.equal(bareShow(bare, 'main:docs/race.md'), null);

    const audit = await json('/api/audit', { headers: ownerHeaders() });
    assert.equal(audit.response.status, 200);
    assert(audit.data.entries.length > 0);
    assertNoSecret(audit.data, [token, ownerKey, key, pair.pairing.code]);

    console.log('PASS: scoped file, account, API, Git, pairing, handoff, approval bounds and audit');
    console.log('requests:', requestCount);
  } finally {
    broker.kill();
    await mock.close();
    fs.rmSync(root, { recursive: true, force: true });
  }
})().catch(error => {
  console.error(error);
  process.exit(1);
});