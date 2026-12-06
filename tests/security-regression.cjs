const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { spawn, spawnSync } = require('child_process');
const assert = require('assert');
const { MockGitHub, seedRepository } = require('./mock-github.cjs');

const brokerPort = 3211;
const mockPort = 3102;
const base = 'http://127.0.0.1:' + brokerPort;
const token = 'github_pat_real_personal_token';
let ownerKey = '';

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
  return git(['rev-parse', 'HEAD'], cwd).trim();
}
async function json(pathname, options = {}) {
  const response = await fetch(base + pathname, options);
  const data = await response.json().catch(() => ({}));
  return { response, data };
}
function ownerHeaders(extra = {}) {
  return { 'x-keyroom-owner': ownerKey, ...extra };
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
  const review = await json('/api/pending/' + id, { headers: ownerHeaders() });
  assert.equal(review.response.status, 200, JSON.stringify(review.data));
  return json('/api/pending/' + id + '/approve', {
    method: 'POST',
    headers: ownerHeaders({ 'content-type': 'application/json' }),
    body: JSON.stringify({ fingerprint: review.data.approvalHash })
  });
}
function bareRev(bare, ref) {
  const result = spawnSync('git', ['--git-dir=' + bare, 'rev-parse', ref], { encoding: 'utf8' });
  return result.status === 0 ? result.stdout.trim() : null;
}
function bareShow(bare, spec) {
  const result = spawnSync('git', ['--git-dir=' + bare, 'show', spec], { encoding: 'utf8' });
  return result.status === 0 ? result.stdout : null;
}

(async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'keyroom-security-regression-'));
  const bare = seedRepository(root, {
    'docs/public/note.md': 'public\n',
    'docs/private/secret.md': 'private\n',
    'docs/automatic.md': 'automatic\n',
    'docs/blob.bin': Buffer.from([0, 1, 2, 255]),
    'src/code.js': 'console.log("original")\n',
    '.env': 'OWNER_ONLY=value\n'
  });
  const mock = new MockGitHub(root);
  await mock.listen(mockPort);
  const broker = spawn(process.execPath, ['-r', './tests/mock-fetch.cjs', 'server.js'], {
    env: { ...process.env, PORT: String(brokerPort), KEYROOM_GIT_UPSTREAM_ORIGIN: 'http://127.0.0.1:' + mockPort },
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
    ownerKey = result.data.ownerKey;

    const fileGrant = await createGrant({
      label: 'binary deletion review',
      repos: ['tester/project'],
      permissions: ['read', 'delete'],
      prefix: 'docs',
      blockedPaths: ['docs/private'],
      approval: true,
      duration: 30,
      idle: 10
    });
    const fileAuth = { authorization: 'Bearer ' + fileGrant.key, 'content-type': 'application/json' };
    let fileResult = await json('/api/content?repo=tester%2Fproject&path=docs%2Fblob.bin&branch=main', { headers: fileAuth });
    assert.equal(fileResult.response.status, 200, JSON.stringify(fileResult.data));
    const binarySha = fileResult.data.result.sha;
    fileResult = await json('/api/content', {
      method: 'DELETE',
      headers: fileAuth,
      body: JSON.stringify({ repo: 'tester/project', path: 'docs/blob.bin', branch: 'main', message: 'Delete binary', sha: binarySha })
    });
    assert.equal(fileResult.response.status, 202, JSON.stringify(fileResult.data));
    const binaryReview = await json('/api/pending/' + fileResult.data.request_id, { headers: ownerHeaders() });
    assert.equal(binaryReview.response.status, 200, JSON.stringify(binaryReview.data));
    assert.equal(binaryReview.data.binary, true);
    assert.equal(binaryReview.data.oldContent, null);
    assert.equal(binaryReview.data.targetMode, '100644');
    assert.equal(binaryReview.data.targetSha, binarySha);
    assert(binaryReview.data.warnings.some(value => /Binary file content is not rendered/.test(value)));
    await json('/api/pending/' + fileResult.data.request_id + '/deny', {
      method: 'POST',
      headers: ownerHeaders({ 'content-type': 'application/json' }),
      body: '{}'
    });

    const manual = await createGrant({
      label: 'path scoped Git',
      repos: ['tester/project'],
      permissions: [],
      prefix: 'docs',
      blockedPaths: ['docs/private'],
      gitRead: false,
      gitWrite: true,
      gitApproval: true,
      duration: 30,
      idle: 10
    });
    const manualWork = path.join(root, 'manual-work');
    await run('git', ['clone', bare, manualWork]).then(r => assert.equal(r.code, 0, r.stderr));
    git(['config', 'user.name', 'Test'], manualWork);
    git(['config', 'user.email', 'test@example.com'], manualWork);
    const brokerRemote = base + '/git/tester/project.git';

    let head = commitFile(manualWork, 'src/outside.md', 'outside prefix\n', 'Outside prefix');
    let push = await run('git', [...cloneArgs(manual.key), 'push', brokerRemote, 'HEAD:refs/heads/main'], { cwd: manualWork });
    assert.notEqual(push.code, 0, 'manual Git push must enforce path prefix');
    assert.match(push.stderr, /outside this grant|blocked|rejected/i);
    assert.equal(bareRev(bare, 'main') === head, false);

    git(['reset', '--hard', 'HEAD~1'], manualWork);
    head = commitFile(manualWork, 'docs/private/new.md', 'blocked path\n', 'Blocked path');
    push = await run('git', [...cloneArgs(manual.key), 'push', brokerRemote, 'HEAD:refs/heads/main'], { cwd: manualWork });
    assert.notEqual(push.code, 0, 'manual Git push must enforce blocked paths');
    assert.match(push.stderr, /blocked|rejected/i);
    assert.equal(bareRev(bare, 'main') === head, false);

    git(['reset', '--hard', 'HEAD~1'], manualWork);
    head = commitFile(manualWork, 'docs/public/new.md', 'allowed path\n', 'Allowed path');
    push = await run('git', [...cloneArgs(manual.key), 'push', brokerRemote, 'HEAD:refs/heads/main'], { cwd: manualWork });
    assert.notEqual(push.code, 0);
    const requestId = (push.stderr.match(/Request ID: ([A-Za-z0-9_-]+)/) || [])[1];
    assert(requestId, push.stderr);
    const review = await json('/api/pending/' + requestId, { headers: ownerHeaders() });
    assert.equal(review.response.status, 200, JSON.stringify(review.data));
    assert.match(review.data.reviewSha256, /^[a-f0-9]{64}$/);
    assert.equal(review.data.commands[0].changes[0].path, 'docs/public/new.md');
    assert.match(review.data.commands[0].diff, /allowed path/);
    const fingerprint = review.data.approvalHash;
    assert.match(fingerprint, /^[a-f0-9]{64}$/);
    result = await approveRequest(requestId);
    assert.equal(result.response.status, 200, JSON.stringify(result.data));
    assert.equal(bareRev(bare, 'main'), head);
    assert.equal(bareShow(bare, 'main:docs/public/new.md'), 'allowed path\n');

    const automatic = await createGrant({
      label: 'automatic path scoped Git',
      repos: ['tester/project'],
      permissions: [],
      prefix: 'docs',
      blockedPaths: ['docs/private'],
      gitRead: false,
      gitWrite: true,
      gitApproval: false,
      duration: 30,
      idle: 10
    });
    const autoWork = path.join(root, 'auto-work');
    await run('git', ['clone', bare, autoWork]).then(r => assert.equal(r.code, 0, r.stderr));
    git(['config', 'user.name', 'Test'], autoWork);
    git(['config', 'user.email', 'test@example.com'], autoWork);

    let autoHead = commitFile(autoWork, 'docs/auto-safe.md', 'safe\n', 'Automatic safe path');
    push = await run('git', [...cloneArgs(automatic.key), 'push', brokerRemote, 'HEAD:refs/heads/main'], { cwd: autoWork });
    assert.equal(push.code, 0, push.stderr);
    assert.equal(bareRev(bare, 'main'), autoHead);

    commitFile(autoWork, 'src/readme.md', 'outside\n', 'Automatic outside prefix');
    push = await run('git', [...cloneArgs(automatic.key), 'push', brokerRemote, 'HEAD:refs/heads/main'], { cwd: autoWork });
    assert.notEqual(push.code, 0, 'automatic Git push must enforce path prefix');
    assert.match(push.stderr, /outside this grant|blocked|Automatic|rejected/i);
    assert.equal(bareRev(bare, 'main'), autoHead);

    git(['reset', '--hard', 'HEAD~1'], autoWork);
    commitFile(autoWork, 'docs/private/auto.md', 'blocked\n', 'Automatic blocked path');
    push = await run('git', [...cloneArgs(automatic.key), 'push', brokerRemote, 'HEAD:refs/heads/main'], { cwd: autoWork });
    assert.notEqual(push.code, 0, 'automatic Git push must enforce blocked paths');
    assert.match(push.stderr, /blocked|Automatic|rejected/i);
    assert.equal(bareRev(bare, 'main'), autoHead);

    const caseGrant = await createGrant({
      label: 'API case normalization',
      repos: ['tester/project'],
      permissions: [],
      apiAccount: true,
      apiSensitive: true,
      apiApproval: true,
      graphql: false,
      apiRules: [{ effect: 'allow', method: '*', service: 'api', match: 'prefix', path: '/' }],
      duration: 30,
      idle: 10
    });
    const caseAuth = { authorization: 'Bearer ' + caseGrant.key, 'content-type': 'application/json' };
    result = await json('/github/REPOS/tester/other', { headers: caseAuth });
    assert.equal(result.response.status, 403, 'repository API classification must not be bypassed by path case');
    result = await json('/github/GraphQL', {
      method: 'POST',
      headers: caseAuth,
      body: JSON.stringify({ query: 'mutation { createRepository(input: {}) { repository { id } } }' })
    });
    assert.equal(result.response.status, 403, 'GraphQL controls must not be bypassed by path case');
    result = await json('/github/graphql.json', {
      method: 'POST',
      headers: caseAuth,
      body: JSON.stringify({ query: 'query { viewer { login } }' })
    });
    assert.equal(result.response.status, 403, 'GraphQL controls must not be bypassed by format suffixes');
    assert.equal(mock.state.graphql.length, 0);
    result = await json('/github/repos/tester/project;foo', { headers: caseAuth });
    assert.equal(result.response.status, 400, 'repository paths with matrix parameters must be rejected');
    result = await json('/github/user;foo/keys', { headers: caseAuth });
    assert.equal(result.response.status, 400, 'ambiguous matrix parameters must be rejected');

    const accountCase = await createGrant({
      label: 'account API case',
      repos: [],
      permissions: [],
      apiAccount: true,
      apiSensitive: false,
      apiApproval: true,
      apiRules: [{ effect: 'allow', method: 'GET', service: 'api', match: 'prefix', path: '/user' }],
      duration: 30,
      idle: 10
    });
    result = await json('/github/user/keys.json', { headers: { authorization: 'Bearer ' + accountCase.key } });
    assert.equal(result.response.status, 403, 'format suffixes must not bypass sensitive account gates');

    console.log('PASS: Git push enforces path scope in manual and automatic modes, binds exact staged review digests, and API path classification is case-safe');
  } catch (error) {
    console.error(brokerErrors);
    throw error;
  } finally {
    broker.kill();
    await mock.close();
    fs.rmSync(root, { recursive: true, force: true });
  }
})().catch(error => {
  console.error(error);
  process.exit(1);
});
