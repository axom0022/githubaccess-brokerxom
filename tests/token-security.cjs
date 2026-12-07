const crypto = require('crypto');
const { spawn } = require('child_process');
const assert = require('assert');
const { MockGitHub, seedRepository } = require('./mock-github.cjs');
const { TokenVault, wipe } = require('../lib/token-vault');

const port = 3222;
const base = 'http://127.0.0.1:' + port;
const fine = 'github_pat_real_personal_token';
const classic = 'ghp_' + 'a'.repeat(36);

async function json(pathname, options = {}) {
  const response = await fetch(base + pathname, options);
  const data = await response.json().catch(() => ({}));
  return { response, data };
}

function connect(token, extra = {}) {
  return json('/api/connect', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ token, ...extra })
  });
}

(async () => {
  const vault = new TokenVault(Buffer.alloc(32, 7).toString('base64'));
  const sealed = vault.seal('ghp_memory_only_token', 'owner-context');
  assert(!JSON.stringify(sealed).includes('ghp_memory_only_token'));
  assert.equal(vault.open(sealed, 'owner-context'), 'ghp_memory_only_token');
  assert.throws(() => vault.open(sealed, 'different-context'));
  assert.throws(() => new TokenVault(Buffer.alloc(32, 8).toString('base64')).open(sealed, 'owner-context'));
  wipe(sealed);
  assert.throws(() => vault.open(sealed, 'owner-context'));

  const root = require('fs').mkdtempSync(require('path').join(require('os').tmpdir(), 'keyroom-token-security-'));
  seedRepository(root, { 'docs/note.md': 'hello\n' });
  const mock = new MockGitHub(root);
  mock.requireToken = true;
  mock.alternateToken = classic;
  await mock.listen(3102);
  const broker = spawn(process.execPath, ['-r', './tests/mock-fetch.cjs', 'server.js'], {
    env: {
      ...process.env,
      PORT: String(port),
      KEYROOM_GIT_UPSTREAM_ORIGIN: 'http://127.0.0.1:3102',
      KEYROOM_TOKEN_VAULT_KEY: crypto.randomBytes(32).toString('base64')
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
    let result = await connect(fine);
    assert.equal(result.response.status, 200, JSON.stringify(result.data));
    assert.equal(result.data.tokenType, 'fine-grained');
    assert(!JSON.stringify(result.data).includes(fine));

    result = await connect(classic);
    assert.equal(result.response.status, 400);
    assert(result.data.error.includes('Confirm'));

    mock.oauthScopes = 'repo, read:user, workflow';
    result = await connect(classic, { classicConfirmed: true });
    assert.equal(result.response.status, 200, JSON.stringify(result.data));
    assert.equal(result.data.tokenType, 'classic');
    assert(result.data.tokenScopes.includes('repo'));
    assert(!JSON.stringify(result.data).includes(classic));
    const classicOwner = result.data.ownerKey;

    result = await json('/api/session', { headers: { 'x-keyroom-owner': classicOwner } });
    assert.equal(result.response.status, 200, JSON.stringify(result.data));
    assert.equal(result.data.tokenType, 'classic');
    assert.equal(typeof result.data.tokenFingerprint, 'string');
    assert(!JSON.stringify(result.data).includes(classic));

    result = await json('/api/repos', { headers: { 'x-keyroom-owner': classicOwner } });
    assert.equal(result.response.status, 200, JSON.stringify(result.data));
    assert(Array.isArray(result.data.repos), 'the encrypted classic token must work for GitHub requests');

    result = await json('/api/audit', { headers: { 'x-keyroom-owner': classicOwner } });
    assert.equal(result.response.status, 200);
    assert(JSON.stringify(result.data).includes('classic'));
    assert(!JSON.stringify(result.data).includes(classic));

    result = await json('/api/session', { headers: { 'x-keyroom-owner': classicOwner, 'user-agent': 'different-browser' } });
    assert.equal(result.response.status, 401);
    result = await json('/api/session', { headers: { 'x-keyroom-owner': classicOwner } });
    assert.equal(result.response.status, 401, 'client binding failure must revoke the session');

    mock.oauthScopes = 'repo, admin:org';
    result = await connect(classic, { classicConfirmed: true });
    assert.equal(result.response.status, 403, 'high-risk classic scopes must be rejected by default');
    assert(result.data.error.includes('admin:org'));

    console.log('PASS: classic and fine-grained PATs are supported with encrypted token storage, client binding and scope checks');
  } catch (error) {
    console.error(brokerErrors);
    throw error;
  } finally {
    const closed = new Promise(resolve => broker.once('close', resolve));
    broker.kill('SIGTERM');
    await closed;
    await mock.close();
  }
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
