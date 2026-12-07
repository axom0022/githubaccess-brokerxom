const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn, spawnSync } = require('child_process');
const http = require('http');
const assert = require('assert');
const { MockGitHub, seedRepository } = require('./mock-github.cjs');

const brokerPort = 3212;
const mockPort = 3102;
const base = 'http://127.0.0.1:' + brokerPort;
const token = 'github_pat_real_personal_token';
const ownerOrigin = 'http://owner.test';
const accessOrigin = 'http://access.test';
let ownerKey = '';
let recipientKey = '';

function request(pathname, portal, options = {}) {
  const host = portal === 'owner' ? 'owner.test' : portal === 'access' ? 'access.test' : 'unknown.test';
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port: brokerPort,
      path: pathname,
      method: options.method || 'GET',
      headers: { Host: host, 'X-Forwarded-Host': host, ...(options.headers || {}) }
    }, res => {
      const chunks = [];
      res.on('data', chunk => chunks.push(chunk));
      res.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8');
        resolve({
          status: res.statusCode,
          headers: res.headers,
          text: async () => body,
          json: async () => JSON.parse(body || '{}')
        });
      });
    });
    req.on('error', reject);
    if (options.body) req.write(options.body);
    req.end();
  });
}
async function json(pathname, portal, options = {}) {
  const response = await request(pathname, portal, options);
  const data = await response.json().catch(() => ({}));
  return { response, data };
}

(async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'keyroom-portal-separation-'));
  seedRepository(root, { 'docs/note.md': 'hello\n' });
  const mock = new MockGitHub(root);
  await mock.listen(mockPort);
  const broker = spawn(process.execPath, ['-r', './tests/mock-fetch.cjs', 'server.js'], {
    env: {
      ...process.env,
      PORT: String(brokerPort),
      KEYROOM_GIT_UPSTREAM_ORIGIN: 'http://127.0.0.1:' + mockPort,
      KEYROOM_OWNER_ORIGIN: ownerOrigin,
      KEYROOM_ACCESS_ORIGIN: accessOrigin,
      KEYROOM_TRUST_PROXY: '1'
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
    let response = await request('/', 'owner');
    let html = await response.text();
    assert.equal(response.status, 200);
    assert(html.includes('Owner portal') && html.includes('/app.js'));
    response = await request('/access', 'access');
    html = await response.text();
    assert.equal(response.status, 200);
    assert(html.includes('Recipient access portal') && html.includes('/recipient.js'));
    assert.equal((await request('/', 'access')).status, 404, 'recipient origin must not serve the owner page');
    assert.equal((await request('/access', 'owner')).status, 404, 'owner origin must not serve the recipient page');
    assert.equal((await request('/app.js', 'access')).status, 403, 'recipient origin must not serve owner code');
    assert.equal((await request('/recipient.js', 'owner')).status, 403, 'owner origin must not serve recipient code');
    assert.equal((await request('/style.css', 'owner')).status, 200);
    assert.equal((await request('/style.css', 'access')).status, 200);
    assert.equal((await request('/healthz', 'unknown')).status, 200);
    response = await request('/github-operations.json', 'owner');
    assert.equal(response.status, 200, 'owner API catalog must not be captured by the GitHub proxy route');
    assert((await response.text()).includes('"id":"meta/root"'));
    assert.equal((await request('/github-operations.json', 'access')).status, 403, 'recipient origin must not receive the owner API catalog');
    assert.equal((await request('/', 'unknown')).status, 403);
    response = await request('/healthz', 'unknown', { headers: { 'X-Forwarded-Host': 'unrelated.example' } });
    assert.equal(response.status, 200);
    response = await request('/', 'unknown', { headers: { Host: 'unrelated.example', Origin: ownerOrigin } });
    assert.equal(response.status, 403, 'an origin header must not override an unrecognized host');
    response = await request('/', 'unknown', { headers: { Host: 'internal.onrender.test', 'X-Forwarded-Host': 'owner.test' } });
    assert.equal(response.status, 200, 'trusted proxy forwarded host must select the owner portal');
    response = await request('/access', 'unknown', { headers: { Host: 'internal.onrender.test', 'X-Forwarded-Host': 'owner.test' } });
    assert.equal(response.status, 404, 'owner origin must not expose the recipient page behind a proxy');

    let result = await json('/api/connect', 'access', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ token })
    });
    assert.equal(result.response.status, 403, 'recipient origin must not accept the owner GitHub token');
    result = await json('/api/connect', 'owner', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ token })
    });
    assert.equal(result.response.status, 200, JSON.stringify(result.data));
    ownerKey = result.data.ownerKey;
    assert(ownerKey);

    result = await json('/api/grants', 'owner', {
      method: 'POST',
      headers: { 'x-keyroom-owner': ownerKey, 'content-type': 'application/json' },
      body: JSON.stringify({
        label: 'separated portal grant',
        repos: ['tester/project'],
        permissions: ['read'],
        duration: 30,
        idle: 10
      })
    });
    assert.equal(result.response.status, 201, JSON.stringify(result.data));
    recipientKey = result.data.key;
    assert.equal(result.data.grant.accessOrigin, accessOrigin);
    assert.equal(result.data.grant.ownerOrigin, undefined, 'recipient grant data must not disclose the owner portal origin');
    assert.equal(result.data.grant.separatedPortals, true);

    result = await json('/api/access', 'access', { headers: { authorization: 'Bearer ' + recipientKey } });
    assert.equal(result.response.status, 200, JSON.stringify(result.data));
    assert.equal(result.data.grant.label, 'separated portal grant');
    result = await json('/api/access', 'owner', { headers: { authorization: 'Bearer ' + recipientKey } });
    assert.equal(result.response.status, 403, 'recipient API must not be available on the owner origin');
    result = await json('/api/session', 'access', { headers: { 'x-keyroom-owner': ownerKey } });
    assert.equal(result.response.status, 403, 'owner session API must not be available on the recipient origin');
    result = await json('/api/grants', 'access', { headers: { 'x-keyroom-owner': ownerKey } });
    assert.equal(result.response.status, 403, 'owner grants API must not be available on the recipient origin');
    result = await json('/api/handoff', 'access', {
      method: 'POST',
      headers: { 'x-keyroom-owner': ownerKey, 'content-type': 'application/json' },
      body: JSON.stringify({ key: recipientKey, encryptedKey: 'AAAA' })
    });
    assert.equal(result.response.status, 403, 'owner handoff creation must not be available on the recipient origin');
    result = await json('/api/session', 'owner', {
      headers: { 'x-keyroom-owner': ownerKey, origin: accessOrigin }
    });
    assert.equal(result.response.status, 403, 'a recipient origin header must not authorize owner API access');

    console.log('PASS: owner and recipient pages, bundles, credentials, and API routes are isolated by portal origin');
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
