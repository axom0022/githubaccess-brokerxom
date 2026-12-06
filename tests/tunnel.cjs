const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const { spawn } = require('child_process');
const assert = require('assert');
const { MockGitHub, seedRepository } = require('./mock-github.cjs');

if (process.env.KEYROOM_TUNNEL_TEST !== '1') {
  console.log('SKIP: set KEYROOM_TUNNEL_TEST=1 to exercise real cloudflared and localtunnel fallback behavior.');
  process.exit(0);
}

const brokerPort = 3213;
const mockPort = 3102;
const token = 'github_pat_real_personal_token';
let ownerKey = '';
let recipientKey = '';

function call(pathname, options = {}) {
  const host = options.tunnel ? new URL(options.tunnel).host : '127.0.0.1:' + brokerPort;
  const headers = { Host: host, 'X-Forwarded-Host': host, 'X-Forwarded-Proto': options.tunnel ? 'https' : 'http', ...(options.headers || {}) };
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port: brokerPort,
      path: pathname,
      method: options.method || 'GET',
      headers
    }, res => {
      const chunks = [];
      res.on('data', chunk => chunks.push(chunk));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let data = {};
        try {
          data = JSON.parse(text);
        } catch {}
        resolve({ status: res.statusCode, text, data, headers: res.headers });
      });
    });
    req.on('error', reject);
    if (options.body) req.write(JSON.stringify(options.body));
    req.end();
  });
}

(async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'keyroom-tunnel-'));
  seedRepository(root, { 'docs/note.md': 'hello\n' });
  const mock = new MockGitHub(root);
  await mock.listen(mockPort);
  const broker = spawn(process.execPath, ['-r', './tests/mock-fetch.cjs', 'server.js'], {
    env: { ...process.env, PORT: String(brokerPort), KEYROOM_GIT_UPSTREAM_ORIGIN: 'http://127.0.0.1:' + mockPort, KEYROOM_TUNNEL: '1', ...(process.env.KEYROOM_TEST_PROVIDER === 'localtunnel' ? { CLOUDFLARED_PATH: '/not-a-real-cloudflared' } : {}) },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  let brokerErrors = '';
  broker.stderr.on('data', chunk => { brokerErrors += chunk; });
  await new Promise((resolve, reject) => {
    broker.stdout.once('data', resolve);
    broker.once('error', reject);
  });
  try {
    let result = await call('/api/connect', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Keyroom-CSRF': '1' },
      body: { token }
    });
    assert.equal(result.status, 200, result.text);
    ownerKey = result.data.ownerKey;
    result = await call('/api/tunnel', {
      method: 'POST',
      headers: { 'X-Keyroom-Owner': ownerKey, 'X-Keyroom-CSRF': '1' }
    });
    assert.equal(result.status, 200, result.text);
    assert(result.data.active, result.text);
    assert(result.data.origin.startsWith('https://'), result.text);
    assert(['cloudflared', 'localtunnel', 'configured'].includes(result.data.provider), result.text);
    if (process.env.KEYROOM_TEST_PROVIDER === 'localtunnel') assert.equal(result.data.provider, 'localtunnel', result.text);
    const tunnel = result.data.origin;
    console.log('Tunnel provider: ' + result.data.provider);
    result = await call('/', { tunnel });
    assert.equal(result.status, 404, 'owner page must not be exposed through the recipient tunnel');
    result = await call('/app.js', { tunnel });
    assert.equal(result.status, 403, 'owner JavaScript must not be exposed through the recipient tunnel');
    result = await call('/api/session', { tunnel, headers: { 'X-Keyroom-Owner': ownerKey } });
    assert.equal(result.status, 403, 'owner APIs must not be exposed through the recipient tunnel');
    result = await call('/api/tunnel', { tunnel, headers: { 'X-Keyroom-Owner': ownerKey } });
    assert.equal(result.status, 403, 'tunnel controls must not be exposed through the recipient tunnel');
    result = await call('/access', { tunnel });
    assert.equal(result.status, 200, 'recipient portal must be available through the tunnel');
    assert(result.text.includes('/recipient.js'));
    result = await call('/recipient.js', { tunnel });
    assert.equal(result.status, 200, 'recipient JavaScript must be available through the tunnel');
    result = await call('/pair.js', { tunnel });
    assert.equal(result.status, 200, 'pairing code must be available through the tunnel');
    result = await call('/api/grants', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Keyroom-Owner': ownerKey, 'X-Keyroom-CSRF': '1' },
      body: { label: 'tunnel recipient', repos: ['tester/project'], permissions: ['read'], accountActions: ['profile_name'], accountApproval: true, duration: 30, idle: 10 }
    });
    assert.equal(result.status, 201, result.text);
    recipientKey = result.data.key;
    assert.equal(result.data.grant.accessOrigin, tunnel);
    assert.equal(result.data.grant.gitOrigin, tunnel);
    result = await call('/api/handoff', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Keyroom-Owner': ownerKey, 'X-Keyroom-CSRF': '1' },
      body: { key: recipientKey, encryptedKey: Buffer.alloc(32, 7).toString('base64') }
    });
    assert.equal(result.status, 201, result.text);
    const handoffId = result.data.id;
    result = await call('/api/handoff/' + handoffId, { tunnel, headers: { Origin: tunnel } });
    assert.equal(result.status, 200, 'one-time handoff must be retrievable through the tunnel');
    result = await call('/api/handoff/' + handoffId, { tunnel });
    assert.equal(result.status, 404, 'handoff must be one time only');
    result = await call('/api/access', { tunnel, headers: { Authorization: 'Bearer ' + recipientKey, Origin: tunnel } });
    assert.equal(result.status, 200, result.text);
    assert.equal(result.data.grant.label, 'tunnel recipient');
    assert.equal(result.data.grant.ownerOrigin, undefined);
    result = await call('/api/account', {
      method: 'POST',
      tunnel,
      headers: { Authorization: 'Bearer ' + recipientKey, Origin: tunnel, 'Content-Type': 'application/json' },
      body: { action: 'profile_name', name: 'Tunnel Test' }
    });
    assert.equal(result.status, 202, result.text);
    assert.equal(result.data.status, 'pending');
    result = await call('/api/tunnel', {
      method: 'DELETE',
      headers: { 'X-Keyroom-Owner': ownerKey, 'X-Keyroom-CSRF': '1' }
    });
    assert.equal(result.status, 200, result.text);
    assert.equal(result.data.active, false);
    result = await call('/api/access', { tunnel, headers: { Authorization: 'Bearer ' + recipientKey } });
    assert.equal(result.status, 403, 'stopped tunnel must no longer expose recipient APIs');
    console.log('PASS: local tunnel serves only recipient routes, protects owner controls, carries one-time handoff, and shuts down cleanly');
  } catch (error) {
    console.error(brokerErrors);
    throw error;
  } finally {
    broker.kill('SIGTERM');
    await new Promise(resolve => broker.once('exit', resolve));
    await mock.close();
    fs.rmSync(root, { recursive: true, force: true });
  }
})().catch(error => {
  console.error(error);
  process.exit(1);
});
