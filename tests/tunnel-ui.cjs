const fs = require('fs');
const vm = require('vm');
const assert = require('assert');
const nodeCrypto = require('crypto');

const source = fs.readFileSync('public/app.js', 'utf8');
const start = source.indexOf('async function ensureTunnel()');
const end = source.indexOf('function shareModal(', start);
assert(start >= 0 && end > start, 'tunnel helpers must exist in the owner bundle');
const calls = [];
const tunnelState = {
  active: true,
  origin: 'https://quiet-river.trycloudflare.com',
  provider: 'cloudflared',
  hostedEndpoints: ['https://githubacess-brokerxom.vercel.app', 'https://keyroom-seven.vercel.app']
};
const context = vm.createContext({
  console,
  crypto: nodeCrypto.webcrypto,
  btoa: value => Buffer.from(value, 'binary').toString('base64'),
  atob: value => Buffer.from(value, 'base64').toString('binary'),
  TextEncoder,
  TextDecoder,
  Uint8Array,
  Error,
  api: async (url, options) => {
    calls.push({ url, options });
    if (url === '/api/tunnel') return tunnelState;
    if (url === '/api/handoff') return { id: 'handoff-123', expires: Date.now() + 60000 };
    throw new Error('Unexpected request ' + url);
  }
});
vm.runInContext(source.slice(start, end), context);

function decode(value) {
  const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
  return new Uint8Array(Buffer.from(normalized, 'base64'));
}

(async () => {
  const tunnel = await vm.runInContext('ensureTunnel()', context);
  assert.equal(tunnel.origin, tunnelState.origin);
  assert.equal(calls[0].url, '/api/tunnel');
  assert.equal(calls[0].options.method, 'POST');
  const direct = tunnel.origin + '/access#handoff.abc.def';
  const launchers = vm.runInContext('hostedLaunchers(' + JSON.stringify(direct) + ',' + JSON.stringify(tunnel.hostedEndpoints) + ')', context);
  assert.equal(launchers.length, 2);
  assert(launchers[0].url.startsWith('https://githubacess-brokerxom.vercel.app/access#launch.'));
  const encoded = launchers[0].url.split('#launch.')[1];
  assert.equal(new TextDecoder().decode(decode(encoded)), direct);
  const handoff = await vm.runInContext("makeHandoff('recipient-secret')", context);
  assert.equal(handoff.id, 'handoff-123');
  const call = calls.find(item => item.url === '/api/handoff');
  assert(call, 'handoff must be stored through the owner API');
  assert.equal(call.options.body.key, 'recipient-secret');
  const encrypted = new Uint8Array(Buffer.from(call.options.body.encryptedKey, 'base64'));
  const digest = await nodeCrypto.webcrypto.subtle.digest('SHA-256', decode(handoff.secret));
  const key = await nodeCrypto.webcrypto.subtle.importKey('raw', digest, { name: 'AES-GCM' }, false, ['decrypt']);
  const plain = await nodeCrypto.webcrypto.subtle.decrypt({ name: 'AES-GCM', iv: encrypted.slice(0, 12) }, key, encrypted.slice(12));
  assert.equal(new TextDecoder().decode(plain), 'recipient-secret');
  console.log('PASS: tunnel handoff links encrypt the recipient key for the fragment, with hosted launcher fallbacks');
})().catch(error => {
  console.error(error);
  process.exit(1);
});
