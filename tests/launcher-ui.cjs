const fs = require('fs');
const vm = require('vm');
const assert = require('assert');

const source = fs.readFileSync('public/recipient.js', 'utf8');
const direct = 'https://calm-brook.trycloudflare.com/access#handoff.abc.secret';
const encoded = Buffer.from(direct).toString('base64url');

function run(targetHash) {
  const app = { innerHTML: '' };
  const button = {};
  let replaced = '';
  const context = vm.createContext({
    console,
    Uint8Array,
    URL,
    TextDecoder,
    atob: value => Buffer.from(value, 'base64').toString('binary'),
    location: {
      hash: targetHash,
      pathname: '/access',
      replace: value => { replaced = value; }
    },
    history: { replaceState: () => {} },
    document: {
      getElementById: id => id === 'app' ? app : id === 'continue-access' ? button : null
    }
  });
  vm.runInContext(source, context);
  return { app, button, replaced: () => replaced };
}

const valid = run('#launch.' + encoded);
assert(valid.app.innerHTML.includes('Open your secure access'));
assert(valid.app.innerHTML.includes('calm-brook.trycloudflare.com'));
assert.equal(typeof valid.button.onclick, 'function');
valid.button.onclick();
assert.equal(valid.replaced(), direct);
const invalidTarget = Buffer.from('https://attacker.invalid/access#handoff.abc.secret').toString('base64url');
const invalid = run('#launch.' + invalidTarget);
assert(invalid.app.innerHTML.includes('This launcher target is not allowed.'));
assert.equal(invalid.button.onclick, undefined);
const hostedSource = fs.readFileSync('hosted/launcher.js', 'utf8');
function runHosted(targetHash) {
  const app = { innerHTML: '' };
  const button = {};
  let replaced = '';
  const context = vm.createContext({
    console,
    Uint8Array,
    URL,
    TextDecoder,
    atob: value => Buffer.from(value, 'base64').toString('binary'),
    location: {
      hash: targetHash,
      pathname: '/access',
      replace: value => { replaced = value; }
    },
    history: { replaceState: () => {} },
    document: {
      getElementById: id => id === 'app' ? app : id === 'continue-access' ? button : null
    }
  });
  vm.runInContext(hostedSource, context);
  return { app, button, replaced: () => replaced };
}
const hostedValid = runHosted('#launch.' + encoded);
assert(hostedValid.app.innerHTML.includes('Open your secure access'));
hostedValid.button.onclick();
assert.equal(hostedValid.replaced(), direct);
const hostedInvalid = runHosted('#launch.' + invalidTarget);
assert(hostedInvalid.app.innerHTML.includes('This one-time launcher is invalid or expired.'));
console.log('PASS: hosted launcher fallbacks preserve one-time handoff links and reject untrusted redirect targets');
