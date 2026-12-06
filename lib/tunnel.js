const { spawn, spawnSync } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const https = require('https');
const os = require('os');
const path = require('path');

const hostedBrokerOrigins = [
  'https://githubacess-brokerxom.vercel.app',
  'https://keyroom-seven.vercel.app'
];
const cloudflaredVersion = '2026.12.0';
const cloudflaredSha256 = '55a73f40dfac9bee4a3bde83d8e8ff9364ba35816c4921adca949dc4fb9ba3ef';
const cloudflaredSize = 40420102;
const wait = ms => new Promise(resolve => setTimeout(resolve, ms));

function executable(file) {
  try {
    fs.accessSync(file, fs.constants.X_OK);
    return file;
  } catch {
    return '';
  }
}
function findCommand(name) {
  const extensions = process.platform === 'win32' ? ['.exe', '.cmd', '.bat', ''] : [''];
  for (const dir of String(process.env.PATH || '').split(path.delimiter)) {
    if (!dir) continue;
    for (const extension of extensions) {
      const found = executable(path.join(dir, name + extension));
      if (found) return found;
    }
  }
  return '';
}
function download(url, destination, redirects = 0) {
  return new Promise((resolve, reject) => {
    if (redirects > 5) return reject(new Error('Too many download redirects.'));
    const request = https.get(url, {
      headers: { 'User-Agent': 'githubaccess-brokerxom' },
      timeout: 30000
    }, response => {
      if ([301, 302, 303, 307, 308].includes(response.statusCode)) {
        response.resume();
        const location = response.headers.location;
        if (!location) return reject(new Error('Download redirect has no destination.'));
        return resolve(download(new URL(location, url).href, destination, redirects + 1));
      }
      if (response.statusCode !== 200) {
        response.resume();
        return reject(new Error('Tunnel binary download returned HTTP ' + response.statusCode + '.'));
      }
      const temporary = destination + '.download-' + process.pid;
      const output = fs.createWriteStream(temporary, { mode: 0o700 });
      response.pipe(output);
      output.on('finish', () => output.close(() => {
        try {
          fs.renameSync(temporary, destination);
          resolve(destination);
        } catch (error) {
          reject(error);
        }
      }));
      output.on('error', error => {
        try {
          fs.rmSync(temporary, { force: true });
        } catch {}
        reject(error);
      });
    });
    request.on('timeout', () => request.destroy(new Error('Tunnel binary download timed out.')));
    request.on('error', reject);
  });
}
async function cloudflaredBinary() {
  const configured = String(process.env.CLOUDFLARED_PATH || '').trim();
  if (configured) return executable(configured) || '';
  const onPath = findCommand('cloudflared');
  if (onPath) return onPath;
  if (process.platform !== 'linux' || process.arch !== 'x64') return '';
  const cacheDir = path.join(os.tmpdir(), 'githubaccess-brokerxom-tunnel');
  const destination = path.join(cacheDir, 'cloudflared');
  const verified = file => {
    if (!executable(file)) return false;
    const data = fs.readFileSync(file);
    return data.length === cloudflaredSize && crypto.createHash('sha256').update(data).digest('hex') === cloudflaredSha256;
  };
  if (verified(destination)) return destination;
  if (executable(destination)) fs.rmSync(destination, { force: true });
  if (process.env.KEYROOM_TUNNEL_AUTO_DOWNLOAD === '0') return '';
  fs.mkdirSync(cacheDir, { recursive: true, mode: 0o700 });
  await download('https://github.com/cloudflare/cloudflared/releases/download/' + cloudflaredVersion + '/cloudflared-linux-amd64', destination);
  const data = fs.readFileSync(destination);
  const checksum = crypto.createHash('sha256').update(data).digest('hex');
  if (data.length !== cloudflaredSize || checksum !== cloudflaredSha256) {
    fs.rmSync(destination, { force: true });
    throw new Error('The cloudflared download failed integrity verification.');
  }
  return executable(destination) || '';
}
function childExit(child) {
  return new Promise(resolve => {
    if (child.exitCode !== null || child.signalCode) return resolve();
    child.once('exit', () => resolve());
  });
}
async function stopChild(child) {
  if (!child || child.exitCode !== null || child.signalCode) return;
  try {
    child.kill('SIGTERM');
  } catch {}
  const stopped = await Promise.race([childExit(child), wait(3000).then(() => false)]);
  if (stopped === false && child.exitCode === null && !child.signalCode) {
    try {
      child.kill('SIGKILL');
    } catch {}
  }
}
function readTunnelUrl(child, pattern, timeoutMs) {
  return new Promise((resolve, reject) => {
    let output = '';
    let settled = false;
    const finish = (error, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      rejectOrResolve(error, value);
    };
    const rejectOrResolve = (error, value) => error ? reject(error) : resolve(value);
    const timer = setTimeout(() => finish(new Error('Tunnel provider did not return a public URL in time.')), timeoutMs);
    const inspect = chunk => {
      output = (output + chunk.toString()).slice(-12000);
      const match = output.match(pattern);
      if (match) finish(null, match[0]);
    };
    child.stdout.on('data', inspect);
    child.stderr.on('data', inspect);
    child.once('error', error => finish(error));
    child.once('exit', code => finish(new Error('Tunnel provider stopped before returning a URL' + (code === null ? '.' : ' with code ' + code + '.'))));
  });
}
async function reachable(origin, timeoutMs = 25000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const response = await fetch(origin + '/healthz', {
        headers: { 'User-Agent': 'githubaccess-brokerxom-local-check' },
        signal: AbortSignal.timeout(5000)
      });
      if (response.ok) {
        const data = await response.json().catch(() => null);
        if (data && data.ok === true) return true;
      }
    } catch {}
    await wait(1000);
  }
  return false;
}
async function startCloudflared(localOrigin) {
  const binary = await cloudflaredBinary();
  if (!binary) throw new Error('cloudflared is not available on this system.');
  const child = spawn(binary, ['tunnel', '--no-autoupdate', '--metrics', '127.0.0.1:0', '--url', localOrigin], {
    stdio: ['ignore', 'pipe', 'pipe']
  });
  try {
    const origin = await readTunnelUrl(child, /https:\/\/[a-z0-9-]+\.trycloudflare\.com/i, 35000);
    if (!await reachable(origin)) throw new Error('cloudflared created a URL but it did not become reachable.');
    return { child, origin, provider: 'cloudflared' };
  } catch (error) {
    await stopChild(child);
    throw error;
  }
}
async function startLocaltunnel(port) {
  const command = findCommand('npx');
  if (!command) throw new Error('npx is not available for the localtunnel fallback.');
  const child = spawn(command, ['--yes', 'localtunnel@2.0.2', '--port', String(port), '--local-host', '127.0.0.1'], {
    stdio: ['ignore', 'pipe', 'pipe']
  });
  try {
    const origin = await readTunnelUrl(child, /https:\/\/[a-z0-9-]+\.loca\.lt/i, 60000);
    if (!await reachable(origin)) throw new Error('localtunnel created a URL but it did not become reachable.');
    return { child, origin, provider: 'localtunnel' };
  } catch (error) {
    await stopChild(child);
    throw error;
  }
}
class TunnelManager {
  constructor(options) {
    this.port = options.port;
    this.localOrigin = options.localOrigin;
    this.onOrigin = options.onOrigin || (() => {});
    this.child = null;
    this.origin = '';
    this.provider = '';
    this.startedAt = 0;
    this.starting = null;
    this.lastError = '';
    this.attempts = [];
  }
  state() {
    return {
      active: Boolean(this.origin),
      starting: Boolean(this.starting),
      origin: this.origin,
      provider: this.provider,
      startedAt: this.startedAt || null,
      lastError: this.lastError,
      attempts: this.attempts.slice(),
      hostedEndpoints: hostedBrokerOrigins.slice()
    };
  }
  async start() {
    if (this.origin) return this.state();
    if (this.starting) return this.starting;
    this.starting = this.open().finally(() => {
      this.starting = null;
    });
    return this.starting;
  }
  async open() {
    this.lastError = '';
    this.attempts = [];
    const configured = String(process.env.KEYROOM_TUNNEL_ORIGIN || '').trim();
    const providers = [];
    if (configured) providers.push({ name: 'configured', run: async () => {
      const origin = new URL(configured).origin;
      if (!origin.startsWith('https://')) throw new Error('KEYROOM_TUNNEL_ORIGIN must use HTTPS.');
      if (!await reachable(origin)) throw new Error('The configured tunnel endpoint is not reachable.');
      return { child: null, origin, provider: 'configured' };
    } });
    providers.push(
      { name: 'cloudflared', run: () => startCloudflared(this.localOrigin) },
      { name: 'localtunnel', run: () => startLocaltunnel(this.port) }
    );
    for (const provider of providers) {
      try {
        const result = await provider.run();
        this.child = result.child;
        this.origin = result.origin;
        this.provider = result.provider;
        this.startedAt = Date.now();
        this.attempts.push({ provider: provider.name, ok: true });
        if (this.child) this.child.once('exit', () => {
          if (this.origin === result.origin) this.clear('The tunnel provider stopped.');
        });
        this.onOrigin(this.origin);
        return this.state();
      } catch (error) {
        this.attempts.push({ provider: provider.name, ok: false, error: String(error.message || error).slice(0, 240) });
      }
    }
    this.lastError = this.attempts.map(attempt => attempt.provider + ': ' + attempt.error).join(' ');
    throw new Error('No tunnel provider became available. ' + this.lastError);
  }
  clear(message) {
    this.origin = '';
    this.provider = '';
    this.startedAt = 0;
    this.child = null;
    if (message) this.lastError = message;
    this.onOrigin('');
  }
  async stop() {
    const child = this.child;
    this.clear('');
    await stopChild(child);
  }
}
module.exports = { TunnelManager, hostedBrokerOrigins };