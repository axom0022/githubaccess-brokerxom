const crypto = require('crypto');

const random = (bytes = 32) => crypto.randomBytes(bytes).toString('base64url');
const digest = value => crypto.createHash('sha256').update(String(value)).digest('hex');
const sha1 = value => crypto.createHash('sha1').update(value).digest('hex');
const now = () => Date.now();
const zeroSha = '0000000000000000000000000000000000000000';
const securityHeaders = {
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
  'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains'
};
function fail(status, message, details) {
  const error = new Error(message);
  error.status = status;
  if (details) error.details = details;
  throw error;
}
function send(res, status, value, extra = {}) {
  const body = Buffer.from(JSON.stringify(value));
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': body.length,
    ...securityHeaders,
    ...extra
  });
  res.end(body);
}
function sendText(res, status, text, extra = {}) {
  const body = Buffer.from(String(text));
  res.writeHead(status, {
    'Content-Type': 'text/plain; charset=utf-8',
    'Content-Length': body.length,
    ...securityHeaders,
    ...extra
  });
  res.end(body);
}
function originValue(value, name) {
  const parsed = new URL(value);
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password || parsed.pathname !== '/' || parsed.search || parsed.hash) {
    throw new Error(name + ' must be an HTTP(S) origin without credentials, a path, query or fragment.');
  }
  return parsed.origin;
}
function configuredOrigin(name, required = false) {
  const value = process.env[name];
  if (!value) {
    if (required) throw new Error(name + ' is required.');
    return '';
  }
  return originValue(value, name);
}
function configuredOriginList(name) {
  const values = [];
  const single = configuredOrigin(name);
  if (single) values.push(single);
  const aliases = String(process.env[name + 'S'] || '').split(',').map(value => value.trim()).filter(Boolean);
  for (const alias of aliases) values.push(originValue(alias, name + 'S'));
  return [...new Set(values)];
}
function configuredOrigins() {
  const values = [];
  const primary = configuredOrigin('KEYROOM_PUBLIC_ORIGIN');
  if (primary) values.push(primary);
  const aliases = String(process.env.KEYROOM_PUBLIC_ORIGINS || '').split(',').map(value => value.trim()).filter(Boolean);
  for (const alias of aliases) values.push(originValue(alias, 'KEYROOM_PUBLIC_ORIGINS'));
  for (const name of ['KEYROOM_OWNER_ORIGIN', 'KEYROOM_ACCESS_ORIGIN']) values.push(...configuredOriginList(name));
  return [...new Set(values)];
}
function parseCookies(header) {
  const result = {};
  for (const part of String(header || '').split(';')) {
    const index = part.indexOf('=');
    if (index < 0) continue;
    const key = part.slice(0, index).trim();
    if (!key || key in result) continue;
    try {
      result[key] = decodeURIComponent(part.slice(index + 1).trim());
    } catch {}
  }
  return result;
}
async function readBuffer(req, limit) {
  const length = Number(req.headers['content-length'] || 0);
  if (Number.isFinite(length) && length > limit) fail(413, 'Request exceeds the size limit.');
  const chunks = [];
  let size = 0;
  try {
    for await (const chunk of req) {
      size += chunk.length;
      if (size > limit) fail(413, 'Request exceeds the size limit.');
      chunks.push(chunk);
    }
  } catch (error) {
    if (error.status) throw error;
    fail(400, 'The request body could not be read.');
  }
  return Buffer.concat(chunks, size);
}
async function readJson(req, limit = 1024 * 1024) {
  const buffer = await readBuffer(req, limit);
  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(buffer);
  } catch {
    fail(400, 'Request must contain valid UTF-8.');
  }
  try {
    return text ? JSON.parse(text) : {};
  } catch {
    fail(400, 'Invalid JSON.');
  }
}
function safeEqual(a, b) {
  const left = Buffer.from(String(a));
  const right = Buffer.from(String(b));
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}
function clientAddress(req) {
  if (process.env.KEYROOM_TRUST_PROXY === '1') {
    const forwarded = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
    if (forwarded && forwarded.length <= 100) return forwarded;
  }
  return req.socket.remoteAddress || 'unknown';
}
function isSecureRequest(req) {
  return Boolean(req.socket.encrypted) || (process.env.KEYROOM_TRUST_PROXY === '1' && String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim() === 'https');
}
function cleanText(value, max, label) {
  if (typeof value !== 'string') fail(400, label + ' must be text.');
  const result = value.trim();
  if (!result || result.length > max || /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(result)) fail(400, 'Enter a valid ' + label + '.');
  return result;
}
function sameOrigin(req) {
  if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) return;
  const origin = req.headers.origin;
  const allowed = configuredOrigins();
  if (origin) {
    let parsed;
    try {
      parsed = new URL(origin);
    } catch {
      fail(403, 'Invalid origin.');
    }
    if (allowed.length ? !allowed.includes(parsed.origin) : parsed.host !== req.headers.host) fail(403, 'Origin not allowed.');
    return;
  }
  const site = req.headers['sec-fetch-site'];
  if (site && site !== 'same-origin') fail(403, 'Cross-site request blocked.');
}
function requireCookieMutation(req, viaCookie) {
  if (!viaCookie || !['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) return;
  sameOrigin(req);
  if (req.headers['x-keyroom-csrf'] !== '1') fail(403, 'Missing request confirmation.');
}
class RateLimiter {
  constructor() {
    this.entries = new Map();
  }
  check(key, limit, windowMs) {
    const time = now();
    let entry = this.entries.get(key);
    if (!entry || entry.until <= time) entry = { count: 0, until: time + windowMs };
    entry.count++;
    this.entries.set(key, entry);
    if (this.entries.size > 100000) {
      this.cleanup();
      while (this.entries.size > 100000) this.entries.delete(this.entries.keys().next().value);
    }
    if (entry.count > limit) {
      const error = new Error('Too many requests. Try again shortly.');
      error.status = 429;
      error.retryAfter = Math.max(1, Math.ceil((entry.until - time) / 1000));
      throw error;
    }
  }
  cleanup() {
    const time = now();
    for (const [key, entry] of this.entries) if (entry.until <= time) this.entries.delete(key);
  }
}
function parseBasic(req) {
  const header = String(req.headers.authorization || '');
  if (!header.startsWith('Basic ')) return null;
  let decoded;
  try {
    decoded = Buffer.from(header.slice(6), 'base64').toString('utf8');
  } catch {
    return null;
  }
  const index = decoded.indexOf(':');
  if (index < 0) return null;
  return decoded.slice(index + 1);
}
function bearer(req) {
  const header = String(req.headers.authorization || '');
  return header.startsWith('Bearer ') ? header.slice(7) : '';
}
module.exports = {
  RateLimiter,
  bearer,
  cleanText,
  clientAddress,
  configuredOrigin,
  configuredOriginList,
  configuredOrigins,
  digest,
  fail,
  isSecureRequest,
  now,
  parseBasic,
  parseCookies,
  random,
  readBuffer,
  readJson,
  requireCookieMutation,
  safeEqual,
  sameOrigin,
  securityHeaders,
  send,
  sendText,
  sha1,
  zeroSha
};